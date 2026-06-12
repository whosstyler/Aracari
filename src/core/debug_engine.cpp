#include "core/debug_engine.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fmt/format.h>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>

namespace x64dbgr {

DebugEngine::DebugEngine(CommandQueue& commands, StateStore& store)
    : m_commands(commands), m_store(store) {
    m_state.log.push_back("Aracari engine ready. Use `run <path>` to launch a target.");
    m_script.setLogger([this](const std::string& msg) { scriptLog(msg); });
    m_script.setBreakpointCallback([this](const std::string& action, uint64_t addr) {
        if (!m_process.isRunning()) {
            return;
        }
        if (action == "set") {
            m_breakpoints.add(addr);
        } else if (action == "remove") {
            m_breakpoints.remove(addr);
        }
    });
    if (!m_script.valid()) {
        m_state.log.push_back("warning: Lua scripting failed to initialise.");
    }
    m_store.update(m_state);
}

void DebugEngine::run() {
    while (!m_quit) {
        Command cmd = m_commands.waitPop();
        switch (cmd.type) {
        case CommandType::Launch:
            handleLaunch(cmd);
            break;
        case CommandType::Attach:
            handleAttach(cmd);
            break;
        case CommandType::Continue:
            handleContinue();
            break;
        case CommandType::StepInto:
            handleStepInto();
            break;
        case CommandType::StepOver:
            handleStepOver();
            break;
        case CommandType::ToggleBreakpoint:
            handleToggleBreakpoint(cmd.address, false, false);
            break;
        case CommandType::AddBreakpoint:
            handleToggleBreakpoint(cmd.address, true, false);
            break;
        case CommandType::RemoveBreakpoint:
            handleToggleBreakpoint(cmd.address, false, true);
            break;
        case CommandType::ToggleHardwareBreakpoint:
            handleToggleHardwareBreakpoint(cmd.address);
            break;
        case CommandType::SetConditionalBreakpoint:
            handleSetConditionalBreakpoint(cmd.address, cmd.text);
            break;
        case CommandType::SetRegister:
            handleSetRegister(cmd.text, cmd.value);
            break;
        case CommandType::WriteMemory:
            handleWriteMemory(cmd.address, cmd.bytes);
            break;
        case CommandType::SetDisasmView:
            handleSetDisasmView(cmd.address, cmd.length);
            break;
        case CommandType::SetHook:
            handleSetHook(cmd.address, cmd.text);
            break;
        case CommandType::RemoveHook:
            handleRemoveHook(cmd.address);
            break;
        case CommandType::RunScript:
            handleRunScript(cmd.text);
            break;
        case CommandType::EmulateRun:
#if X64DBGR_HAS_EMULATOR
            handleEmulateRun(cmd);
#else
            log("Emulation support not compiled (X64DBGR_BUILD_EMU=OFF).");
            m_store.update(m_state);
#endif
            break;
        case CommandType::EmuConfig:
#if X64DBGR_HAS_EMULATOR
            handleEmuConfig(cmd.text);
#else
            log("Emulation support not compiled.");
            m_store.update(m_state);
#endif
            break;
        case CommandType::EmuAnalyze:
#if X64DBGR_HAS_EMULATOR
            handleEmuAnalyze(cmd);
#else
            log("Emulation support not compiled.");
            m_store.update(m_state);
#endif
            break;
        case CommandType::EmuStdin:
#if X64DBGR_HAS_EMULATOR
            handleEmuStdin(cmd.text);
#else
            log("Emulation support not compiled.");
            m_store.update(m_state);
#endif
            break;
        case CommandType::Stop:
#if X64DBGR_HAS_EMULATOR
            if (m_emulateMode && m_emulator) {
                m_emulator->kill();
                m_emulateMode = false;
                m_state.emulateMode = false;
                m_state.running = false;
                m_state.exited = true;
                log("Emulated process killed.");
                publishStopped();
                break;
            }
#endif
            if (m_process.isRunning()) {
                m_process.kill();
                m_state.running = false;
                m_state.exited = true;
                log("Debuggee killed.");
                publishStopped();
            }
            break;
        case CommandType::Quit:
#if X64DBGR_HAS_EMULATOR
            if (m_emulateMode && m_emulator) m_emulator->kill();
            m_emulateMode = false;
#endif
            if (m_process.isRunning()) {
                m_process.kill();
            }
            m_quit = true;
            break;
        }
    }
}

void DebugEngine::afterStart(const std::string& label) {
    m_memory.setPid(m_process.pid());
    m_hwSlots.fill(0);
    m_disasmViewBase = 0;
    m_disasmViewLen = 0;
    m_state.launched = true;
    m_state.exited = false;
    m_state.pid = m_process.pid();
    m_state.lastStop = StopReason::Breakpoint;
    buildSymbols();
    log(label);
    publishStopped();
}

void DebugEngine::handleLaunch(const Command& cmd) {
    if (m_process.isRunning()) {
        m_process.kill();
    }
    m_breakpoints.clear();
    m_state = DebuggeeState{};

    if (!m_process.launch(cmd.path, cmd.args)) {
        m_state.lastStop = StopReason::LaunchFailed;
        log("Failed to launch: " + cmd.path);
        publishStopped();
        return;
    }
    afterStart(fmt::format("Launched {} (pid {}), stopped at entry.", cmd.path, m_process.pid()));
}

void DebugEngine::handleAttach(const Command& cmd) {
    if (m_process.isRunning()) {
        m_process.kill();
    }
    m_breakpoints.clear();
    m_state = DebuggeeState{};

    if (!m_process.attach(cmd.pid)) {
        m_state.lastStop = StopReason::LaunchFailed;
        log(fmt::format("Failed to attach to pid {}.", cmd.pid));
        publishStopped();
        return;
    }
    afterStart(fmt::format("Attached to pid {}.", cmd.pid));
}

WaitResult DebugEngine::stepOverBreakpointAtRip() {
    WaitResult none;
    uint64_t rip = 0;
    if (!m_process.getRip(rip)) {
        return none;
    }
    if (!m_breakpoints.has(rip)) {
        return none;
    }

    // Restore the original byte, single-step one instruction, then re-arm.
    m_breakpoints.disarm(rip);
    if (!m_process.singleStep()) {
        return none;
    }
    WaitResult wr = m_process.wait();
    if (wr.reason == StopReason::Exited || wr.reason == StopReason::Terminated) {
        return wr;
    }
    m_breakpoints.arm(rip);
    return wr;
}

void DebugEngine::handleContinue() {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (!m_emulator->isRunning()) { log("Emulated process not running."); return; }
        publishRunning();
        WaitResult wr = m_emulator->cont();
        if (wr.reason == StopReason::Exited || wr.reason == StopReason::Terminated) {
            m_state.running = false;
            m_state.exited = true;
            m_state.exitCode = wr.exitCode;
            m_state.lastStop = wr.reason;
            log(fmt::format("Emulated process exited with code {}.", wr.exitCode));
        } else if (wr.reason == StopReason::WaitingForInput) {
            m_state.lastStop = StopReason::Breakpoint;
            log("Process is waiting for stdin input. Type in the Console tab.");
        } else if (wr.reason == StopReason::Breakpoint) {
            m_state.lastStop = StopReason::Breakpoint;
            uint64_t rip = 0; m_emulator->getRip(rip);
            log(fmt::format("Emulation breakpoint hit at 0x{:x}", rip));
        } else {
            m_state.lastStop = StopReason::None;
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning()) {
        log("No running process to continue.");
        return;
    }

    publishRunning();

    WaitResult pre = stepOverBreakpointAtRip();
    if (pre.reason == StopReason::Exited || pre.reason == StopReason::Terminated) {
        resolveStop(pre, StopReason::SingleStep);
        return;
    }

    if (!m_process.cont()) {
        log("PTRACE_CONT failed.");
        publishStopped();
        return;
    }
    WaitResult wr = m_process.wait();
    resolveStop(wr, StopReason::Breakpoint);
}

void DebugEngine::handleStepInto() {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (!m_emulator->isRunning()) { log("Emulated process not running."); return; }
        publishRunning();
        WaitResult wr = m_emulator->step();
        if (wr.reason == StopReason::Exited || wr.reason == StopReason::Terminated) {
            m_state.running = false;
            m_state.exited = true;
            m_state.exitCode = wr.exitCode;
            m_state.lastStop = wr.reason;
            log(fmt::format("Emulated process exited with code {}.", wr.exitCode));
        } else {
            m_state.lastStop = StopReason::SingleStep;
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning()) {
        log("No running process to step.");
        return;
    }

    publishRunning();

    uint64_t rip = 0;
    if (m_process.getRip(rip) && m_breakpoints.has(rip)) {
        WaitResult wr = stepOverBreakpointAtRip();
        resolveStop(wr, StopReason::SingleStep);
        return;
    }

    if (!m_process.singleStep()) {
        log("PTRACE_SINGLESTEP failed.");
        publishStopped();
        return;
    }
    WaitResult wr = m_process.wait();
    resolveStop(wr, StopReason::SingleStep);
}

void DebugEngine::handleStepOver() {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (!m_emulator->isRunning()) { log("Emulated process not running."); return; }
        uint64_t rip = 0;
        m_emulator->getRip(rip);
        auto code = m_emulator->readBuffer(rip, 16);
        Instruction insn = m_disasm.decodeOne(code.data(), code.size(), rip);
        if (!insn.isValid || !insn.isCall) {
            handleStepInto();
            return;
        }
        uint64_t retAddr = rip + insn.length;
        bool hadBp = m_emulator->hasBreakpoint(retAddr);
        if (!hadBp) m_emulator->addBreakpoint(retAddr);
        publishRunning();
        WaitResult wr = m_emulator->cont();
        if (!hadBp) m_emulator->removeBreakpoint(retAddr);
        if (wr.reason == StopReason::Exited || wr.reason == StopReason::Terminated) {
            m_state.running = false;
            m_state.exited = true;
            m_state.exitCode = wr.exitCode;
            m_state.lastStop = wr.reason;
            log(fmt::format("Emulated process exited with code {}.", wr.exitCode));
        } else {
            m_state.lastStop = StopReason::Breakpoint;
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning()) {
        log("No running process to step over.");
        return;
    }

    uint64_t rip = 0;
    if (!m_process.getRip(rip)) {
        publishStopped();
        return;
    }

    auto code = m_memory.readBuffer(rip, 16);
    Instruction insn = m_disasm.decodeOne(code.data(), code.size(), rip);

    if (!insn.isValid || !insn.isCall) {
        handleStepInto();
        return;
    }

    publishRunning();

    uint64_t returnAddr = rip + insn.length;
    bool hadBp = m_breakpoints.has(returnAddr);
    if (!hadBp) {
        m_breakpoints.add(returnAddr);
    }

    WaitResult pre = stepOverBreakpointAtRip();
    if (pre.reason == StopReason::Exited || pre.reason == StopReason::Terminated) {
        if (!hadBp) {
            m_breakpoints.remove(returnAddr);
        }
        resolveStop(pre, StopReason::SingleStep);
        return;
    }

    if (m_process.cont()) {
        WaitResult wr = m_process.wait();
        resolveStop(wr, StopReason::Breakpoint);
    } else {
        publishStopped();
    }

    if (!hadBp) {
        m_breakpoints.remove(returnAddr);
        refreshMemoryWindow();
        publishStopped();
    }
}

void DebugEngine::handleToggleBreakpoint(uint64_t addr, bool forceAdd, bool forceRemove) {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (forceRemove) {
            m_emulator->removeBreakpoint(addr);
            log(fmt::format("Removed emulation breakpoint at 0x{:x}", addr));
        } else if (forceAdd) {
            m_emulator->addBreakpoint(addr);
            log(fmt::format("Set emulation breakpoint at 0x{:x}", addr));
        } else {
            if (m_emulator->hasBreakpoint(addr)) {
                m_emulator->removeBreakpoint(addr);
                log(fmt::format("Removed emulation breakpoint at 0x{:x}", addr));
            } else {
                m_emulator->addBreakpoint(addr);
                log(fmt::format("Set emulation breakpoint at 0x{:x}", addr));
            }
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning()) {
        log("Launch a target before setting breakpoints.");
        return;
    }
    if (forceRemove) {
        if (m_breakpoints.remove(addr)) {
            log(fmt::format("Removed breakpoint at 0x{:x}", addr));
        }
    } else if (forceAdd) {
        if (m_breakpoints.add(addr)) {
            log(fmt::format("Set breakpoint at 0x{:x}", addr));
        }
    } else {
        bool enabled = m_breakpoints.toggle(addr);
        log(fmt::format("{} breakpoint at 0x{:x}", enabled ? "Set" : "Removed", addr));
    }
    publishStopped();
}

void DebugEngine::handleToggleHardwareBreakpoint(uint64_t addr) {
    if (!m_process.isRunning()) {
        log("Launch a target before setting hardware breakpoints.");
        return;
    }
    int slot = findHardwareSlot(addr);
    if (slot >= 0) {
        disarmHardware(slot);
        log(fmt::format("Removed hardware breakpoint at 0x{:x} (DR{})", addr, slot));
        publishStopped();
        return;
    }
    int free = findHardwareSlot(0);
    if (free < 0) {
        log("No free hardware breakpoint slots (DR0-DR3 all used).");
        return;
    }
    if (armHardware(free, addr)) {
        log(fmt::format("Set hardware breakpoint at 0x{:x} (DR{})", addr, free));
    } else {
        log("Failed to program debug register.");
    }
    publishStopped();
}

void DebugEngine::handleSetConditionalBreakpoint(uint64_t addr, const std::string& cond) {
    if (!m_process.isRunning()) {
        log("Launch a target before setting breakpoints.");
        return;
    }
    if (m_breakpoints.setCondition(addr, cond)) {
        log(fmt::format("Conditional breakpoint at 0x{:x} when [{}]", addr, cond));
    }
    publishStopped();
}

void DebugEngine::handleSetRegister(const std::string& name, uint64_t value) {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (!m_emulator->isRunning()) return;
        Registers r;
        if (!m_emulator->getRegisters(r)) return;
        std::string n = name;
        for (char& c : n) c = (char)std::tolower((unsigned char)c);
        static const struct { const char* name; uint64_t Registers::* field; } kMap[] = {
            {"rax", &Registers::rax}, {"rbx", &Registers::rbx}, {"rcx", &Registers::rcx},
            {"rdx", &Registers::rdx}, {"rsi", &Registers::rsi}, {"rdi", &Registers::rdi},
            {"rbp", &Registers::rbp}, {"rsp", &Registers::rsp}, {"r8", &Registers::r8},
            {"r9", &Registers::r9},   {"r10", &Registers::r10}, {"r11", &Registers::r11},
            {"r12", &Registers::r12}, {"r13", &Registers::r13}, {"r14", &Registers::r14},
            {"r15", &Registers::r15}, {"rip", &Registers::rip}, {"rflags", &Registers::rflags},
        };
        for (const auto& m : kMap) {
            if (n == m.name) {
                r.*(m.field) = value;
                m_emulator->setRegisters(r);
                log(fmt::format("Set {} = 0x{:x}", m.name, value));
                break;
            }
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning()) {
        return;
    }
    Registers r;
    if (!m_process.getRegisters(r)) {
        return;
    }
    std::string n = name;
    for (char& c : n) {
        c = (char) std::tolower((unsigned char) c);
    }

    static const struct {
        const char* name;
        uint64_t Registers::* field;
    } kMap[] = {
        {"rax", &Registers::rax}, {"rbx", &Registers::rbx}, {"rcx", &Registers::rcx},
        {"rdx", &Registers::rdx}, {"rsi", &Registers::rsi}, {"rdi", &Registers::rdi},
        {"rbp", &Registers::rbp}, {"rsp", &Registers::rsp}, {"r8", &Registers::r8},
        {"r9", &Registers::r9},   {"r10", &Registers::r10}, {"r11", &Registers::r11},
        {"r12", &Registers::r12}, {"r13", &Registers::r13}, {"r14", &Registers::r14},
        {"r15", &Registers::r15}, {"rip", &Registers::rip}, {"rflags", &Registers::rflags},
    };
    for (const auto& m : kMap) {
        if (n == m.name) {
            r.*(m.field) = value;
            if (m_process.setRegisters(r)) {
                log(fmt::format("Set {} = 0x{:x}", m.name, value));
            }
            publishStopped();
            return;
        }
    }
    log(fmt::format("Unknown register: {}", name));
}

void DebugEngine::handleWriteMemory(uint64_t addr, const std::vector<uint8_t>& bytes) {
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        if (bytes.empty()) return;
        if (m_emulator->writeMemory(addr, bytes.data(), bytes.size())) {
            log(fmt::format("Wrote {} byte(s) at 0x{:x} (emulated)", bytes.size(), addr));
        } else {
            log(fmt::format("Failed to write emulated memory at 0x{:x}", addr));
        }
        publishStopped();
        return;
    }
#endif
    if (!m_process.isRunning() || bytes.empty()) {
        return;
    }
    if (m_memory.write(addr, bytes.data(), bytes.size())) {
        m_breakpoints.rearmAll();
        log(fmt::format("Wrote {} byte(s) at 0x{:x}", bytes.size(), addr));
    } else {
        log(fmt::format("Failed to write memory at 0x{:x}", addr));
    }
    publishStopped();
}

void DebugEngine::handleSetDisasmView(uint64_t addr, uint64_t length) {
    m_disasmViewBase = addr;
    m_disasmViewLen = length;
    if (m_process.isRunning()) {
        refreshMemoryWindow();
    }
    publishStopped();
}

void DebugEngine::handleSetHook(uint64_t addr, const std::string& script) {
    if (!m_process.isRunning()) {
        log("Launch a target before installing hooks.");
        return;
    }
    if (m_breakpoints.setScript(addr, script)) {
        log(fmt::format("Hook installed at 0x{:x} ({} bytes of Lua).", addr, script.size()));
    } else {
        log(fmt::format("Failed to install hook at 0x{:x}.", addr));
    }
    publishStopped();
}

void DebugEngine::handleRemoveHook(uint64_t addr) {
    if (m_breakpoints.remove(addr)) {
        log(fmt::format("Hook removed at 0x{:x}.", addr));
    }
    publishStopped();
}

void DebugEngine::handleRunScript(const std::string& code) {
    if (code.empty()) {
        return;
    }
    scriptLog(fmt::format("> {}", code));
    syncScriptContext();
    m_script.runChunk(code, "console");
    publishStopped();
    if (!m_process.isRunning()) {
        m_store.update(m_state);
    }
}

bool DebugEngine::evaluateCondition(const std::string& cond) {
    if (cond.empty()) {
        return true;
    }
    Registers r;
    if (!m_process.getRegisters(r)) {
        return true;
    }
    auto regValue = [&](const std::string& name) -> std::optional<uint64_t> {
        static const struct {
            const char* n;
            uint64_t Registers::* f;
        } kMap[] = {
            {"rax", &Registers::rax}, {"rbx", &Registers::rbx}, {"rcx", &Registers::rcx},
            {"rdx", &Registers::rdx}, {"rsi", &Registers::rsi}, {"rdi", &Registers::rdi},
            {"rbp", &Registers::rbp}, {"rsp", &Registers::rsp}, {"r8", &Registers::r8},
            {"r9", &Registers::r9},   {"r10", &Registers::r10}, {"r11", &Registers::r11},
            {"r12", &Registers::r12}, {"r13", &Registers::r13}, {"r14", &Registers::r14},
            {"r15", &Registers::r15}, {"rip", &Registers::rip},
        };
        for (const auto& m : kMap) {
            if (name == m.n) {
                return r.*(m.f);
            }
        }
        return std::nullopt;
    };

    // Strip whitespace.
    std::string s;
    for (char c : cond) {
        if (!std::isspace((unsigned char) c)) {
            s += (char) std::tolower((unsigned char) c);
        }
    }
    static const char* ops[] = {"==", "!=", "<=", ">=", "<", ">"};
    for (const char* op : ops) {
        size_t pos = s.find(op);
        if (pos == std::string::npos) {
            continue;
        }
        std::string lhs = s.substr(0, pos);
        std::string rhs = s.substr(pos + std::strlen(op));
        auto lv = regValue(lhs);
        if (!lv) {
            return true;
        }
        uint64_t rv = std::strtoull(rhs.c_str(), nullptr, 0);
        uint64_t l = *lv;
        if (std::strcmp(op, "==") == 0) {
            return l == rv;
        }
        if (std::strcmp(op, "!=") == 0) {
            return l != rv;
        }
        if (std::strcmp(op, "<=") == 0) {
            return l <= rv;
        }
        if (std::strcmp(op, ">=") == 0) {
            return l >= rv;
        }
        if (std::strcmp(op, "<") == 0) {
            return l < rv;
        }
        if (std::strcmp(op, ">") == 0) {
            return l > rv;
        }
    }
    return true;
}

int DebugEngine::findHardwareSlot(uint64_t addr) const {
    for (int i = 0; i < kHwSlots; ++i) {
        if (m_hwSlots[i] == addr) {
            return i;
        }
    }
    return -1;
}

bool DebugEngine::armHardware(int slot, uint64_t addr) {
    if (!m_process.setDebugRegister(slot, addr)) {
        return false;
    }
    uint64_t dr7 = 0;
    m_process.getDebugRegister(7, dr7);
    dr7 |= (1ULL << (slot * 2)); // local enable Ln
    // Execute breakpoint: R/W = 00, LEN = 00 for this slot.
    dr7 &= ~(0xFULL << (16 + slot * 4));
    if (!m_process.setDebugRegister(7, dr7)) {
        return false;
    }
    m_hwSlots[slot] = addr;
    return true;
}

bool DebugEngine::disarmHardware(int slot) {
    uint64_t dr7 = 0;
    m_process.getDebugRegister(7, dr7);
    dr7 &= ~(1ULL << (slot * 2));
    m_process.setDebugRegister(7, dr7);
    m_process.setDebugRegister(slot, 0);
    m_hwSlots[slot] = 0;
    return true;
}

void DebugEngine::resolveStop(const WaitResult& initial, StopReason singleStepReason) {
    WaitResult wr = initial;
    while (true) {
        switch (wr.reason) {
        case StopReason::Exited:
            m_state.running = false;
            m_state.exited = true;
            m_state.exitCode = wr.exitCode;
            m_state.lastStop = StopReason::Exited;
            log(fmt::format("Process exited with code {}.", wr.exitCode));
            publishStopped();
            return;
        case StopReason::Terminated:
            m_state.running = false;
            m_state.exited = true;
            m_state.lastStop = StopReason::Terminated;
            log(fmt::format("Process terminated by signal {}.", wr.signal));
            publishStopped();
            return;
        case StopReason::Signal:
            m_state.lastStop = StopReason::Signal;
            log(fmt::format("Stopped by signal {}.", wr.signal));
            publishStopped();
            return;
        default:
            break;
        }

        // Hardware breakpoint? DR6 bits B0-B3 indicate which slot triggered.
        uint64_t dr6 = 0;
        if (m_process.getDebugRegister(6, dr6) && (dr6 & 0xF)) {
            int slot = (dr6 & 1) ? 0 : (dr6 & 2) ? 1 : (dr6 & 4) ? 2 : 3;
            m_process.setDebugRegister(6, 0); // clear status
            uint64_t addr = m_hwSlots[slot];
            m_state.lastStop = StopReason::Breakpoint;
            log(fmt::format("Hardware breakpoint hit at 0x{:x} (DR{})", addr, slot));
            publishStopped();
            return;
        }

        // Software breakpoint? After INT3, RIP is one past the 0xCC.
        uint64_t rip = 0;
        if (m_process.getRip(rip) && m_breakpoints.has(rip - 1)) {
            uint64_t bpAddr = rip - 1;
            m_process.setRip(bpAddr);

            std::string cond = m_breakpoints.conditionOf(bpAddr);
            bool condMet = cond.empty() || evaluateCondition(cond);

            // A hook script runs only when the condition (if any) holds. It may
            // inspect/modify state and decides whether to pause or resume.
            bool resume = !condMet;
            if (condMet) {
                std::string hook = m_breakpoints.scriptOf(bpAddr);
                if (!hook.empty()) {
                    syncScriptContext();
                    scriptLog(fmt::format("[hook @ 0x{:x}]", bpAddr));
                    HookDecision decision = m_script.runHook(hook, bpAddr);
                    m_store.update(m_state); // surface hook output promptly
                    resume = decision == HookDecision::Continue;
                }
            }

            if (resume) {
                WaitResult pre = stepOverBreakpointAtRip();
                if (pre.reason == StopReason::Exited || pre.reason == StopReason::Terminated) {
                    wr = pre;
                    continue;
                }
                if (!m_process.cont()) {
                    publishStopped();
                    return;
                }
                wr = m_process.wait();
                continue; // re-resolve the new stop
            }

            m_state.lastStop = StopReason::Breakpoint;
            log(fmt::format("Breakpoint hit at 0x{:x}{}", bpAddr,
                            cond.empty() ? "" : " (condition met)"));
            publishStopped();
            return;
        }

        m_state.lastStop = singleStepReason;
        publishStopped();
        return;
    }
}

void DebugEngine::buildSymbols() {
    auto symbols = SymbolIndex::build(m_process.pid());
    m_memoryMap = std::make_shared<MemoryMap>(MemoryMap::build(m_process.pid()));

    size_t namedCount = symbols.functions().size();

    // Analyze executable memory to discover unnamed functions (sub_XXXX).
    auto discovered = FunctionAnalyzer::analyze(m_memory, *m_memoryMap, symbols);
    std::vector<FunctionSymbol> newFuncs;
    newFuncs.reserve(discovered.size());
    for (const auto& d : discovered) {
        newFuncs.push_back({d.address, fmt::format("sub_{:x}", d.address), d.module});
    }
    symbols.mergeDiscovered(newFuncs);

    m_symbols = std::make_shared<SymbolIndex>(std::move(symbols));
    m_state.symbols = m_symbols;
    syncScriptContext();
    log(fmt::format("Loaded {} symbols, {} functions ({} named, {} discovered), {} modules.",
                    m_symbols->size(), m_symbols->functions().size(), namedCount,
                    m_symbols->functions().size() - namedCount,
                    m_memoryMap->modules().size()));
}

void DebugEngine::syncScriptContext() {
    m_script.setContext(&m_process, &m_memory, m_symbols.get(), m_memoryMap.get());
}

std::string DebugEngine::resolveSymbol(uint64_t addr) const {
    if (!m_symbols) {
        return {};
    }
    return m_symbols->resolve(addr).display();
}

void DebugEngine::computeCallStack() {
    m_state.callStack.clear();
    const Registers& r = m_state.registers;

    DebuggeeState::Frame frame0;
    frame0.pc = r.rip;
    frame0.frame = r.rbp;
    frame0.symbol = resolveSymbol(r.rip);
    m_state.callStack.push_back(frame0);

    // Frame-pointer walk: [rbp] = saved rbp, [rbp+8] = return address.
    uint64_t rbp = r.rbp;
    for (int depth = 0; depth < 64; ++depth) {
        if (rbp == 0 || (rbp & 0x7) != 0) {
            break;
        }
        uint64_t savedRbp = 0;
        uint64_t retAddr = 0;
        if (m_memory.read(rbp, &savedRbp, sizeof(savedRbp)) != sizeof(savedRbp)) {
            break;
        }
        if (m_memory.read(rbp + 8, &retAddr, sizeof(retAddr)) != sizeof(retAddr)) {
            break;
        }
        if (retAddr == 0) {
            break;
        }
        DebuggeeState::Frame f;
        f.pc = retAddr;
        f.frame = savedRbp;
        f.symbol = resolveSymbol(retAddr);
        m_state.callStack.push_back(f);
        if (savedRbp <= rbp) {
            break; // not strictly increasing: bail to avoid loops
        }
        rbp = savedRbp;
    }
}

void DebugEngine::refreshMemoryWindow() {
    if (!m_process.isRunning()) {
        m_state.memoryWindow.clear();
        m_state.disasmWindow.clear();
        m_state.stackWindow.clear();
        m_state.callStack.clear();
        return;
    }
    Registers regs;
    if (!m_process.getRegisters(regs)) {
        return;
    }
    m_state.registers = regs;

    uint64_t base = regs.rip;
    m_state.memoryBase = base;
    m_state.memoryWindow = m_memory.readBuffer(base, kWindowSize);

    // On-demand disassembly window (follow RIP when no explicit view set).
    uint64_t viewBase = m_disasmViewLen == 0 ? regs.rip : m_disasmViewBase;
    uint64_t viewLen = m_disasmViewLen == 0 ? kDisasmWindowSize : m_disasmViewLen;
    m_state.disasmBase = viewBase;
    m_state.disasmWindow = m_memory.readBuffer(viewBase, viewLen);

    // Stack window starting at RSP.
    m_state.stackBase = regs.rsp;
    m_state.stackWindow = m_memory.readBuffer(regs.rsp, kStackWindowSize);

    // Restore original bytes over our 0xCC breakpoints in both code windows.
    auto restore = [&](uint64_t winBase, std::vector<uint8_t>& win) {
        for (const auto& [addr, bp] : m_breakpoints.all()) {
            if (bp.enabled && addr >= winBase && addr < winBase + win.size()) {
                win[addr - winBase] = bp.originalByte;
            }
        }
    };
    restore(base, m_state.memoryWindow);
    restore(viewBase, m_state.disasmWindow);

    m_state.breakpoints.clear();
    for (const auto& [addr, bp] : m_breakpoints.all()) {
        m_state.breakpoints.push_back(addr);
    }
    std::sort(m_state.breakpoints.begin(), m_state.breakpoints.end());

    m_state.hardwareBreakpoints.clear();
    for (uint64_t a : m_hwSlots) {
        if (a != 0) {
            m_state.hardwareBreakpoints.push_back(a);
        }
    }
    std::sort(m_state.hardwareBreakpoints.begin(), m_state.hardwareBreakpoints.end());

    m_state.hookBreakpoints.clear();
    for (const auto& [addr, bp] : m_breakpoints.all()) {
        if (!bp.script.empty()) {
            m_state.hookBreakpoints.push_back(addr);
        }
    }
    std::sort(m_state.hookBreakpoints.begin(), m_state.hookBreakpoints.end());

    // Breakpoint details for the Breakpoints view.
    m_state.breakpointDetails.clear();
    for (const auto& [addr, bp] : m_breakpoints.all()) {
        DebuggeeState::BreakpointInfo info;
        info.address = addr;
        info.type = !bp.script.empty() ? DebuggeeState::BreakpointInfo::Hook
                                       : DebuggeeState::BreakpointInfo::Software;
        info.condition = bp.condition;
        info.symbol = resolveSymbol(addr);
        m_state.breakpointDetails.push_back(info);
    }
    for (uint64_t a : m_hwSlots) {
        if (a != 0) {
            DebuggeeState::BreakpointInfo info;
            info.address = a;
            info.type = DebuggeeState::BreakpointInfo::Hardware;
            info.symbol = resolveSymbol(a);
            m_state.breakpointDetails.push_back(info);
        }
    }

    m_state.symbols = m_symbols;
    m_state.memoryMap = m_memoryMap;

    // Thread list from /proc/pid/task.
    m_state.threadList.clear();
    if (m_process.isRunning()) {
        std::string taskDir = fmt::format("/proc/{}/task", m_process.pid());
        if (auto dir = opendir(taskDir.c_str())) {
            while (auto entry = readdir(dir)) {
                if (entry->d_name[0] == '.') continue;
                pid_t tid = (pid_t)std::atoi(entry->d_name);
                if (tid <= 0) continue;
                DebuggeeState::ThreadInfo ti;
                ti.tid = tid;
                // Read thread state and name from /proc/tid/status.
                std::ifstream status(fmt::format("/proc/{}/status", tid));
                std::string line;
                while (std::getline(status, line)) {
                    if (line.rfind("State:", 0) == 0) {
                        size_t tab = line.find('\t');
                        if (tab != std::string::npos)
                            ti.state = line.substr(tab + 1);
                    } else if (line.rfind("Name:", 0) == 0) {
                        size_t tab = line.find('\t');
                        if (tab != std::string::npos)
                            ti.name = line.substr(tab + 1);
                    }
                }
                m_state.threadList.push_back(ti);
            }
            closedir(dir);
        }
    }

    computeCallStack();
}

void DebugEngine::log(const std::string& message) {
    m_state.log.push_back(message);
    constexpr size_t kMaxLog = 500;
    if (m_state.log.size() > kMaxLog) {
        m_state.log.erase(m_state.log.begin(),
                          m_state.log.begin() + (m_state.log.size() - kMaxLog));
    }
}

void DebugEngine::scriptLog(const std::string& message) {
    m_state.scriptLog.push_back(message);
    constexpr size_t kMaxLog = 500;
    if (m_state.scriptLog.size() > kMaxLog) {
        m_state.scriptLog.erase(m_state.scriptLog.begin(),
                                m_state.scriptLog.begin() +
                                    (m_state.scriptLog.size() - kMaxLog));
    }
}

void DebugEngine::publishRunning() {
    m_state.running = true;
    m_store.update(m_state);
}

void DebugEngine::publishStopped() {
    m_state.running = false;
#if X64DBGR_HAS_EMULATOR
    if (m_emulateMode && m_emulator) {
        emuRefreshMemoryWindow();
        auto& es = m_state.emuStatus;
        es.rdtscSpoof = m_emulator->rdtscSpoofEnabled();
        es.traceEnabled = m_emulator->traceEnabled();
        es.syscallTraceEnabled = m_emulator->syscallTraceEnabled();
        es.insnCount = m_emulator->instructionCount();
        es.traceLog = m_emulator->traceLog();
        es.syscallLog = m_emulator->syscallLog();
        es.waitingForInput = m_emulator->isWaitingForInput();
        es.consoleOutput.clear();
        for (const auto& e : m_emulator->consoleOutput()) {
            DebuggeeState::EmuStatus::ConsoleLine line;
            line.isStderr = (e.stream == Emulator::ConsoleEntry::Stderr);
            line.text = e.text;
            es.consoleOutput.push_back(std::move(line));
        }
        m_store.update(m_state);
        return;
    }
#endif
    if (m_process.isRunning()) {
        refreshMemoryWindow();
    }
    m_store.update(m_state);
}

#if X64DBGR_HAS_EMULATOR
void DebugEngine::handleEmulateRun(const Command& cmd) {
    if (m_process.isRunning()) m_process.kill();
    if (m_emulator) m_emulator->kill();
    m_breakpoints.clear();
    m_state = DebuggeeState{};

    m_emulator = std::make_unique<Emulator>();
    if (!m_emulator->load(cmd.path, cmd.args)) {
        log("Failed to load ELF for emulation: " + cmd.path);
        m_emulator.reset();
        m_store.update(m_state);
        return;
    }

    m_emulateMode = true;
    m_state.emulateMode = true;
    m_state.launched = true;
    m_state.exited = false;
    m_state.pid = 0;
    m_state.lastStop = StopReason::Breakpoint;
    m_disasmViewBase = 0;
    m_disasmViewLen = 0;

    auto symbols = SymbolIndex::build(cmd.path);
    m_symbols = std::make_shared<SymbolIndex>(std::move(symbols));
    m_state.symbols = m_symbols;

    log(fmt::format("Emulating {} — stopped at entry 0x{:x}.",
                    cmd.path, m_emulator->entryPoint()));
    publishStopped();
}

void DebugEngine::handleEmuConfig(const std::string& config) {
    if (!m_emulateMode || !m_emulator) {
        log("Not in emulation mode.");
        m_store.update(m_state);
        return;
    }

    std::string c = config;
    for (char& ch : c) ch = (char)std::tolower((unsigned char)ch);

    if (c == "rdtsc on" || c == "rdtsc spoof") {
        m_emulator->setRdtscSpoof(true);
        log("RDTSC spoofing enabled — timing checks will always pass.");
    } else if (c == "rdtsc off" || c == "rdtsc real") {
        m_emulator->setRdtscSpoof(false);
        log("RDTSC spoofing disabled — real TSC values.");
    } else if (c == "trace on") {
        m_emulator->setTrace(true);
        m_emulator->clearTrace();
        log("Instruction tracing enabled (max 10k entries).");
    } else if (c == "trace off") {
        m_emulator->setTrace(false);
        log("Instruction tracing disabled.");
    } else if (c == "trace dump" || c == "trace show") {
        const auto& trace = m_emulator->traceLog();
        if (trace.empty()) {
            scriptLog("[trace] No trace data. Use 'emu trace on' then step/continue.");
        } else {
            scriptLog(fmt::format("[trace] {} instructions recorded:", trace.size()));
            size_t start = trace.size() > 50 ? trace.size() - 50 : 0;
            for (size_t i = start; i < trace.size(); ++i)
                scriptLog(fmt::format("  {}", trace[i]));
        }
    } else if (c == "trace clear") {
        m_emulator->clearTrace();
        log("Trace buffer cleared.");
    } else if (c == "syscall on" || c == "syscalls on") {
        m_emulator->setSyscallTrace(true);
        m_emulator->clearSyscallLog();
        log("Syscall tracing enabled.");
    } else if (c == "syscall off" || c == "syscalls off") {
        m_emulator->setSyscallTrace(false);
        log("Syscall tracing disabled.");
    } else if (c == "syscall clear" || c == "syscalls clear") {
        m_emulator->clearSyscallLog();
        log("Syscall log cleared.");
    } else if (c == "syscall dump" || c == "syscall show" ||
               c == "syscalls dump" || c == "syscalls show") {
        const auto& slog = m_emulator->syscallLog();
        if (slog.empty()) {
            scriptLog("[syscall] No syscall data. Use 'emu syscall on' then continue.");
        } else {
            scriptLog(fmt::format("[syscall] {} calls recorded:", slog.size()));
            size_t start = slog.size() > 50 ? slog.size() - 50 : 0;
            for (size_t i = start; i < slog.size(); ++i)
                scriptLog(fmt::format("  {}", slog[i]));
        }
    } else if (c == "info" || c == "status") {
        log(fmt::format("Emulation status:"));
        log(fmt::format("  RDTSC spoof: {}", m_emulator->rdtscSpoofEnabled() ? "ON" : "OFF"));
        log(fmt::format("  Instruction trace: {}", m_emulator->traceEnabled() ? "ON" : "OFF"));
        log(fmt::format("  Syscall trace: {}", m_emulator->syscallTraceEnabled() ? "ON" : "OFF"));
        log(fmt::format("  Instructions executed: {}", m_emulator->instructionCount()));
        log(fmt::format("  Trace buffer: {} entries", m_emulator->traceLog().size()));
        log(fmt::format("  Syscall log: {} entries", m_emulator->syscallLog().size()));
    } else {
        log(fmt::format("Unknown emu config: '{}'. Options:", config));
        log("  emu rdtsc on/off  — spoof RDTSC (defeats timing checks)");
        log("  emu trace on/off  — log every instruction");
        log("  emu trace dump    — show last 50 traced instructions");
        log("  emu syscall on/off — log every syscall");
        log("  emu syscall dump  — show last 50 syscalls");
        log("  emu info          — show emulator status");
    }
    publishStopped();
}

void DebugEngine::handleEmuAnalyze(const Command& cmd) {
    if (m_process.isRunning()) m_process.kill();
    if (m_emulator) m_emulator->kill();
    m_breakpoints.clear();
    m_state = DebuggeeState{};

    m_state.emuStatus.analysisRunning = true;
    m_state.emuStatus.analysisComplete = false;
    m_store.update(m_state);

    m_emulator = std::make_unique<Emulator>();
    if (!m_emulator->load(cmd.path, cmd.args)) {
        log("Analysis failed: could not load ELF: " + cmd.path);
        m_state.emuStatus.analysisRunning = false;
        m_store.update(m_state);
        m_emulator.reset();
        return;
    }

    m_emulateMode = true;
    m_state.launched = true;
    m_state.emulateMode = true;

    m_emulator->setRdtscSpoof(true);
    m_emulator->setSyscallTrace(true);
    m_emulator->setAnalysisMode(true);

    log(fmt::format("Analyzing {} ...", cmd.path));
    m_store.update(m_state);

    m_emulator->cont();

    // Build the behavior report from structured syscall records.
    const auto& records = m_emulator->syscallRecords();
    auto& report = m_state.emuStatus.analysisReport;
    report.clear();

    report.push_back(fmt::format("Binary: {}", cmd.path));
    report.push_back(fmt::format("Instructions executed: {}", m_emulator->instructionCount()));
    report.push_back(fmt::format("Exit code: {}", m_emulator->exitCode()));
    report.push_back(fmt::format("Total syscalls: {}", records.size()));
    report.push_back("");

    // Collect files opened.
    std::vector<std::string> filesOpened;
    for (const auto& r : records) {
        if ((r.nr == __NR_open || r.nr == __NR_openat) && !r.detail.empty()) {
            std::string status = r.ret >= 0 ? fmt::format("fd={}", r.ret) : "FAILED";
            filesOpened.push_back(fmt::format("  {} ({})", r.detail, status));
        }
    }
    if (!filesOpened.empty()) {
        report.push_back("[Files Opened]");
        for (const auto& f : filesOpened) report.push_back(f);
        report.push_back("");
    }

    // Collect file accesses (access/stat).
    std::vector<std::string> filesAccessed;
    for (const auto& r : records) {
        if (r.nr == __NR_access && !r.detail.empty())
            filesAccessed.push_back(fmt::format("  access(\"{}\") = {}", r.detail, r.ret));
        if (r.nr == __NR_newfstatat && !r.detail.empty())
            filesAccessed.push_back(fmt::format("  stat(\"{}\") = {}", r.detail, r.ret));
    }
    if (!filesAccessed.empty()) {
        report.push_back("[File System Checks]");
        for (const auto& f : filesAccessed) report.push_back(f);
        report.push_back("");
    }

    // Collect readlink calls (often /proc/self/exe).
    for (const auto& r : records) {
        if (r.nr == __NR_readlink && !r.detail.empty()) {
            report.push_back("[Readlink]");
            report.push_back(fmt::format("  readlink(\"{}\") = {}", r.detail, r.ret));
            report.push_back("");
            break;
        }
    }

    // Detect anti-debug: ptrace calls.
    bool hasPtrace = false;
    for (const auto& r : records) {
        if (r.nr == __NR_ptrace) { hasPtrace = true; break; }
    }
    // Detect anti-debug: /proc/self/status reads (TracerPid check).
    bool readsProcStatus = false;
    for (const auto& r : records) {
        if ((r.nr == __NR_open || r.nr == __NR_openat) &&
            r.detail.find("/proc/self/status") != std::string::npos) {
            readsProcStatus = true; break;
        }
    }
    if (hasPtrace || readsProcStatus) {
        report.push_back("[Anti-Debug Detected]");
        if (hasPtrace)
            report.push_back("  ptrace() called — likely debugger detection");
        if (readsProcStatus)
            report.push_back("  Reads /proc/self/status — likely TracerPid check");
        report.push_back("");
    }

    // I/O summary: what did it read from / write to.
    int stdinReads = 0, stdoutWrites = 0, stderrWrites = 0;
    uint64_t totalRead = 0, totalWritten = 0;
    for (const auto& r : records) {
        if (r.nr == __NR_read && r.ret > 0) {
            totalRead += r.ret;
            if ((int)r.args[0] == 0) ++stdinReads;
        }
        if ((r.nr == __NR_write || r.nr == __NR_writev) && r.ret > 0) {
            totalWritten += r.ret;
            if ((int)r.args[0] == 1) ++stdoutWrites;
            if ((int)r.args[0] == 2) ++stderrWrites;
        }
    }
    report.push_back("[I/O Summary]");
    report.push_back(fmt::format("  Total bytes read:    {}", totalRead));
    report.push_back(fmt::format("  Total bytes written: {}", totalWritten));
    if (stdinReads > 0)
        report.push_back(fmt::format("  Reads from stdin: {} calls — expects user input", stdinReads));
    if (stdoutWrites > 0)
        report.push_back(fmt::format("  Writes to stdout: {} calls", stdoutWrites));
    if (stderrWrites > 0)
        report.push_back(fmt::format("  Writes to stderr: {} calls", stderrWrites));
    report.push_back("");

    // Memory mapping summary.
    int mmapCount = 0;
    bool hasRWX = false;
    for (const auto& r : records) {
        if (r.nr == __NR_mmap && r.ret > 0) {
            ++mmapCount;
            int prot = (int)r.args[2];
            if ((prot & 7) == 7) hasRWX = true;  // PROT_READ|WRITE|EXEC
        }
    }
    if (mmapCount > 0) {
        report.push_back("[Memory]");
        report.push_back(fmt::format("  mmap calls: {}", mmapCount));
        if (hasRWX)
            report.push_back("  WARNING: RWX mapping detected — possible self-modifying code");
        report.push_back("");
    }

    // Syscall frequency breakdown.
    std::map<int, int> freq;
    for (const auto& r : records) freq[r.nr]++;

    report.push_back("[Syscall Frequency]");
    std::vector<std::pair<int, int>> sorted(freq.begin(), freq.end());
    std::sort(sorted.begin(), sorted.end(),
              [](auto& a, auto& b) { return a.second > b.second; });
    for (const auto& [nr, cnt] : sorted)
        report.push_back(fmt::format("  nr {:>3}: {:>4}x", nr, cnt));

    m_state.emuStatus.analysisRunning = false;
    m_state.emuStatus.analysisComplete = true;
    m_state.emuStatus.analysisExitCode = m_emulator->exitCode();

    // Smart suggestions based on detected patterns.
    std::vector<std::string> suggestions;

    // Detect "missing arguments" pattern: quick exit + stderr with usage/help.
    if (m_emulator->exitCode() != 0 && stderrWrites > 0) {
        std::string stderrText;
        for (const auto& e : m_emulator->consoleOutput()) {
            if (e.stream == Emulator::ConsoleEntry::Stderr)
                stderrText += e.text;
        }
        std::string lower = stderrText;
        for (char& ch : lower) ch = (char)std::tolower((unsigned char)ch);
        if (lower.find("usage") != std::string::npos ||
            lower.find("help") != std::string::npos ||
            lower.find("argument") != std::string::npos ||
            lower.find("no input") != std::string::npos) {
            suggestions.push_back("Missing arguments — the binary printed a usage message to stderr and exited.");
            // Extract the stderr message for the suggestion.
            std::string trimmed = stderrText;
            while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r'))
                trimmed.pop_back();
            suggestions.push_back(fmt::format("  stderr: \"{}\"", trimmed));
            suggestions.push_back("  Try: re-run with the expected arguments.");
        }
    }

    if (stdinReads > 0) {
        suggestions.push_back("Reads from stdin — the binary expects interactive input (password, key, etc.).");
        suggestions.push_back("  Try: use the Console tab in emulation mode to provide input interactively.");
    }

    // Detect failed file opens.
    std::vector<std::string> failedFiles;
    for (const auto& r : records) {
        if ((r.nr == __NR_open || r.nr == __NR_openat) && r.ret < 0 && !r.detail.empty()) {
            if (r.detail.find("/etc/ld.so") == std::string::npos &&
                r.detail.find("/proc/") == std::string::npos)
                failedFiles.push_back(r.detail);
        }
    }
    if (!failedFiles.empty()) {
        suggestions.push_back("Failed to open files — the binary expects these files to exist:");
        for (const auto& f : failedFiles)
            suggestions.push_back(fmt::format("  {}", f));
    }

    if (hasPtrace)
        suggestions.push_back("Anti-debug: ptrace detected. RDTSC spoofing is enabled to counter timing checks.");

    if (hasRWX)
        suggestions.push_back("RWX memory mapping detected — binary may use self-modifying or packed code.");

    if (!suggestions.empty()) {
        report.push_back("[Suggestions]");
        for (const auto& s : suggestions) report.push_back(s);
        report.push_back("");
    }

    // Console output capture for the report.
    std::string stdoutText, stderrTextFull;
    for (const auto& e : m_emulator->consoleOutput()) {
        if (e.stream == Emulator::ConsoleEntry::Stdout)
            stdoutText += e.text;
        else
            stderrTextFull += e.text;
    }
    if (!stdoutText.empty() || !stderrTextFull.empty()) {
        report.push_back("[Program Output]");
        if (!stdoutText.empty()) {
            report.push_back("  stdout:");
            // Split into lines for readability.
            std::istringstream ss(stdoutText);
            std::string line;
            while (std::getline(ss, line))
                report.push_back(fmt::format("    {}", line));
        }
        if (!stderrTextFull.empty()) {
            report.push_back("  stderr:");
            std::istringstream ss(stderrTextFull);
            std::string line;
            while (std::getline(ss, line))
                report.push_back(fmt::format("    {}", line));
        }
        report.push_back("");
    }

    m_state.emuStatus.analysisRunning = false;
    m_state.emuStatus.analysisComplete = true;
    m_state.emuStatus.analysisExitCode = m_emulator->exitCode();

    log(fmt::format("Analysis complete — {} exited with code {}, {} syscalls recorded.",
                    cmd.path, m_emulator->exitCode(), records.size()));
    publishStopped();
}

void DebugEngine::handleEmuStdin(const std::string& input) {
    if (!m_emulateMode || !m_emulator) {
        log("Not in emulation mode.");
        m_store.update(m_state);
        return;
    }

    m_emulator->feedStdin(input + "\n");

    if (!m_emulator->isWaitingForInput()) {
        // Input was consumed and the process is ready to resume.
        auto wr = m_emulator->cont();
        if (wr.reason == StopReason::Exited) {
            m_state.exited = true;
            m_state.exitCode = wr.exitCode;
            log(fmt::format("Process exited with code {}.", wr.exitCode));
        } else if (wr.reason == StopReason::WaitingForInput) {
            log("Process is waiting for more input...");
        }
    }
    publishStopped();
}

void DebugEngine::emuRefreshMemoryWindow() {
    if (!m_emulator) return;

    Registers regs;
    m_emulator->getRegisters(regs);
    m_state.registers = regs;

    uint64_t base = regs.rip;
    m_state.memoryBase = base;
    auto code = m_emulator->readBuffer(base, kWindowSize);
    m_state.memoryWindow = code;

    uint64_t viewBase = m_disasmViewLen == 0 ? regs.rip : m_disasmViewBase;
    uint64_t viewLen = m_disasmViewLen == 0 ? kDisasmWindowSize : m_disasmViewLen;
    m_state.disasmBase = viewBase;
    m_state.disasmWindow = m_emulator->readBuffer(viewBase, viewLen);

    m_state.stackBase = regs.rsp;
    m_state.stackWindow = m_emulator->readBuffer(regs.rsp, kStackWindowSize);

    m_state.breakpoints.clear();
    m_state.breakpointDetails.clear();
    m_state.hookBreakpoints.clear();
    m_state.hardwareBreakpoints.clear();
    m_state.threadList.clear();
    m_state.callStack.clear();

    m_state.symbols = m_symbols;
    m_state.memoryMap = m_memoryMap;

    DebuggeeState::Frame frame0;
    frame0.pc = regs.rip;
    frame0.frame = regs.rbp;
    frame0.symbol = resolveSymbol(regs.rip);
    m_state.callStack.push_back(frame0);

    DebuggeeState::ThreadInfo ti;
    ti.tid = 1;
    ti.state = "T (emulated)";
    ti.name = "emu-main";
    m_state.threadList.push_back(ti);
}
#endif

} // namespace x64dbgr
