#include <algorithm>
#include <cstring>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <sys/syscall.h>

#include "core/emulator.h"
#include "core/symbols.h"
#include "disasm/disassembler.h"

using json = nlohmann::json;
using namespace x64dbgr;

static const char* syscallName(int nr) {
    switch (nr) {
    case 0: return "read"; case 1: return "write"; case 2: return "open";
    case 3: return "close"; case 5: return "fstat"; case 8: return "lseek";
    case 9: return "mmap"; case 10: return "mprotect"; case 11: return "munmap";
    case 12: return "brk"; case 21: return "access"; case 35: return "nanosleep";
    case 56: return "clone"; case 57: return "fork"; case 59: return "execve";
    case 60: return "exit"; case 63: return "uname"; case 79: return "getcwd";
    case 89: return "readlink"; case 101: return "ptrace";
    case 102: return "getuid"; case 104: return "getgid";
    case 107: return "geteuid"; case 108: return "getegid";
    case 158: return "arch_prctl"; case 186: return "gettid";
    case 202: return "futex"; case 218: return "set_tid_address";
    case 228: return "clock_gettime"; case 231: return "exit_group";
    case 257: return "openat"; case 262: return "newfstatat";
    case 302: return "prlimit64"; case 318: return "getrandom";
    case 17: return "pread64"; case 20: return "writev";
    default: return nullptr;
    }
}

class McpServer {
public:
    json handle(const json& request) {
        std::string method = request.value("method", "");
        json id = request.contains("id") ? request["id"] : json(nullptr);

        if (id.is_null() && method.find("notifications/") == 0)
            return json();

        json result;
        try {
            if (method == "initialize")
                result = onInitialize();
            else if (method == "tools/list")
                result = onToolsList();
            else if (method == "tools/call")
                result = onToolCall(request.value("params", json::object()));
            else
                return makeError(id, -32601, "Unknown method: " + method);
        } catch (const std::exception& e) {
            return makeError(id, -32603, std::string("Internal error: ") + e.what());
        }

        json resp;
        resp["jsonrpc"] = "2.0";
        resp["id"] = id;
        resp["result"] = result;
        return resp;
    }

private:
    std::unique_ptr<Emulator> m_emu;
    Disassembler m_disasm;
    std::shared_ptr<SymbolIndex> m_symbols;

    // Named in-memory checkpoints — full emulator state (all mapped memory +
    // registers + brk/mmap + signal handlers + threads), not a fixed range.
    std::map<std::string, Emulator::Snapshot> m_snapshots;

    // helpers

    static json makeError(const json& id, int code, const std::string& msg) {
        return {{"jsonrpc", "2.0"}, {"id", id},
                {"error", {{"code", code}, {"message", msg}}}};
    }

    static json ok(const std::string& text) {
        return {{"content", json::array({{{"type", "text"}, {"text", text}}})}};
    }

    static json err(const std::string& text) {
        return {{"content", json::array({{{"type", "text"}, {"text", text}}})},
                {"isError", true}};
    }

    uint64_t parseAddr(const std::string& s) {
        return std::stoull(s, nullptr, 0);
    }

    std::string hexDump(const std::vector<uint8_t>& data, uint64_t base) {
        std::ostringstream o;
        for (size_t off = 0; off < data.size(); off += 16) {
            o << fmt::format("{:016X}  ", base + off);
            size_t n = std::min<size_t>(16, data.size() - off);
            for (size_t j = 0; j < 16; j++) {
                if (j < n) o << fmt::format("{:02X} ", data[off + j]);
                else       o << "   ";
                if (j == 7) o << " ";
            }
            o << " |";
            for (size_t j = 0; j < n; j++) {
                char c = (char)data[off + j];
                o << (c >= 32 && c < 127 ? c : '.');
            }
            o << "|\n";
        }
        return o.str();
    }

    std::string resolveAddr(uint64_t addr) {
        if (!m_symbols) return "";
        auto hit = m_symbols->resolve(addr);
        return hit.found ? hit.display() : "";
    }

    // protocol handlers

    json onInitialize() {
        return {{"protocolVersion", "2024-11-05"},
                {"capabilities", {{"tools", json::object()}}},
                {"serverInfo", {{"name", "aracari-mcp"}, {"version", "1.0.0"}}}};
    }

    json onToolsList() {
        json tools = json::array();

        auto addTool = [&](const char* name, const char* desc, json schema) {
            tools.push_back({{"name", name}, {"description", desc}, {"inputSchema", schema}});
        };

        auto obj = [](json props, json req = json::array()) {
            json s = {{"type", "object"}, {"properties", props}};
            if (!req.empty()) s["required"] = req;
            return s;
        };

        auto str = [](const char* d) { return json{{"type", "string"}, {"description", d}}; };
        auto integer = [](const char* d) { return json{{"type", "integer"}, {"description", d}}; };
        auto boolean = [](const char* d) { return json{{"type", "boolean"}, {"description", d}}; };

        addTool("load_binary",
            "Load an ELF binary into the x64 CPU emulator. Stops at the dynamic linker entry point. "
            "RDTSC spoofing and syscall tracing are enabled by default.",
            obj({{"path", str("Path to ELF binary")},
                 {"args", {{"type", "array"}, {"items", {{"type", "string"}}}, {"description", "Command-line arguments"}}},
                 {"rdtsc_spoof", boolean("Enable RDTSC spoofing (default true)")},
                 {"syscall_trace", boolean("Enable syscall tracing (default true)")}},
                {"path"}));

        addTool("get_status",
            "Get the current state of the emulated process: stopped/exited/waiting, RIP, instruction count.",
            obj(json::object()));

        addTool("step",
            "Single-step one or more instructions. Returns new RIP, next few disassembled instructions, and stop reason.",
            obj({{"count", integer("Number of instructions to step (default 1, max 10000)")}}));

        addTool("continue_execution",
            "Continue execution until breakpoint, exit, or stdin wait.",
            obj(json::object()));

        addTool("set_breakpoint",
            "Set a software breakpoint at the given address.",
            obj({{"address", str("Hex address e.g. '0x401000'")}}, {"address"}));

        addTool("remove_breakpoint",
            "Remove a breakpoint.",
            obj({{"address", str("Hex address")}}, {"address"}));

        addTool("read_registers",
            "Read all general-purpose registers (RAX-R15, RIP, RFLAGS).",
            obj(json::object()));

        addTool("read_memory",
            "Read memory at the given address. Returns hex dump with ASCII sidebar.",
            obj({{"address", str("Hex address")},
                 {"size", integer("Bytes to read (default 256, max 4096)")}},
                {"address"}));

        addTool("write_memory",
            "Write raw bytes to emulated memory.",
            obj({{"address", str("Hex address")},
                 {"hex_bytes", str("Hex string e.g. '90909090'")}},
                {"address", "hex_bytes"}));

        addTool("disassemble",
            "Disassemble instructions at a given address (default: current RIP). Shows address, hex bytes, mnemonic, and symbol if known.",
            obj({{"address", str("Hex address (default RIP)")},
                 {"count", integer("Number of instructions (default 30, max 200)")}}));

        addTool("get_syscall_log",
            "Get the syscall trace log with names, args, return values, and captured data (filenames, buffer contents).",
            obj({{"last_n", integer("Number of recent entries (default 50)")}}));

        addTool("get_console_output",
            "Get captured stdout and stderr output from the emulated process.",
            obj(json::object()));

        addTool("feed_stdin",
            "Send text to the emulated process's stdin (appends newline). Resumes execution if the process was blocked on input.",
            obj({{"text", str("Text to send")}}, {"text"}));

        addTool("configure",
            "Configure emulator options: RDTSC spoofing, instruction tracing, syscall tracing.",
            obj({{"rdtsc_spoof", boolean("Enable RDTSC spoofing")},
                 {"trace", boolean("Enable instruction tracing")},
                 {"syscall_trace", boolean("Enable syscall tracing")}}));

        addTool("search_memory",
            "Search for a byte pattern or ASCII string in emulated memory.",
            obj({{"pattern", str("Hex string to search for (e.g. 'deadbeef')")},
                 {"ascii", str("ASCII string to search for (alternative to pattern)")},
                 {"start", str("Hex start address")},
                 {"size", integer("Search region size in bytes (default 0x10000)")}},
                {"start"}));

        addTool("analyze_binary",
            "Run the binary to completion under emulation with RDTSC spoofing and syscall tracing. "
            "Produces a behavior report: files opened, I/O, anti-debug detection, console output, and suggestions.",
            obj({{"path", str("Path to ELF binary")},
                 {"args", {{"type", "array"}, {"items", {{"type", "string"}}}, {"description", "Command-line arguments"}}}},
                {"path"}));

        addTool("run_until",
            "Set a temporary breakpoint at the given address and continue execution until it's hit.",
            obj({{"address", str("Hex address to run to")}}, {"address"}));

        addTool("get_stack",
            "Read 8-byte stack entries starting from RSP, with symbol resolution.",
            obj({{"count", integer("Number of 8-byte entries (default 16, max 64)")}}));

        addTool("get_functions",
            "List known function symbols in the loaded binary.",
            obj({{"filter", str("Optional substring filter for function names")}}));

        addTool("write_register",
            "Write a value to a single register. Use to force branches (set RAX=1 to pass a check), "
            "skip code (set RIP past a block), or set up function arguments.",
            obj({{"name", str("Register name: rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,r8-r15,rip,rflags")},
                 {"value", str("Hex value e.g. '0x1' or '0'")}},
                {"name", "value"}));

        addTool("step_over",
            "Step over a call instruction — sets a temporary breakpoint at the instruction after "
            "the call and continues. If RIP is not at a call, single-steps instead.",
            obj(json::object()));

        addTool("step_out",
            "Run until the current function returns. Reads the return address from [RSP] and "
            "sets a temporary breakpoint there.",
            obj(json::object()));

        addTool("get_trace",
            "Get the instruction trace log (must enable tracing first with configure). "
            "Shows recently executed addresses with disassembly.",
            obj({{"last_n", integer("Number of recent entries (default 100, max 5000)")}}));

        addTool("snapshot",
            "Save a named in-memory snapshot of the FULL emulator state (all registers, every mapped "
            "memory page, brk/mmap allocator state, signal handlers, and threads). Use restore to "
            "return to this state later — essential for trying different inputs.",
            obj({{"name", str("Snapshot name (e.g. 'before_check')")}},
                {"name"}));

        addTool("restore",
            "Restore a previously saved snapshot, reverting all registers, memory, and threads to that point.",
            obj({{"name", str("Snapshot name to restore")}},
                {"name"}));

        addTool("save_state",
            "Serialize the full emulator state to a binary file on disk (registers + all memory + "
            "threads + signal handlers). Reload later with load_state, even in a fresh session.",
            obj({{"path", str("File path to write the state to")}},
                {"path"}));

        addTool("load_state",
            "Load emulator state previously written by save_state, replacing the current memory and "
            "registers. A binary must already be loaded so the engine is initialized.",
            obj({{"path", str("File path to read the state from")}},
                {"path"}));

        addTool("get_memory_map",
            "List the emulated process's virtual memory regions: address range, protection "
            "(rwx), and a tag ([image]/[interp]/[heap]/[stack]/mmap). Reserved (PROT_NONE) "
            "regions are marked — the reserve/commit model.",
            obj({}));

        addTool("get_threads",
            "List the emulated threads: tid, current RIP, and state (runnable/blocked/exited), "
            "with the currently-scheduled thread marked.",
            obj({}));

        addTool("find_strings",
            "Find printable ASCII strings (4+ chars) in a memory region. Useful for finding "
            "embedded messages, error strings, format strings, and password hints.",
            obj({{"address", str("Hex start address")},
                 {"size", integer("Region size in bytes (default 0x1000, max 0x100000)")}},
                {"address"}));

        addTool("patch",
            "Patch instructions at an address: NOP out N bytes, or write an unconditional JMP to "
            "a target address. Higher-level than write_memory for common RE tasks.",
            obj({{"address", str("Hex address to patch")},
                 {"nop_count", integer("Number of bytes to NOP (fills with 0x90)")},
                 {"jmp_target", str("Hex address — overwrites with a JMP rel32 to this target")}},
                {"address"}));

        return {{"tools", tools}};
    }

    json onToolCall(const json& params) {
        std::string name = params.value("name", "");
        json args = params.value("arguments", json::object());

        if (name == "load_binary")         return toolLoad(args);
        if (name == "get_status")          return toolStatus(args);
        if (name == "step")                return toolStep(args);
        if (name == "continue_execution")  return toolContinue(args);
        if (name == "set_breakpoint")      return toolSetBp(args);
        if (name == "remove_breakpoint")   return toolRmBp(args);
        if (name == "read_registers")      return toolRegs(args);
        if (name == "read_memory")         return toolReadMem(args);
        if (name == "write_memory")        return toolWriteMem(args);
        if (name == "disassemble")         return toolDisasm(args);
        if (name == "get_syscall_log")     return toolSyscallLog(args);
        if (name == "get_console_output")  return toolConsole(args);
        if (name == "feed_stdin")          return toolStdin(args);
        if (name == "configure")           return toolConfig(args);
        if (name == "search_memory")       return toolSearch(args);
        if (name == "analyze_binary")      return toolAnalyze(args);
        if (name == "run_until")           return toolRunUntil(args);
        if (name == "get_stack")           return toolStack(args);
        if (name == "get_functions")       return toolFunctions(args);
        if (name == "write_register")     return toolWriteReg(args);
        if (name == "step_over")          return toolStepOver(args);
        if (name == "step_out")           return toolStepOut(args);
        if (name == "get_trace")          return toolTrace(args);
        if (name == "snapshot")           return toolSnapshot(args);
        if (name == "restore")            return toolRestore(args);
        if (name == "save_state")         return toolSaveState(args);
        if (name == "load_state")         return toolLoadState(args);
        if (name == "get_memory_map")     return toolMemoryMap(args);
        if (name == "get_threads")        return toolThreads(args);
        if (name == "find_strings")       return toolStrings(args);
        if (name == "patch")              return toolPatch(args);

        return err("Unknown tool: " + name);
    }

    // tool implementations

    json toolLoad(const json& args) {
        std::string path = args["path"];
        std::vector<std::string> cmdArgs;
        if (args.contains("args"))
            for (const auto& a : args["args"])
                cmdArgs.push_back(a.get<std::string>());

        m_emu = std::make_unique<Emulator>();
        m_emu->setRdtscSpoof(args.value("rdtsc_spoof", true));
        m_emu->setSyscallTrace(args.value("syscall_trace", true));
        m_emu->setCaptureOnly(true);

        if (!m_emu->load(path, cmdArgs)) {
            m_emu.reset();
            return err("Failed to load ELF: " + path);
        }

        auto si = SymbolIndex::build(path);
        m_symbols = std::make_shared<SymbolIndex>(std::move(si));

        uint64_t entry = m_emu->entryPoint();
        return ok(fmt::format(
            "Loaded {} — stopped at entry 0x{:X}\n"
            "RDTSC spoof: {}\nSyscall trace: {}\n"
            "Use continue_execution to run, or disassemble/step to inspect.",
            path, entry,
            m_emu->rdtscSpoofEnabled() ? "ON" : "OFF",
            m_emu->syscallTraceEnabled() ? "ON" : "OFF"));
    }

    json toolStatus(const json&) {
        if (!m_emu) return err("No binary loaded. Use load_binary first.");
        std::ostringstream o;
        if (m_emu->hasExited())
            o << fmt::format("Status: EXITED (code {})\n", m_emu->exitCode());
        else if (m_emu->isWaitingForInput())
            o << "Status: WAITING FOR STDIN\n";
        else if (m_emu->isRunning())
            o << "Status: STOPPED\n";
        else
            o << "Status: NOT RUNNING\n";
        uint64_t rip = 0; m_emu->getRip(rip);
        o << fmt::format("RIP: 0x{:X}\n", rip);
        o << fmt::format("Instructions executed: {}\n", m_emu->instructionCount());
        o << fmt::format("Syscall log: {} entries\n", m_emu->syscallLog().size());
        o << fmt::format("RDTSC spoof: {}\n", m_emu->rdtscSpoofEnabled() ? "ON" : "OFF");
        return ok(o.str());
    }

    json toolStep(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->isRunning()) return err("Process not running.");

        int count = std::clamp(args.value("count", 1), 1, 10000);
        WaitResult wr;
        for (int i = 0; i < count; i++) {
            wr = m_emu->step();
            if (wr.reason == StopReason::Exited || wr.reason == StopReason::Terminated)
                break;
        }

        uint64_t rip = 0; m_emu->getRip(rip);
        std::ostringstream o;
        if (wr.reason == StopReason::Exited)
            o << fmt::format("Process exited with code {} after {} steps\n", wr.exitCode, count);
        else
            o << fmt::format("Stepped {} instruction(s)\n", count);
        o << fmt::format("RIP: 0x{:X}", rip);
        auto sym = resolveAddr(rip);
        if (!sym.empty()) o << fmt::format("  <{}>", sym);
        o << "\n";

        auto bytes = m_emu->readBuffer(rip, 64);
        if (!bytes.empty()) {
            auto insns = m_disasm.decode(bytes.data(), bytes.size(), rip, 5);
            o << "\nNext instructions:\n";
            for (const auto& in : insns) {
                auto s = resolveAddr(in.address);
                o << fmt::format("  0x{:X}: {:24s} {}{}\n", in.address, in.bytes, in.text,
                                 s.empty() ? "" : fmt::format("  ; <{}>", s));
            }
        }
        return ok(o.str());
    }

    json toolContinue(const json&) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->isRunning()) return err("Process not running.");

        WaitResult wr = m_emu->cont();
        uint64_t rip = 0; m_emu->getRip(rip);

        std::ostringstream o;
        switch (wr.reason) {
        case StopReason::Exited:
            o << fmt::format("Process exited with code {}.\n", wr.exitCode); break;
        case StopReason::Terminated:
            o << fmt::format("Process terminated by signal {}.\n", wr.signal); break;
        case StopReason::Breakpoint:
            o << fmt::format("Breakpoint hit at 0x{:X}\n", rip); break;
        case StopReason::WaitingForInput:
            o << "Process is waiting for stdin input. Use feed_stdin to provide data.\n"; break;
        default:
            o << fmt::format("Stopped at 0x{:X}\n", rip); break;
        }
        o << fmt::format("Instructions executed: {}\n", m_emu->instructionCount());

        // Show console output if any
        if (!m_emu->consoleOutput().empty()) {
            o << "\nConsole output:\n";
            for (const auto& e : m_emu->consoleOutput()) {
                if (e.stream == Emulator::ConsoleEntry::Stderr)
                    o << "[stderr] ";
                o << e.text;
            }
        }
        return ok(o.str());
    }

    json toolSetBp(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());
        m_emu->addBreakpoint(addr);
        auto sym = resolveAddr(addr);
        return ok(fmt::format("Breakpoint set at 0x{:X}{}", addr,
                              sym.empty() ? "" : fmt::format(" <{}>", sym)));
    }

    json toolRmBp(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());
        if (m_emu->removeBreakpoint(addr))
            return ok(fmt::format("Breakpoint removed at 0x{:X}", addr));
        return err(fmt::format("No breakpoint at 0x{:X}", addr));
    }

    json toolRegs(const json&) {
        if (!m_emu) return err("No binary loaded.");
        Registers r;
        m_emu->getRegisters(r);
        std::ostringstream o;
        o << fmt::format("RAX: 0x{:016X}   RBX: 0x{:016X}\n", r.rax, r.rbx);
        o << fmt::format("RCX: 0x{:016X}   RDX: 0x{:016X}\n", r.rcx, r.rdx);
        o << fmt::format("RSI: 0x{:016X}   RDI: 0x{:016X}\n", r.rsi, r.rdi);
        o << fmt::format("RBP: 0x{:016X}   RSP: 0x{:016X}\n", r.rbp, r.rsp);
        o << fmt::format("R8:  0x{:016X}   R9:  0x{:016X}\n", r.r8, r.r9);
        o << fmt::format("R10: 0x{:016X}   R11: 0x{:016X}\n", r.r10, r.r11);
        o << fmt::format("R12: 0x{:016X}   R13: 0x{:016X}\n", r.r12, r.r13);
        o << fmt::format("R14: 0x{:016X}   R15: 0x{:016X}\n", r.r14, r.r15);
        o << fmt::format("RIP: 0x{:016X}   RFLAGS: 0x{:016X}\n", r.rip, r.rflags);
        return ok(o.str());
    }

    json toolReadMem(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());
        int size = std::clamp(args.value("size", 256), 1, 4096);
        auto data = m_emu->readBuffer(addr, size);
        if (data.empty()) return err(fmt::format("Cannot read memory at 0x{:X}", addr));
        return ok(hexDump(data, addr));
    }

    json toolWriteMem(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());
        std::string hex = args["hex_bytes"].get<std::string>();
        std::vector<uint8_t> bytes;
        for (size_t i = 0; i + 1 < hex.size(); i += 2)
            bytes.push_back((uint8_t)std::stoul(hex.substr(i, 2), nullptr, 16));
        if (m_emu->writeMemory(addr, bytes.data(), bytes.size()))
            return ok(fmt::format("Wrote {} bytes at 0x{:X}", bytes.size(), addr));
        return err(fmt::format("Write failed at 0x{:X}", addr));
    }

    json toolDisasm(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr;
        if (args.contains("address"))
            addr = parseAddr(args["address"].get<std::string>());
        else
            m_emu->getRip(addr);
        int count = std::clamp(args.value("count", 30), 1, 200);
        auto bytes = m_emu->readBuffer(addr, count * 15);
        if (bytes.empty()) return err(fmt::format("Cannot read at 0x{:X}", addr));

        auto insns = m_disasm.decode(bytes.data(), bytes.size(), addr, count);
        std::ostringstream o;
        for (const auto& in : insns) {
            auto sym = resolveAddr(in.address);
            if (!sym.empty()) o << fmt::format("\n{:X} <{}>:\n", in.address, sym);
            o << fmt::format("  0x{:X}:  {:24s} {}\n", in.address, in.bytes, in.text);
        }
        return ok(o.str());
    }

    json toolSyscallLog(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        const auto& log = m_emu->syscallLog();
        int lastN = std::clamp(args.value("last_n", 50), 1, 5000);
        size_t start = log.size() > (size_t)lastN ? log.size() - lastN : 0;

        std::ostringstream o;
        o << fmt::format("Syscall log ({} total, showing last {}):\n\n", log.size(), lastN);
        for (size_t i = start; i < log.size(); i++) {
            // Parse and enrich with name
            const auto& raw = log[i];
            int nr = -1;
            if (raw.size() > 8 && raw.compare(0, 7, "syscall") == 0) {
                size_t p = 7;
                while (p < raw.size() && raw[p] == ' ') p++;
                nr = 0;
                while (p < raw.size() && raw[p] >= '0' && raw[p] <= '9')
                    nr = nr * 10 + (raw[p++] - '0');
            }
            const char* name = syscallName(nr);
            if (name)
                o << fmt::format("{:>4}: {:<16s} {}\n", i, name, raw.substr(raw.find('(')));
            else
                o << fmt::format("{:>4}: {}\n", i, raw);
        }
        return ok(o.str());
    }

    json toolConsole(const json&) {
        if (!m_emu) return err("No binary loaded.");
        const auto& output = m_emu->consoleOutput();
        if (output.empty()) return ok("No console output captured.");
        std::ostringstream o;
        for (const auto& e : output) {
            if (e.stream == Emulator::ConsoleEntry::Stderr) o << "[stderr] ";
            o << e.text;
        }
        return ok(o.str());
    }

    json toolStdin(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        std::string text = args["text"].get<std::string>();
        m_emu->feedStdin(text + "\n");

        if (!m_emu->isWaitingForInput() && m_emu->isRunning()) {
            WaitResult wr = m_emu->cont();
            std::ostringstream o;
            o << fmt::format("Sent '{}\\n' to stdin and resumed.\n", text);
            if (wr.reason == StopReason::Exited)
                o << fmt::format("Process exited with code {}.\n", wr.exitCode);
            else if (wr.reason == StopReason::WaitingForInput)
                o << "Process wants more input.\n";
            else if (wr.reason == StopReason::Breakpoint) {
                uint64_t rip = 0; m_emu->getRip(rip);
                o << fmt::format("Breakpoint at 0x{:X}\n", rip);
            }
            return ok(o.str());
        }
        return ok(fmt::format("Queued '{}' for stdin.", text));
    }

    json toolConfig(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        if (args.contains("rdtsc_spoof"))
            m_emu->setRdtscSpoof(args["rdtsc_spoof"].get<bool>());
        if (args.contains("trace"))
            m_emu->setTrace(args["trace"].get<bool>());
        if (args.contains("syscall_trace"))
            m_emu->setSyscallTrace(args["syscall_trace"].get<bool>());
        return ok(fmt::format("RDTSC spoof: {}\nInstruction trace: {}\nSyscall trace: {}",
            m_emu->rdtscSpoofEnabled() ? "ON" : "OFF",
            m_emu->traceEnabled() ? "ON" : "OFF",
            m_emu->syscallTraceEnabled() ? "ON" : "OFF"));
    }

    json toolSearch(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t start = parseAddr(args["start"].get<std::string>());
        int searchSize = args.value("size", 0x10000);

        std::vector<uint8_t> pattern;
        if (args.contains("ascii")) {
            std::string s = args["ascii"].get<std::string>();
            pattern.assign(s.begin(), s.end());
        } else if (args.contains("pattern")) {
            std::string hex = args["pattern"].get<std::string>();
            for (size_t i = 0; i + 1 < hex.size(); i += 2)
                pattern.push_back((uint8_t)std::stoul(hex.substr(i, 2), nullptr, 16));
        } else {
            return err("Provide either 'pattern' (hex) or 'ascii'.");
        }
        if (pattern.empty()) return err("Empty search pattern.");

        auto region = m_emu->readBuffer(start, searchSize);
        if (region.empty()) return err(fmt::format("Cannot read at 0x{:X}", start));

        std::vector<uint64_t> matches;
        for (size_t i = 0; i + pattern.size() <= region.size() && matches.size() < 100; i++)
            if (memcmp(&region[i], pattern.data(), pattern.size()) == 0)
                matches.push_back(start + i);

        std::ostringstream o;
        o << fmt::format("Searched {} bytes from 0x{:X} for {} byte pattern\n",
                         region.size(), start, pattern.size());
        if (matches.empty()) {
            o << "No matches found.\n";
        } else {
            o << fmt::format("{} match(es):\n", matches.size());
            for (auto a : matches)
                o << fmt::format("  0x{:X}\n", a);
        }
        return ok(o.str());
    }

    json toolAnalyze(const json& args) {
        std::string path = args["path"];
        std::vector<std::string> cmdArgs;
        if (args.contains("args"))
            for (const auto& a : args["args"])
                cmdArgs.push_back(a.get<std::string>());

        auto emu = std::make_unique<Emulator>();
        emu->setRdtscSpoof(true);
        emu->setSyscallTrace(true);
        emu->setAnalysisMode(true);
        emu->setCaptureOnly(true);

        if (!emu->load(path, cmdArgs))
            return err("Failed to load: " + path);

        emu->cont();

        const auto& records = emu->syscallRecords();
        std::ostringstream o;
        o << fmt::format("=== Analysis Report: {} ===\n", path);
        o << fmt::format("Exit code: {}\n", emu->exitCode());
        o << fmt::format("Instructions: {}\n", emu->instructionCount());
        o << fmt::format("Syscalls: {}\n\n", records.size());

        // Files opened
        o << "[Files Opened]\n";
        for (const auto& r : records)
            if ((r.nr == __NR_open || r.nr == __NR_openat) && !r.detail.empty())
                o << fmt::format("  {} ({})\n", r.detail,
                                 r.ret >= 0 ? fmt::format("fd={}", r.ret) : "FAILED");
        o << "\n";

        // Anti-debug
        bool hasPtrace = false, readsProcStatus = false;
        for (const auto& r : records) {
            if (r.nr == __NR_ptrace) hasPtrace = true;
            if ((r.nr == __NR_open || r.nr == __NR_openat) &&
                r.detail.find("/proc/self/status") != std::string::npos)
                readsProcStatus = true;
        }
        if (hasPtrace || readsProcStatus) {
            o << "[Anti-Debug Detected]\n";
            if (hasPtrace) o << "  ptrace() called\n";
            if (readsProcStatus) o << "  Reads /proc/self/status (TracerPid check)\n";
            o << "\n";
        }

        // I/O
        int stdinReads = 0;
        for (const auto& r : records) {
            if (r.nr == __NR_read && (int)r.args[0] == 0 && r.ret > 0) stdinReads++;
        }
        if (stdinReads > 0)
            o << fmt::format("[Stdin] {} read calls — expects user input\n\n", stdinReads);

        // Console output
        std::string stdoutText, stderrText;
        for (const auto& e : emu->consoleOutput()) {
            if (e.stream == Emulator::ConsoleEntry::Stdout)
                stdoutText += e.text;
            else
                stderrText += e.text;
        }
        if (!stdoutText.empty() || !stderrText.empty()) {
            o << "[Program Output]\n";
            if (!stdoutText.empty()) o << "stdout:\n" << stdoutText;
            if (!stderrText.empty()) o << "stderr:\n" << stderrText;
            o << "\n";
        }

        // Suggestions
        o << "[Suggestions]\n";
        if (emu->exitCode() != 0 && !stderrText.empty()) {
            std::string lower = stderrText;
            for (char& c : lower) c = (char)std::tolower((unsigned char)c);
            if (lower.find("usage") != std::string::npos ||
                lower.find("argument") != std::string::npos)
                o << "  Missing arguments — stderr contains usage message. Re-run with correct args.\n";
        }
        if (stdinReads > 0)
            o << "  Reads stdin — use feed_stdin or load_binary with interactive mode.\n";
        if (hasPtrace)
            o << "  Anti-debug detected — RDTSC spoofing is on. ptrace returns -ENOSYS under emulation.\n";
        o << "\n";

        return ok(o.str());
    }

    json toolRunUntil(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->isRunning()) return err("Process not running.");

        uint64_t target = parseAddr(args["address"].get<std::string>());
        bool hadBp = m_emu->hasBreakpoint(target);
        if (!hadBp) m_emu->addBreakpoint(target);
        WaitResult wr = m_emu->cont();
        if (!hadBp) m_emu->removeBreakpoint(target);

        uint64_t rip = 0; m_emu->getRip(rip);
        std::ostringstream o;
        if (wr.reason == StopReason::Breakpoint && rip == target)
            o << fmt::format("Reached 0x{:X}\n", target);
        else if (wr.reason == StopReason::Exited)
            o << fmt::format("Process exited (code {}) before reaching 0x{:X}\n", wr.exitCode, target);
        else if (wr.reason == StopReason::WaitingForInput)
            o << "Waiting for stdin before reaching target.\n";
        else
            o << fmt::format("Stopped at 0x{:X} (different breakpoint)\n", rip);
        o << fmt::format("RIP: 0x{:X}  Instructions: {}\n", rip, m_emu->instructionCount());
        return ok(o.str());
    }

    json toolStack(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        Registers r; m_emu->getRegisters(r);
        int count = std::clamp(args.value("count", 16), 1, 64);
        auto data = m_emu->readBuffer(r.rsp, count * 8);
        if (data.empty()) return err("Cannot read stack.");

        std::ostringstream o;
        o << fmt::format("Stack (RSP = 0x{:X}):\n", r.rsp);
        for (int i = 0; i < count && (size_t)(i * 8 + 7) < data.size(); i++) {
            uint64_t val;
            memcpy(&val, &data[i * 8], 8);
            auto sym = resolveAddr(val);
            o << fmt::format("  [RSP+0x{:02X}] 0x{:016X}{}\n", i * 8, val,
                             sym.empty() ? "" : fmt::format("  <{}>", sym));
        }
        return ok(o.str());
    }

    json toolFunctions(const json& args) {
        if (!m_symbols) return err("No binary loaded with symbols.");
        std::string filter = args.value("filter", "");
        const auto& funcs = m_symbols->functions();

        std::ostringstream o;
        int count = 0;
        for (const auto& f : funcs) {
            if (!filter.empty() && f.name.find(filter) == std::string::npos)
                continue;
            o << fmt::format("  0x{:X}  {}\n", f.address, f.name);
            if (++count >= 200) {
                o << fmt::format("  ... ({} more)\n", funcs.size() - count);
                break;
            }
        }
        if (count == 0)
            o << "No functions found" << (filter.empty() ? ".\n" : " matching filter.\n");
        else
            o << fmt::format("\n{} function(s) listed.\n", count);
        return ok(o.str());
    }

    json toolWriteReg(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        std::string name = args["name"].get<std::string>();
        uint64_t val = parseAddr(args["value"].get<std::string>());

        for (auto& c : name) c = (char)std::tolower((unsigned char)c);

        Registers r;
        m_emu->getRegisters(r);

        if      (name == "rax") r.rax = val;
        else if (name == "rbx") r.rbx = val;
        else if (name == "rcx") r.rcx = val;
        else if (name == "rdx") r.rdx = val;
        else if (name == "rsi") r.rsi = val;
        else if (name == "rdi") r.rdi = val;
        else if (name == "rbp") r.rbp = val;
        else if (name == "rsp") r.rsp = val;
        else if (name == "r8")  r.r8 = val;
        else if (name == "r9")  r.r9 = val;
        else if (name == "r10") r.r10 = val;
        else if (name == "r11") r.r11 = val;
        else if (name == "r12") r.r12 = val;
        else if (name == "r13") r.r13 = val;
        else if (name == "r14") r.r14 = val;
        else if (name == "r15") r.r15 = val;
        else if (name == "rip") { m_emu->setRip(val); return ok(fmt::format("RIP = 0x{:X}", val)); }
        else if (name == "rflags") r.rflags = val;
        else return err("Unknown register: " + name);

        m_emu->setRegisters(r);
        return ok(fmt::format("{} = 0x{:X}", args["name"].get<std::string>(), val));
    }

    json toolStepOver(const json&) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->isRunning()) return err("Process not running.");

        uint64_t rip = 0;
        m_emu->getRip(rip);
        auto bytes = m_emu->readBuffer(rip, 15);
        if (bytes.empty()) return err("Cannot read at RIP.");

        auto insns = m_disasm.decode(bytes.data(), bytes.size(), rip, 1);
        if (insns.empty()) return err("Cannot decode instruction at RIP.");

        if (!insns[0].isCall) {
            return toolStep(json::object());
        }

        uint64_t nextAddr = rip + insns[0].length;

        bool hadBp = m_emu->hasBreakpoint(nextAddr);
        if (!hadBp) m_emu->addBreakpoint(nextAddr);
        WaitResult wr = m_emu->cont();
        if (!hadBp) m_emu->removeBreakpoint(nextAddr);

        m_emu->getRip(rip);
        std::ostringstream o;
        o << fmt::format("Stepped over call to 0x{:X}\n", rip);
        if (wr.reason == StopReason::Exited)
            o << fmt::format("Process exited (code {}) inside the call.\n", wr.exitCode);
        else {
            o << fmt::format("RIP: 0x{:X}", rip);
            auto sym = resolveAddr(rip);
            if (!sym.empty()) o << fmt::format("  <{}>", sym);
            o << "\n";
        }
        return ok(o.str());
    }

    json toolStepOut(const json&) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->isRunning()) return err("Process not running.");

        Registers r;
        m_emu->getRegisters(r);
        uint64_t retAddr = 0;
        if (m_emu->readMemory(r.rsp, &retAddr, 8) != 8)
            return err("Cannot read return address from [RSP].");

        bool hadBp = m_emu->hasBreakpoint(retAddr);
        if (!hadBp) m_emu->addBreakpoint(retAddr);
        WaitResult wr = m_emu->cont();
        if (!hadBp) m_emu->removeBreakpoint(retAddr);

        uint64_t rip = 0;
        m_emu->getRip(rip);
        std::ostringstream o;
        if (wr.reason == StopReason::Exited)
            o << fmt::format("Process exited (code {}) before returning.\n", wr.exitCode);
        else {
            o << fmt::format("Returned to 0x{:X}", rip);
            auto sym = resolveAddr(rip);
            if (!sym.empty()) o << fmt::format("  <{}>", sym);
            o << "\n";
            // Show return value
            m_emu->getRegisters(r);
            o << fmt::format("RAX (return value): 0x{:X}\n", r.rax);
        }
        return ok(o.str());
    }

    json toolTrace(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        if (!m_emu->traceEnabled()) return err("Tracing not enabled. Use configure with trace=true first.");

        const auto& log = m_emu->traceLog();
        if (log.empty()) return ok("Trace log is empty.");

        int lastN = std::clamp(args.value("last_n", 100), 1, 5000);
        size_t start = log.size() > (size_t)lastN ? log.size() - lastN : 0;

        std::ostringstream o;
        o << fmt::format("Instruction trace ({} total, showing last {}):\n\n", log.size(), lastN);
        for (size_t i = start; i < log.size(); i++) {
            o << fmt::format("{:>6}: {}\n", i, log[i]);
        }
        return ok(o.str());
    }

    json toolSnapshot(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        std::string name = args["name"].get<std::string>();

        Emulator::Snapshot snap = m_emu->snapshot();
        size_t pages = snap.pageProt.size();
        size_t bytes = snap.pageData.size();
        m_snapshots[name] = std::move(snap);

        return ok(fmt::format("Snapshot '{}' saved: full register set, {} page(s) "
                              "({} bytes of committed memory), {} signal handler(s), {} thread(s).",
                              name, pages, bytes, m_snapshots[name].sigactions.size(),
                              m_snapshots[name].threads.size()));
    }

    json toolRestore(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        std::string name = args["name"].get<std::string>();

        auto it = m_snapshots.find(name);
        if (it == m_snapshots.end())
            return err("No snapshot named '" + name + "'. Available: " + [&]{
                std::string s;
                for (auto& p : m_snapshots) { if (!s.empty()) s += ", "; s += p.first; }
                return s.empty() ? "(none)" : s;
            }());

        if (!m_emu->restore(it->second))
            return err("Restore failed.");

        return ok(fmt::format("Restored snapshot '{}': registers + {} page(s) of memory.\n"
                              "RIP: 0x{:X}", name, it->second.pageProt.size(),
                              it->second.regs.rip));
    }

    json toolSaveState(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        std::string path = args["path"].get<std::string>();
        if (!m_emu->saveState(path))
            return err("Failed to write state to '" + path + "'.");
        return ok(fmt::format("Emulator state serialized to '{}'.", path));
    }

    json toolLoadState(const json& args) {
        if (!m_emu) return err("No binary loaded (load a binary first to initialize the engine).");
        std::string path = args["path"].get<std::string>();
        if (!m_emu->loadState(path))
            return err("Failed to load state from '" + path + "' (missing or wrong format).");
        Registers r;
        m_emu->getRegisters(r);
        return ok(fmt::format("Emulator state loaded from '{}'.\nRIP: 0x{:X}", path, r.rip));
    }

    json toolMemoryMap(const json&) {
        if (!m_emu) return err("No binary loaded.");
        auto regions = m_emu->memoryMap();
        std::ostringstream o;
        o << fmt::format("Memory map ({} region(s)):\n\n", regions.size());
        o << "  start            end              prot   tag\n";
        for (const auto& r : regions) {
            char p[4] = {(r.prot & 0x1) ? 'r' : '-', (r.prot & 0x2) ? 'w' : '-',
                         (r.prot & 0x4) ? 'x' : '-', '\0'};
            o << fmt::format("  {:016X} {:016X} {}{}   {}\n", r.start, r.end, p,
                             r.reserved() ? " RESV" : "    ", r.tag);
        }
        return ok(o.str());
    }

    json toolThreads(const json&) {
        if (!m_emu) return err("No binary loaded.");
        auto threads = m_emu->threadList();
        static const char* kState[] = {"runnable", "blocked", "exited"};
        std::ostringstream o;
        o << fmt::format("Threads ({}):\n\n", threads.size());
        for (const auto& t : threads) {
            o << fmt::format("  {} tid {:<5} rip=0x{:X}  {}\n",
                             t.current ? '*' : ' ', t.tid, t.rip,
                             t.state >= 0 && t.state < 3 ? kState[t.state] : "?");
        }
        return ok(o.str());
    }

    json toolStrings(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());
        int size = std::clamp(args.value("size", 0x1000), 1, 0x100000);

        auto data = m_emu->readBuffer(addr, size);
        if (data.empty()) return err(fmt::format("Cannot read at 0x{:X}", addr));

        std::ostringstream o;
        o << fmt::format("Strings in 0x{:X}..0x{:X}:\n\n", addr, addr + data.size());

        std::string current;
        uint64_t strStart = 0;
        int count = 0;
        for (size_t i = 0; i <= data.size(); i++) {
            char c = (i < data.size()) ? (char)data[i] : '\0';
            if (c >= 32 && c < 127) {
                if (current.empty()) strStart = addr + i;
                current += c;
            } else {
                if (current.size() >= 4) {
                    o << fmt::format("  0x{:X}: \"{}\"\n", strStart, current);
                    count++;
                }
                current.clear();
            }
        }
        o << fmt::format("\n{} string(s) found.\n", count);
        return ok(o.str());
    }

    json toolPatch(const json& args) {
        if (!m_emu) return err("No binary loaded.");
        uint64_t addr = parseAddr(args["address"].get<std::string>());

        if (args.contains("nop_count")) {
            int n = std::clamp(args["nop_count"].get<int>(), 1, 256);
            std::vector<uint8_t> nops(n, 0x90);
            if (!m_emu->writeMemory(addr, nops.data(), nops.size()))
                return err("Write failed.");
            return ok(fmt::format("NOP'd {} bytes at 0x{:X}", n, addr));
        }

        if (args.contains("jmp_target")) {
            uint64_t target = parseAddr(args["jmp_target"].get<std::string>());
            int32_t rel = (int32_t)((int64_t)target - (int64_t)(addr + 5));
            uint8_t jmp[5] = {0xE9};
            memcpy(jmp + 1, &rel, 4);
            if (!m_emu->writeMemory(addr, jmp, 5))
                return err("Write failed.");
            return ok(fmt::format("Patched JMP at 0x{:X} -> 0x{:X} (rel32: {:+d})", addr, target, rel));
        }

        return err("Specify either nop_count or jmp_target.");
    }
};

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stdin, nullptr, _IONBF, 0);

    McpServer server;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        try {
            auto req = json::parse(line);
            auto resp = server.handle(req);
            if (!resp.is_null()) {
                std::cout << resp.dump() << "\n";
                std::cout.flush();
            }
        } catch (const json::parse_error& e) {
            json err = {{"jsonrpc", "2.0"}, {"id", nullptr},
                        {"error", {{"code", -32700}, {"message", std::string("Parse error: ") + e.what()}}}};
            std::cout << err.dump() << "\n";
            std::cout.flush();
        }
    }
    return 0;
}
