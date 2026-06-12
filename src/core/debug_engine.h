#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "core/breakpoint.h"
#include "core/function_analyzer.h"
#include "core/memory.h"
#include "core/memory_map.h"
#include "core/process.h"
#include "core/symbols.h"
#include "disasm/disassembler.h"
#include "ipc/command_queue.h"
#include "script/lua_engine.h"

#if X64DBGR_HAS_EMULATOR
#include "core/emulator.h"
#endif

namespace x64dbgr {

// The debugger's state machine. Owns the tracee and all ptrace interaction.
//
// Intended to run on a single dedicated thread (see run()). The GUI thread
// communicates with it exclusively through a CommandQueue and reads published
// state from a StateStore.
class DebugEngine {
public:
    DebugEngine(CommandQueue& commands, StateStore& store);

    // Blocking command loop. Returns when a Quit command is processed (or the
    // queue signals shutdown). Run this on the engine thread.
    void run();

    // Size of the memory window published for the disassembly view.
    static constexpr size_t kWindowSize = 256;
    // Size of the stack window published for the stack and dump views.
    static constexpr size_t kStackWindowSize = 256;
    // Default span of the on-demand disassembly window (goto/scroll).
    static constexpr size_t kDisasmWindowSize = 2048;
    // Number of x86-64 hardware debug register slots (DR0-DR3).
    static constexpr int kHwSlots = 4;

private:
    void handleLaunch(const Command& cmd);
    void handleAttach(const Command& cmd);
    void handleContinue();
    void handleStepInto();
    void handleStepOver();
    void handleToggleBreakpoint(uint64_t addr, bool forceAdd, bool forceRemove);
    void handleToggleHardwareBreakpoint(uint64_t addr);
    void handleSetConditionalBreakpoint(uint64_t addr, const std::string& cond);
    void handleSetRegister(const std::string& name, uint64_t value);
    void handleWriteMemory(uint64_t addr, const std::vector<uint8_t>& bytes);
    void handleSetDisasmView(uint64_t addr, uint64_t length);
    void handleSetHook(uint64_t addr, const std::string& script);
    void handleRemoveHook(uint64_t addr);
    void handleRunScript(const std::string& code);
#if X64DBGR_HAS_EMULATOR
    void handleEmulateRun(const Command& cmd);
    void handleEmuConfig(const std::string& config);
    void handleEmuAnalyze(const Command& cmd);
    void handleEmuStdin(const std::string& input);
    void emuRefreshMemoryWindow();
#endif

    // Single-steps past a software breakpoint sitting at the current RIP (if
    // any), keeping it armed afterwards. Returns the wait result of that step,
    // or a None result if there was no breakpoint to step over.
    WaitResult stepOverBreakpointAtRip();

    // After a run/step the tracee stopped: classify SIGTRAP, rewind RIP for a
    // breakpoint hit, and record the stop reason. Returns true if the stop was
    // consumed (e.g. an unmet conditional breakpoint auto-resumed).
    void resolveStop(const WaitResult& wr, StopReason singleStepReason);

    // Evaluates a breakpoint condition like "rax==0x5" against current regs.
    bool evaluateCondition(const std::string& cond);

    // Hardware breakpoint helpers (manage DR0-DR3 + DR7).
    bool armHardware(int slot, uint64_t addr);
    bool disarmHardware(int slot);
    int findHardwareSlot(uint64_t addr) const;

    // Builds the symbol index for the current process and resolves a name.
    void buildSymbols();
    std::string resolveSymbol(uint64_t addr) const;
    void computeCallStack();

    void log(const std::string& message);
    void scriptLog(const std::string& message);
    void syncScriptContext();
    void publishRunning();
    void publishStopped();
    void refreshMemoryWindow();
    void afterStart(const std::string& label);

    CommandQueue& m_commands;
    StateStore& m_store;

    Process m_process;
    Memory m_memory{-1};
    BreakpointManager m_breakpoints{&m_memory};
    Disassembler m_disasm;

    std::array<uint64_t, kHwSlots> m_hwSlots{}; // addr per DR slot, 0 == free
    std::shared_ptr<const SymbolIndex> m_symbols;
    std::shared_ptr<const MemoryMap> m_memoryMap;
    ScriptEngine m_script;

    // GUI-requested disassembly view (0 length == follow RIP).
    uint64_t m_disasmViewBase = 0;
    uint64_t m_disasmViewLen = 0;

#if X64DBGR_HAS_EMULATOR
    std::unique_ptr<Emulator> m_emulator;
    bool m_emulateMode = false;
#endif

    DebuggeeState m_state;
    bool m_quit = false;
};

} // namespace x64dbgr
