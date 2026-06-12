#pragma once

#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <vector>

#include "core/memory_map.h"
#include "core/process.h"
#include "core/registers.h"
#include "core/symbols.h"

namespace x64dbgr {

// Commands flow GUI thread -> engine thread.
enum class CommandType {
    Launch,
    Attach,
    Continue,
    StepInto,
    StepOver,
    ToggleBreakpoint,
    AddBreakpoint,
    RemoveBreakpoint,
    ToggleHardwareBreakpoint,
    SetConditionalBreakpoint,
    SetRegister,
    WriteMemory,
    SetDisasmView, // request a disassembly window at an arbitrary base
    SetHook,       // attach a Lua hook script to a breakpoint at `address`
    RemoveHook,    // detach the hook (and remove the breakpoint) at `address`
    RunScript,     // run an ad-hoc Lua chunk in the console
    EmulateRun,    // launch a target under Unicorn CPU emulation
    EmuConfig,     // configure emulator: text = "rdtsc on/off", "trace on/off", etc.
    EmuAnalyze,    // run binary to completion under emulation, produce behavior report
    EmuStdin,      // feed text to emulated process's stdin (text field)
    Stop,
    Quit,
};

struct Command {
    CommandType type;
    std::string path;              // for Launch
    std::vector<std::string> args; // for Launch
    uint64_t address = 0;          // for breakpoint / memory / view commands
    pid_t pid = 0;                 // for Attach
    std::string text;              // register name / condition / hook+console script
    uint64_t value = 0;            // for SetRegister
    std::vector<uint8_t> bytes;    // for WriteMemory
    uint64_t length = 0;           // for SetDisasmView
};

// A thread-safe MPSC command queue. The GUI pushes; the engine pops (blocking).
class CommandQueue {
public:
    void push(Command cmd) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_queue.push(std::move(cmd));
        }
        m_cv.notify_one();
    }

    // Blocks until a command is available, then returns it.
    Command waitPop() {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return !m_queue.empty(); });
        Command cmd = std::move(m_queue.front());
        m_queue.pop();
        return cmd;
    }

    // Non-blocking pop. Returns false if empty.
    bool tryPop(Command& out) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_queue.empty()) {
            return false;
        }
        out = std::move(m_queue.front());
        m_queue.pop();
        return true;
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::queue<Command> m_queue;
};

// A point-in-time snapshot of the debuggee, published by the engine and read by
// the GUI each frame. The memory window is a chunk centered before/around RIP
// so the disassembly view can decode it without touching the tracee directly.
struct DebuggeeState {
    bool launched = false;
    bool running = false; // true while the tracee is executing (not stopped)
    bool exited = false;
    bool emulateMode = false; // running under Unicorn CPU emulation
    pid_t pid = 0;        // tracee PID (for GUI-side memory reads)
    int exitCode = 0;
    StopReason lastStop = StopReason::None;

    Registers registers;

    uint64_t memoryBase = 0;       // runtime address of memoryWindow[0]
    std::vector<uint8_t> memoryWindow; // raw bytes for disassembly

    uint64_t stackBase = 0;            // runtime address of stackWindow[0] (== RSP)
    std::vector<uint8_t> stackWindow;  // raw bytes at the stack pointer

    // On-demand disassembly window, served at an arbitrary base (goto/scroll).
    uint64_t disasmBase = 0;
    std::vector<uint8_t> disasmWindow;

    std::vector<uint64_t> breakpoints;      // sorted addresses of software bps
    std::vector<uint64_t> hardwareBreakpoints; // sorted addresses of hw bps
    std::vector<uint64_t> hookBreakpoints;     // sorted addresses carrying a hook

    // One call-stack frame: program counter + the frame's base pointer.
    struct Frame {
        uint64_t pc = 0;
        uint64_t frame = 0;
        std::string symbol;
    };
    std::vector<Frame> callStack;

    // Immutable symbol index for the current process (shared, cheap to copy).
    std::shared_ptr<const SymbolIndex> symbols;

    // Memory map regions for the Memory Map view.
    std::shared_ptr<const MemoryMap> memoryMap;

    // Breakpoint details for the Breakpoints view.
    struct BreakpointInfo {
        uint64_t address = 0;
        enum Type { Software, Hardware, Hook } type = Software;
        std::string symbol;
        std::string condition;
    };
    std::vector<BreakpointInfo> breakpointDetails;

    // Thread list for the Threads view.
    struct ThreadInfo {
        pid_t tid = 0;
        std::string state; // R/S/D/T/Z
        std::string name;
    };
    std::vector<ThreadInfo> threadList;

    std::vector<std::string> log;       // human-readable log lines
    std::vector<std::string> scriptLog; // Lua console / hook output

    // Emulator live state (only populated in emulateMode).
    struct EmuStatus {
        bool rdtscSpoof = true;
        bool traceEnabled = false;
        bool syscallTraceEnabled = false;
        uint64_t insnCount = 0;
        std::vector<std::string> traceLog;
        std::vector<std::string> syscallLog;

        // Console I/O (stdout/stderr captured from emulated writes).
        struct ConsoleLine {
            bool isStderr = false;
            std::string text;
        };
        std::vector<ConsoleLine> consoleOutput;
        bool waitingForInput = false;

        // Analysis results (populated by EmuAnalyze).
        bool analysisComplete = false;
        bool analysisRunning = false;
        int analysisExitCode = 0;
        std::vector<std::string> analysisReport;
    };
    EmuStatus emuStatus;
};

// Mutex-protected holder for the latest DebuggeeState. The engine calls
// update(); the GUI calls snapshot() once per frame.
class StateStore {
public:
    void update(const DebuggeeState& state) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_state = state;
    }

    DebuggeeState snapshot() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_state;
    }

private:
    mutable std::mutex m_mutex;
    DebuggeeState m_state;
};

} // namespace x64dbgr
