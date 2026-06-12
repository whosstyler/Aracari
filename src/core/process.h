#pragma once

#include <string>
#include <sys/types.h>
#include <vector>

#include "core/registers.h"

namespace x64dbgr {

// Why a stopped process reported via waitpid. Maps the waitpid status into a
// debugger-meaningful reason.
enum class StopReason {
    None,            // not stopped (e.g. still running, or not started)
    Breakpoint,      // SIGTRAP attributed to a software breakpoint / initial stop
    SingleStep,      // SIGTRAP from PTRACE_SINGLESTEP
    Signal,          // some other signal delivered to the debuggee
    Exited,          // the process exited normally
    Terminated,      // the process was killed by a signal
    LaunchFailed,    // fork/exec failed
    WaitingForInput, // emulator: process read stdin but buffer is empty
};

// The result of waiting on the debuggee after a run/step/continue.
struct WaitResult {
    StopReason reason = StopReason::None;
    int signal = 0;   // signal number when reason == Signal/Terminated
    int exitCode = 0; // exit code when reason == Exited
};

// Owns a single traced child process launched via fork + PTRACE_TRACEME.
//
// All ptrace/waitpid calls on a tracee must come from the thread that started
// tracing, so a Process instance is intended to live on the engine thread only.
class Process {
public:
    Process() = default;
    ~Process();

    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    // Launches `path` with `args` (argv[0] is set to `path`), stopping at the
    // first instruction (the post-execve SIGTRAP). Returns false on failure.
    bool launch(const std::string& path, const std::vector<std::string>& args = {});

    // Attaches to an already-running process via PTRACE_ATTACH and waits for it
    // to stop. Returns false on failure.
    bool attach(pid_t pid);

    bool isRunning() const { return m_pid > 0 && m_alive; }
    pid_t pid() const { return m_pid; }

    // Blocks until the tracee stops or exits, classifying the status.
    WaitResult wait();

    // Resumes the tracee (PTRACE_CONT). `signal` is delivered to the tracee.
    bool cont(int signal = 0);

    // Executes a single instruction (PTRACE_SINGLESTEP).
    bool singleStep(int signal = 0);

    // Kills the tracee and reaps it.
    void kill();

    bool getRegisters(Registers& out) const;
    bool setRegisters(const Registers& regs) const;

    // Reads/writes the program counter directly (used for breakpoint rewind).
    bool getRip(uint64_t& rip) const;
    bool setRip(uint64_t rip) const;

    // Debug-register access (x86-64 DR0-DR7) via PTRACE_POKEUSER/PEEKUSER, used
    // for hardware breakpoints. `index` is 0..7.
    bool getDebugRegister(int index, uint64_t& value) const;
    bool setDebugRegister(int index, uint64_t value) const;

private:
    pid_t m_pid = -1;
    bool m_alive = false;
};

const char* stopReasonName(StopReason reason);

} // namespace x64dbgr
