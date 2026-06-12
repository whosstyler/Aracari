#include "core/process.h"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace x64dbgr {

Process::~Process() {
    kill();
}

bool Process::launch(const std::string& path, const std::vector<std::string>& args) {
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }

    if (pid == 0) {
        // Child: become traceable, then exec the target.
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) < 0) {
            _exit(127);
        }
        // Disable ASLR so addresses are stable across runs (mirrors x64dbg's
        // predictable layout and makes debugging far easier).
        personality(ADDR_NO_RANDOMIZE);

        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(path.c_str()));
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

        execvp(path.c_str(), argv.data());
        // execvp only returns on failure.
        _exit(127);
    }

    // Parent: wait for the initial stop caused by execve delivering SIGTRAP.
    m_pid = pid;
    m_alive = true;

    int status = 0;
    if (waitpid(m_pid, &status, 0) < 0) {
        m_alive = false;
        m_pid = -1;
        return false;
    }
    if (!WIFSTOPPED(status)) {
        m_alive = false;
        m_pid = -1;
        return false;
    }

    // Kill the tracee if we (the tracer) die, and stop on exec only.
    ptrace(PTRACE_SETOPTIONS, m_pid, nullptr, (void*) PTRACE_O_EXITKILL);
    return true;
}

bool Process::attach(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) < 0) {
        return false;
    }
    m_pid = pid;
    m_alive = true;

    int status = 0;
    if (waitpid(m_pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        m_alive = false;
        m_pid = -1;
        return false;
    }
    ptrace(PTRACE_SETOPTIONS, m_pid, nullptr, (void*) PTRACE_O_EXITKILL);
    return true;
}

WaitResult Process::wait() {
    WaitResult result;
    if (!m_alive || m_pid <= 0) {
        result.reason = StopReason::None;
        return result;
    }

    int status = 0;
    if (waitpid(m_pid, &status, 0) < 0) {
        m_alive = false;
        result.reason = StopReason::Terminated;
        return result;
    }

    if (WIFEXITED(status)) {
        m_alive = false;
        result.reason = StopReason::Exited;
        result.exitCode = WEXITSTATUS(status);
        return result;
    }
    if (WIFSIGNALED(status)) {
        m_alive = false;
        result.reason = StopReason::Terminated;
        result.signal = WTERMSIG(status);
        return result;
    }
    if (WIFSTOPPED(status)) {
        int sig = WSTOPSIG(status);
        if (sig == SIGTRAP) {
            // The caller distinguishes breakpoint vs single-step using its own
            // context; default to Breakpoint here.
            result.reason = StopReason::Breakpoint;
            result.signal = sig;
        } else {
            result.reason = StopReason::Signal;
            result.signal = sig;
        }
        return result;
    }

    result.reason = StopReason::None;
    return result;
}

bool Process::cont(int signal) {
    if (!m_alive) {
        return false;
    }
    return ptrace(PTRACE_CONT, m_pid, nullptr, (void*) (long) signal) == 0;
}

bool Process::singleStep(int signal) {
    if (!m_alive) {
        return false;
    }
    return ptrace(PTRACE_SINGLESTEP, m_pid, nullptr, (void*) (long) signal) == 0;
}

void Process::kill() {
    if (m_pid > 0 && m_alive) {
        ptrace(PTRACE_KILL, m_pid, nullptr, nullptr);
        ::kill(m_pid, SIGKILL);
        int status = 0;
        waitpid(m_pid, &status, 0);
    }
    m_alive = false;
    m_pid = -1;
}

bool Process::getRegisters(Registers& out) const {
    if (!m_alive) {
        return false;
    }
    user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, m_pid, nullptr, &regs) < 0) {
        return false;
    }
    out = Registers::fromUser(regs);
    return true;
}

bool Process::setRegisters(const Registers& regs) const {
    if (!m_alive) {
        return false;
    }
    user_regs_struct u;
    if (ptrace(PTRACE_GETREGS, m_pid, nullptr, &u) < 0) {
        return false;
    }
    u.rax = regs.rax;
    u.rbx = regs.rbx;
    u.rcx = regs.rcx;
    u.rdx = regs.rdx;
    u.rsi = regs.rsi;
    u.rdi = regs.rdi;
    u.rbp = regs.rbp;
    u.rsp = regs.rsp;
    u.r8 = regs.r8;
    u.r9 = regs.r9;
    u.r10 = regs.r10;
    u.r11 = regs.r11;
    u.r12 = regs.r12;
    u.r13 = regs.r13;
    u.r14 = regs.r14;
    u.r15 = regs.r15;
    u.rip = regs.rip;
    u.eflags = regs.rflags;
    return ptrace(PTRACE_SETREGS, m_pid, nullptr, &u) == 0;
}

bool Process::getRip(uint64_t& rip) const {
    Registers r;
    if (!getRegisters(r)) {
        return false;
    }
    rip = r.rip;
    return true;
}

bool Process::setRip(uint64_t rip) const {
    if (!m_alive) {
        return false;
    }
    user_regs_struct u;
    if (ptrace(PTRACE_GETREGS, m_pid, nullptr, &u) < 0) {
        return false;
    }
    u.rip = rip;
    return ptrace(PTRACE_SETREGS, m_pid, nullptr, &u) == 0;
}

bool Process::getDebugRegister(int index, uint64_t& value) const {
    if (!m_alive || index < 0 || index > 7) {
        return false;
    }
    size_t offset = offsetof(struct user, u_debugreg) + index * sizeof(long);
    errno = 0;
    long v = ptrace(PTRACE_PEEKUSER, m_pid, offset, nullptr);
    if (v == -1 && errno != 0) {
        return false;
    }
    value = (uint64_t) v;
    return true;
}

bool Process::setDebugRegister(int index, uint64_t value) const {
    if (!m_alive || index < 0 || index > 7) {
        return false;
    }
    size_t offset = offsetof(struct user, u_debugreg) + index * sizeof(long);
    return ptrace(PTRACE_POKEUSER, m_pid, offset, (void*) value) == 0;
}

const char* stopReasonName(StopReason reason) {
    switch (reason) {
    case StopReason::None:
        return "none";
    case StopReason::Breakpoint:
        return "breakpoint";
    case StopReason::SingleStep:
        return "single-step";
    case StopReason::Signal:
        return "signal";
    case StopReason::Exited:
        return "exited";
    case StopReason::Terminated:
        return "terminated";
    case StopReason::LaunchFailed:
        return "launch-failed";
    case StopReason::WaitingForInput:
        return "waiting-for-input";
    }
    return "unknown";
}

} // namespace x64dbgr
