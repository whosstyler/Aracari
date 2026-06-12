#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <vector>

#include "core/process.h"
#include "core/registers.h"

struct uc_struct;
typedef struct uc_struct uc_engine;

namespace x64dbgr {

class Emulator {
public:
    Emulator();
    ~Emulator();

    Emulator(const Emulator&) = delete;
    Emulator& operator=(const Emulator&) = delete;

    bool load(const std::string& path, const std::vector<std::string>& args = {});

    bool isRunning() const { return m_alive && !m_exited; }
    bool hasExited() const { return m_exited; }
    int exitCode() const { return m_exitCode; }

    WaitResult step();
    WaitResult cont();
    void kill();

    bool getRegisters(Registers& out) const;
    bool setRegisters(const Registers& regs);
    bool getRip(uint64_t& rip) const;
    bool setRip(uint64_t rip);

    size_t readMemory(uint64_t addr, void* out, size_t len) const;
    bool writeMemory(uint64_t addr, const void* data, size_t len);
    std::vector<uint8_t> readBuffer(uint64_t addr, size_t len) const;

    bool addBreakpoint(uint64_t addr);
    bool removeBreakpoint(uint64_t addr);
    bool hasBreakpoint(uint64_t addr) const;
    void clearBreakpoints();

    void setCondition(uint64_t addr, const std::string& cond);
    std::string conditionOf(uint64_t addr) const;
    void setScript(uint64_t addr, const std::string& script);
    std::string scriptOf(uint64_t addr) const;

    uint64_t entryPoint() const { return m_progEntry; }
    const std::string& progPath() const { return m_progPath; }

    // RDTSC spoofing: when enabled, RDTSC returns a controlled monotonic
    // counter with small deltas so timing checks always pass.
    void setRdtscSpoof(bool enabled) { m_spoofRdtsc = enabled; }
    bool rdtscSpoofEnabled() const { return m_spoofRdtsc; }

    // Instruction tracing: when enabled, hookCode records every executed
    // address into a ring buffer accessible via traceLog().
    void setTrace(bool enabled) { m_traceEnabled = enabled; }
    bool traceEnabled() const { return m_traceEnabled; }
    const std::vector<std::string>& traceLog() const { return m_traceLog; }
    void clearTrace() { m_traceLog.clear(); }

    // Syscall tracing: when enabled, dispatchSyscall logs each call.
    void setSyscallTrace(bool enabled) { m_traceSyscalls = enabled; }
    bool syscallTraceEnabled() const { return m_traceSyscalls; }
    const std::vector<std::string>& syscallLog() const { return m_syscallLog; }
    void clearSyscallLog() { m_syscallLog.clear(); }

    // Total instructions executed since load (for stats / progress).
    uint64_t instructionCount() const { return m_insnCount; }

    // A snapshot of one emulated thread for the threads view.
    struct ThreadInfo {
        int tid = 0;
        uint64_t rip = 0;
        int state = 0;       // 0 runnable, 1 blocked (futex), 2 exited
        bool current = false;
    };
    std::vector<ThreadInfo> threadList() const;

    // Structured syscall record for analysis.
    struct SyscallRecord {
        int nr = 0;
        uint64_t args[3] = {};
        int64_t ret = 0;
        std::string detail;  // e.g. filename for open, fd for read/write
    };
    const std::vector<SyscallRecord>& syscallRecords() const { return m_syscallRecords; }

    // Console I/O: captures stdout/stderr output and provides stdin input.
    struct ConsoleEntry {
        enum Stream { Stdout, Stderr };
        Stream stream;
        std::string text;
    };
    const std::vector<ConsoleEntry>& consoleOutput() const { return m_consoleOutput; }
    void clearConsole() { m_consoleOutput.clear(); }

    // Feed data to the emulated process's stdin. When the process reads from
    // fd 0 and the buffer is empty, emulation stops with WaitingForInput.
    void feedStdin(const std::string& data);
    bool isWaitingForInput() const { return m_waitingForInput; }

    // In analysis mode, stdin reads return EOF immediately.
    void setAnalysisMode(bool on) { m_analysisMode = on; }

    // Capture-only mode: stdout/stderr writes are captured to the console
    // buffer but NOT forwarded to host fd 1/2. Essential when the emulator
    // runs inside the MCP server (whose stdout is the JSON-RPC transport).
    void setCaptureOnly(bool on) { m_captureOnly = on; }

    // A contiguous mapped virtual-memory region with Linux PROT_* semantics.
    // prot == 0 (PROT_NONE) models a "reserved" region (Windows MEM_RESERVE
    // analog): the address space is claimed but any access faults until a
    // subsequent mprotect "commits" it by granting R/W/X.
    struct MemRegion {
        uint64_t start = 0;
        uint64_t end = 0;   // exclusive
        int prot = 0;       // Linux PROT_READ|WRITE|EXEC bits; 0 == reserved
        std::string tag;    // "[stack]", "[heap]", "[image]", "mmap", ...
        bool reserved() const { return (prot & 0x7) == 0; }
    };
    // Coalesced view of all currently mapped pages, ordered by address.
    std::vector<MemRegion> memoryMap() const;

    // Strict memory mode: when on, an access to an unmapped page faults
    // (surfacing genuine wild-pointer bugs) instead of being silently
    // auto-mapped. Stack auto-grow still works. Default off, preserving the
    // permissive behavior the dynamic loader relies on.
    void setStrictMemory(bool on) { m_strictMemory = on; }
    bool strictMemory() const { return m_strictMemory; }

    // Installed disposition for one signal (Linux equivalent of Windows SEH).
    struct SigAction {
        uint64_t handler = 0;   // 0 == SIG_DFL, 1 == SIG_IGN, else guest addr
        uint64_t flags = 0;     // SA_SIGINFO, SA_ONSTACK, SA_RESTORER, ...
        uint64_t restorer = 0;  // trampoline that invokes rt_sigreturn
        uint64_t mask = 0;
    };
    enum class ThreadState { Runnable, Blocked, Exited };
    struct Thread {
        int tid = 0;
        Registers regs;             // saved GP/RIP/RFLAGS when not running
        uint64_t fsBase = 0;        // per-thread TLS base
        ThreadState state = ThreadState::Runnable;
        uint64_t clearChildTid = 0; // futex woken (and zeroed) on thread exit
        uint64_t futexAddr = 0;     // when Blocked: the futex word waited on
        uint32_t futexVal = 0;
    };

    // A full point-in-time capture of the emulator: registers, every mapped
    // page's contents + protection, allocator/brk state, signal handlers, and
    // the thread table. Backs both fast in-memory checkpoints (snapshot/restore)
    // and on-disk serialization (saveState/loadState).
    struct Snapshot {
        Registers regs;
        uint64_t fsBase = 0;
        std::map<uint64_t, int> pageProt;
        std::map<uint64_t, std::string> pageTag;
        std::vector<uint8_t> pageData;   // kPageSize bytes per uc-mapped page, in pageProt order
        uint64_t brkBase = 0, brkCurrent = 0, mmapNext = 0;
        std::map<int, SigAction> sigactions;
        std::vector<Thread> threads;
        int curThread = 0, nextTid = 2;
        bool multithreaded = false;
        bool exited = false;
        int exitCode = 0;
    };
    // Fast in-memory checkpoint of the entire emulator state, and its inverse.
    Snapshot snapshot() const;
    bool restore(const Snapshot& snap);
    // Serialize / reload a snapshot to/from a binary file on disk.
    bool saveState(const std::string& path) const;
    bool loadState(const std::string& path);

private:
    static void hookSyscall(uc_engine* uc, void* user_data);
    static void hookCode(uc_engine* uc, uint64_t address, uint32_t size, void* user_data);
    static bool hookMemUnmapped(uc_engine* uc, int type, uint64_t address,
                                int size, int64_t value, void* user_data);
    static bool hookMemProt(uc_engine* uc, int type, uint64_t address,
                            int size, int64_t value, void* user_data);
    static void hookInsn_rdtsc(uc_engine* uc, void* user_data);
    static int hookInsn_cpuid(uc_engine* uc, void* user_data);

    void dispatchSyscall();

    struct ElfLoadResult {
        uint64_t entry = 0;
        uint64_t phdrAddr = 0;
        uint16_t phNum = 0;
        uint16_t phEntSize = 0;
        uint64_t loadBias = 0;
        uint64_t brkBase = 0;
    };
    bool loadElfSegments(const std::string& path, uint64_t reqBase, ElfLoadResult& res,
                         const char* tag);
    void setupStack(const std::string& path, const std::vector<std::string>& args,
                    const ElfLoadResult& prog, const ElfLoadResult& interp);
    // Maps [addr, addr+size) with the given Linux PROT_* bits, skipping pages
    // already mapped. tag (optional) labels the pages for memoryMap().
    bool mapRegion(uint64_t addr, size_t size,
                   int prot = PROT_READ | PROT_WRITE | PROT_EXEC, const char* tag = nullptr);
    // Like mapRegion but forces the protection of pages that are already mapped
    // (used by mmap/MAP_FIXED and mprotect, which must override existing prot).
    void mapForce(uint64_t addr, size_t size, int prot, const char* tag);
    std::string readCString(uint64_t addr, size_t maxLen = 4096) const;
    void writeStatBuf(uint64_t addr, const struct ::stat& st);

    int64_t sysRead(int fd, uint64_t buf, uint64_t count);
    int64_t sysWrite(int fd, uint64_t buf, uint64_t count);
    int64_t sysOpen(uint64_t path, int flags, int mode);
    int64_t sysClose(int fd);
    int64_t sysFstat(int fd, uint64_t statBuf);
    int64_t sysLseek(int fd, int64_t off, int whence);
    int64_t sysMmap(uint64_t addr, uint64_t len, int prot, int flags, int fd, int64_t off);
    int64_t sysMprotect(uint64_t addr, uint64_t len, int prot);
    int64_t sysMunmap(uint64_t addr, uint64_t len);
    int64_t sysBrk(uint64_t addr);
    int64_t sysPread64(int fd, uint64_t buf, uint64_t count, int64_t off);
    int64_t sysAccess(uint64_t path, int mode);
    int64_t sysUname(uint64_t buf);
    int64_t sysGetcwd(uint64_t buf, uint64_t size);
    int64_t sysReadlink(uint64_t path, uint64_t buf, uint64_t bufsiz);
    int64_t sysArchPrctl(int code, uint64_t addr);
    int64_t sysClockGettime(int clockId, uint64_t tp);
    int64_t sysOpenat(int dirfd, uint64_t path, int flags, int mode);
    int64_t sysNewfstatat(int dirfd, uint64_t path, uint64_t statBuf, int flags);
    int64_t sysPrlimit64(int pid, int resource, uint64_t newLim, uint64_t oldLim);
    int64_t sysGetrandom(uint64_t buf, uint64_t len, int flags);

    // Signal handling (Linux equivalent of Windows SEH)
    int64_t sysRtSigaction(int signum, uint64_t act, uint64_t oldact);
    int64_t sysRtSigreturn();
    int64_t sysSigaltstack(uint64_t ss, uint64_t oldss);
    // Builds a signal frame on the (alt) stack and redirects RIP to the guest's
    // handler. Returns false if no catchable handler is installed (the caller
    // then terminates the process with the signal).
    bool deliverSignal(int sig);

    // Threading (round-robin scheduler over a shared address space)
    int64_t sysClone(uint64_t flags, uint64_t childStack, uint64_t ptid,
                     uint64_t ctid, uint64_t tls);
    int64_t sysClone3(uint64_t argsPtr, uint64_t size);  // modern glibc path
    WaitResult contMulti();             // scheduler loop (>1 thread)
    void saveThreadContext(int idx);    // uc -> m_threads[idx]
    void switchToThread(int idx);       // m_threads[idx] -> uc
    int pickNextRunnable(int after) const;  // round-robin, -1 if none
    int wakeFutex(uint64_t addr, int count);

    uc_engine* m_uc = nullptr;
    bool m_alive = false;
    bool m_exited = false;
    int m_exitCode = 0;
    bool m_stepping = false;

    std::set<uint64_t> m_breakpoints;
    std::map<uint64_t, std::string> m_conditions;
    std::map<uint64_t, std::string> m_scripts;
    bool m_hitBreakpoint = false;

    std::map<int, int> m_fdTable;
    int m_nextFd = 3;

    // Installed signal handlers, alternate signal stack, and the last CPU
    // fault address (filled by the memory hooks, consumed by deliverSignal).
    std::map<int, SigAction> m_sigactions;
    uint64_t m_altStackSp = 0;
    uint64_t m_altStackSize = 0;
    bool m_altStackSet = false;
    uint64_t m_lastFaultAddr = 0;
    bool m_lastFaultWrite = false;
    // Set by sysRtSigreturn so cont()'s loop restarts emulation at the
    // register state restored from the signal frame (rather than treating the
    // clean uc_emu_stop as process completion). m_resumeRip carries the RIP to
    // resume at, because the post-SYSCALL RIP advance clobbers the uc's RIP.
    bool m_sigreturnPending = false;
    uint64_t m_resumeRip = 0;

    // Thread scheduler state. m_threads is empty until the first thread-creating
    // clone(), at which point m_multithreaded turns on and cont() switches to
    // the round-robin scheduler. The single-thread fast path is untouched.
    std::vector<Thread> m_threads;
    int m_curThread = 0;
    int m_nextTid = 2;          // tid 1 is the main thread
    bool m_multithreaded = false;
    bool m_threadYielded = false;  // current thread blocked/yielded this quantum
    bool m_threadExited = false;   // current thread called exit (not exit_group)

    uint64_t m_brkBase = 0;
    uint64_t m_brkCurrent = 0;
    uint64_t m_mmapNext = 0x7f0010000000ULL;

    // Per-page bookkeeping for the virtual memory manager. m_pageProt holds the
    // Linux PROT_* bits of every mapped page (membership == "is mapped");
    // m_pageTag sparsely labels pages for the memoryMap() view.
    std::map<uint64_t, int> m_pageProt;
    std::map<uint64_t, std::string> m_pageTag;
    bool m_strictMemory = false;
    uint64_t m_fsBase = 0;

    uint64_t m_progEntry = 0;
    std::string m_progPath;

    // RDTSC spoofing
    bool m_spoofRdtsc = true;
    uint64_t m_fakeTsc = 0x10000000ULL;

    // Instruction tracing
    bool m_traceEnabled = false;
    std::vector<std::string> m_traceLog;
    uint64_t m_insnCount = 0;

    // Syscall tracing
    bool m_traceSyscalls = false;
    std::vector<std::string> m_syscallLog;
    std::vector<SyscallRecord> m_syscallRecords;

    // Console I/O
    std::vector<ConsoleEntry> m_consoleOutput;
    std::string m_stdinBuffer;
    bool m_waitingForInput = false;
    bool m_analysisMode = false;
    bool m_captureOnly = false;

    // Saved read(0) parameters for resuming after stdin input arrives.
    uint64_t m_pendingReadBuf = 0;
    uint64_t m_pendingReadCount = 0;
};

} // namespace x64dbgr
