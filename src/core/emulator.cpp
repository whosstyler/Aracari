#include "core/emulator.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <fmt/format.h>
#include <unicorn/unicorn.h>

namespace x64dbgr {

static constexpr uint64_t kPageSize = 4096;
static constexpr uint64_t kPageMask = ~(kPageSize - 1);
static uint64_t pageAlign(uint64_t a) { return a & kPageMask; }
static uint64_t pageUp(uint64_t a) { return (a + kPageSize - 1) & kPageMask; }

static constexpr uint64_t kStackTop  = 0x7fffffffe000ULL;
static constexpr uint64_t kStackSize = 0x200000;
static constexpr uint64_t kStackBase = kStackTop - kStackSize;

// Maximum stack auto-growth window below the initial stack base. Faults within
// this range (in strict mode) are treated as legitimate stack growth.
static constexpr uint64_t kStackGrowMax = 8 * 1024 * 1024;  // 8 MiB

// Instructions a thread runs before the round-robin scheduler preempts it.
static constexpr uint64_t kQuantum = 50000;

// Linux PROT_READ/WRITE/EXEC are numerically identical to UC_PROT_READ/WRITE/
// EXEC (1/2/4), so the low three bits translate directly; PROT_NONE -> 0.
static uint32_t toUcProt(int prot) { return (uint32_t)(prot & 0x7); }

// Maps a Unicorn execution error to the Linux signal a real kernel would raise,
// or 0 if the error isn't a deliverable CPU exception.
static int faultToSignal(uc_err err) {
    switch (err) {
    case UC_ERR_READ_UNMAPPED:
    case UC_ERR_WRITE_UNMAPPED:
    case UC_ERR_FETCH_UNMAPPED:
    case UC_ERR_READ_PROT:
    case UC_ERR_WRITE_PROT:
    case UC_ERR_FETCH_PROT:
        return SIGSEGV;
    case UC_ERR_READ_UNALIGNED:
    case UC_ERR_WRITE_UNALIGNED:
    case UC_ERR_FETCH_UNALIGNED:
        return SIGBUS;
    case UC_ERR_INSN_INVALID:
        return SIGILL;
    default:
        return 0;
    }
}

Emulator::Emulator() {
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &m_uc);
    if (err != UC_ERR_OK) { m_uc = nullptr; return; }
    // Advertise a modern CPU so glibc's ISA level check passes.
    uc_ctl_set_cpu_model(m_uc, UC_CPU_X86_BROADWELL);
}

Emulator::~Emulator() {
    for (auto& [fd, hostFd] : m_fdTable)
        if (fd >= 3 && hostFd >= 0) ::close(hostFd);
    if (m_uc) { uc_close(m_uc); m_uc = nullptr; }
}

void Emulator::kill() {
    if (m_uc) uc_emu_stop(m_uc);
    for (auto& [fd, hostFd] : m_fdTable)
        if (fd >= 3 && hostFd >= 0) ::close(hostFd);
    m_fdTable.clear();
    m_alive = false;
    m_exited = true;
}

bool Emulator::mapRegion(uint64_t addr, size_t size, int prot, const char* tag) {
    if (!m_uc || size == 0) return false;
    uint64_t start = pageAlign(addr);
    uint64_t end = pageUp(addr + size);
    for (uint64_t p = start; p < end; p += kPageSize) {
        if (m_pageProt.count(p)) continue;  // already mapped — leave prot as is
        if (uc_mem_map(m_uc, p, kPageSize, toUcProt(prot)) != UC_ERR_OK) return false;
        m_pageProt[p] = prot;
        if (tag) m_pageTag[p] = tag;
    }
    return true;
}

void Emulator::mapForce(uint64_t addr, size_t size, int prot, const char* tag) {
    if (!m_uc || size == 0) return;
    uint64_t start = pageAlign(addr);
    uint64_t end = pageUp(addr + size);
    uint32_t uprot = toUcProt(prot);

    // Issue one uc call per contiguous run of pages needing the same operation.
    // Per-page uc_mem_map/protect each flush Unicorn's translation cache, so a
    // page-at-a-time loop over a multi-thousand-page region effectively hangs.
    // Kinds: 0 = map new, 1 = re-protect mapped, 2 = unmap (decommit to NONE),
    // -1 = no uc op (reserve a page that isn't mapped).
    uint64_t runStart = 0, runLen = 0;
    int runKind = -2;
    auto flush = [&]() {
        if (runLen == 0) return;
        if (runKind == 0) uc_mem_map(m_uc, runStart, runLen, uprot);
        else if (runKind == 1) uc_mem_protect(m_uc, runStart, runLen, uprot);
        else if (runKind == 2) uc_mem_unmap(m_uc, runStart, runLen);
        runLen = 0;
    };
    for (uint64_t p = start; p < end; p += kPageSize) {
        auto it = m_pageProt.find(p);
        bool ucMapped = (it != m_pageProt.end()) && ((it->second & 0x7) != 0);
        int kind = (uprot == 0) ? (ucMapped ? 2 : -1) : (ucMapped ? 1 : 0);
        if (kind != runKind || runStart + runLen != p) {
            flush();
            runStart = p;
            runKind = kind;
        }
        if (kind >= 0) runLen += kPageSize;
        m_pageProt[p] = prot;
        if (tag) m_pageTag[p] = tag;
    }
    flush();
}

std::vector<Emulator::MemRegion> Emulator::memoryMap() const {
    std::vector<MemRegion> out;
    for (const auto& [page, prot] : m_pageProt) {
        auto tagIt = m_pageTag.find(page);
        const std::string tag = tagIt != m_pageTag.end() ? tagIt->second : std::string{};
        // Coalesce with the previous region when contiguous and identical.
        if (!out.empty() && out.back().end == page &&
            out.back().prot == prot && out.back().tag == tag) {
            out.back().end = page + kPageSize;
        } else {
            out.push_back({page, page + kPageSize, prot, tag});
        }
    }
    return out;
}

std::string Emulator::readCString(uint64_t addr, size_t maxLen) const {
    std::string s;
    for (size_t i = 0; i < maxLen; ++i) {
        uint8_t c = 0;
        if (uc_mem_read(m_uc, addr + i, &c, 1) != UC_ERR_OK || c == 0) break;
        s += (char)c;
    }
    return s;
}

void Emulator::writeStatBuf(uint64_t addr, const struct ::stat& st) {
    uint8_t buf[144] = {};
    std::memcpy(buf + 0, &st.st_dev, 8);
    std::memcpy(buf + 8, &st.st_ino, 8);
    std::memcpy(buf + 16, &st.st_nlink, 8);
    uint32_t m = st.st_mode; std::memcpy(buf + 24, &m, 4);
    uint32_t u = st.st_uid;  std::memcpy(buf + 28, &u, 4);
    uint32_t g = st.st_gid;  std::memcpy(buf + 32, &g, 4);
    std::memcpy(buf + 40, &st.st_rdev, 8);
    int64_t sz = st.st_size;     std::memcpy(buf + 48, &sz, 8);
    int64_t bk = st.st_blksize;  std::memcpy(buf + 56, &bk, 8);
    int64_t bl = st.st_blocks;   std::memcpy(buf + 64, &bl, 8);
    uint64_t at = st.st_atime; std::memcpy(buf + 72, &at, 8);
    uint64_t mt = st.st_mtime; std::memcpy(buf + 88, &mt, 8);
    uint64_t ct = st.st_ctime; std::memcpy(buf + 104, &ct, 8);
    uc_mem_write(m_uc, addr, buf, sizeof(buf));
}

static std::string readInterpreter(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    Elf64_Ehdr eh;
    f.read(reinterpret_cast<char*>(&eh), sizeof(eh));
    if (!f || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) return {};
    std::vector<Elf64_Phdr> ph(eh.e_phnum);
    f.seekg(eh.e_phoff);
    f.read(reinterpret_cast<char*>(ph.data()), eh.e_phnum * sizeof(Elf64_Phdr));
    for (const auto& p : ph) {
        if (p.p_type == PT_INTERP && p.p_filesz > 0) {
            std::string s(p.p_filesz, '\0');
            f.seekg(p.p_offset);
            f.read(s.data(), p.p_filesz);
            while (!s.empty() && s.back() == '\0') s.pop_back();
            return s;
        }
    }
    return {};
}

bool Emulator::loadElfSegments(const std::string& path, uint64_t reqBase,
                               ElfLoadResult& res, const char* tag) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;

    Elf64_Ehdr eh;
    f.read(reinterpret_cast<char*>(&eh), sizeof(eh));
    if (!f || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64)
        return false;

    res.entry = eh.e_entry;
    res.phEntSize = eh.e_phentsize;
    res.phNum = eh.e_phnum;

    std::vector<Elf64_Phdr> phdrs(eh.e_phnum);
    f.seekg(eh.e_phoff);
    f.read(reinterpret_cast<char*>(phdrs.data()), eh.e_phnum * sizeof(Elf64_Phdr));
    if (!f) return false;

    uint64_t bias = 0;
    if (eh.e_type == ET_DYN) {
        uint64_t minAddr = UINT64_MAX;
        for (const auto& p : phdrs)
            if (p.p_type == PT_LOAD && p.p_vaddr < minAddr) minAddr = p.p_vaddr;
        if (reqBase == 0) reqBase = 0x555555554000ULL;
        bias = reqBase - pageAlign(minAddr);
    }
    res.loadBias = bias;
    res.entry += bias;

    uint64_t maxAddr = 0;
    for (const auto& p : phdrs) {
        if (p.p_type != PT_LOAD) continue;
        uint64_t va = p.p_vaddr + bias;
        // Loader segments are mapped RWX so the dynamic linker's relocations and
        // any self-modifying code in the target work without us having to model
        // every mprotect the loader performs. W^X is enforced for explicit
        // mmap/mprotect calls and in strict mode instead.
        if (!mapRegion(va, p.p_memsz, PROT_READ | PROT_WRITE | PROT_EXEC, tag)) return false;
        if (p.p_filesz > 0) {
            std::vector<uint8_t> data(p.p_filesz);
            f.seekg(p.p_offset);
            f.read(reinterpret_cast<char*>(data.data()), p.p_filesz);
            uc_mem_write(m_uc, va, data.data(), data.size());
        }
        if (va + p.p_memsz > maxAddr) maxAddr = va + p.p_memsz;
    }

    res.phdrAddr = 0;
    for (const auto& p : phdrs) {
        if (p.p_type == PT_PHDR) { res.phdrAddr = p.p_vaddr + bias; break; }
    }
    if (res.phdrAddr == 0) {
        for (const auto& p : phdrs) {
            if (p.p_type == PT_LOAD && eh.e_phoff >= p.p_offset &&
                eh.e_phoff < p.p_offset + p.p_filesz) {
                res.phdrAddr = p.p_vaddr + bias + (eh.e_phoff - p.p_offset);
                break;
            }
        }
    }

    res.brkBase = pageUp(maxAddr);
    return true;
}

void Emulator::setupStack(const std::string& path,
                           const std::vector<std::string>& args,
                           const ElfLoadResult& prog,
                           const ElfLoadResult& interp) {
    mapRegion(kStackBase, kStackSize, PROT_READ | PROT_WRITE, "[stack]");
    uint64_t sp = kStackTop - 8;

    auto writeStr = [&](const std::string& s) -> uint64_t {
        sp -= s.size() + 1;
        uc_mem_write(m_uc, sp, s.c_str(), s.size() + 1);
        return sp;
    };

    sp = (sp - 16) & ~0xFULL;
    uint64_t randAddr = sp;
    uint8_t rnd[16] = {0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0xBA,0xBE,
                       0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0};
    uc_mem_write(m_uc, sp, rnd, 16);

    uint64_t platAddr = writeStr("x86_64");

    std::vector<uint64_t> argvPtrs;
    argvPtrs.push_back(writeStr(path));
    for (const auto& a : args) argvPtrs.push_back(writeStr(a));
    uint64_t execfnAddr = argvPtrs[0];

    std::vector<uint64_t> envpPtrs;
    envpPtrs.push_back(writeStr("HOME=/tmp"));
    envpPtrs.push_back(writeStr("PATH=/usr/bin:/bin"));

    sp &= ~0xFULL;

    struct Aux { uint64_t type, val; };
    std::vector<Aux> auxv = {
        {3,  prog.phdrAddr},
        {4,  prog.phEntSize},
        {5,  prog.phNum},
        {6,  kPageSize},
        {7,  interp.entry ? interp.loadBias : 0},
        {8,  0},
        {9,  prog.entry},
        {11, 1000}, {12, 1000}, {13, 1000}, {14, 1000},
        {15, platAddr},
        {17, 100},
        {23, 0},
        {25, randAddr},
        {31, execfnAddr},
        {0,  0},
    };

    size_t words = 1 + argvPtrs.size() + 1 + envpPtrs.size() + 1 + auxv.size() * 2;
    sp -= words * 8;
    sp &= ~0xFULL;

    uint64_t cur = sp;
    auto w64 = [&](uint64_t v) { uc_mem_write(m_uc, cur, &v, 8); cur += 8; };

    w64(argvPtrs.size());
    for (uint64_t p : argvPtrs) w64(p);
    w64(0);
    for (uint64_t p : envpPtrs) w64(p);
    w64(0);
    for (const auto& a : auxv) { w64(a.type); w64(a.val); }

    uc_reg_write(m_uc, UC_X86_REG_RSP, &sp);
}

bool Emulator::load(const std::string& path, const std::vector<std::string>& args) {
    if (!m_uc) return false;

    m_progPath = path;
    m_alive = true;
    m_exited = false;
    m_exitCode = 0;
    m_hitBreakpoint = false;
    m_stepping = false;
    m_breakpoints.clear();
    m_conditions.clear();
    m_scripts.clear();
    m_pageProt.clear();
    m_pageTag.clear();
    m_sigactions.clear();
    m_altStackSet = false;
    m_altStackSp = m_altStackSize = 0;
    m_lastFaultAddr = 0;
    m_threads.clear();
    m_curThread = 0;
    m_nextTid = 2;
    m_multithreaded = false;
    m_threadYielded = false;
    m_threadExited = false;
    m_fdTable.clear();
    m_fsBase = 0;

    m_fdTable[0] = STDIN_FILENO;
    m_fdTable[1] = STDOUT_FILENO;
    m_fdTable[2] = STDERR_FILENO;
    m_nextFd = 3;

    ElfLoadResult prog{};
    if (!loadElfSegments(path, 0, prog, "[image]")) return false;
    m_progEntry = prog.entry;

    ElfLoadResult interp{};
    std::string interpPath = readInterpreter(path);
    if (!interpPath.empty()) {
        if (!loadElfSegments(interpPath, 0x7f0001000000ULL, interp, "[interp]"))
            return false;
    }

    m_brkBase = prog.brkBase;
    m_brkCurrent = m_brkBase;
    m_mmapNext = 0x7f0010000000ULL;

    setupStack(path, args, prog, interp);

    uint64_t start = interpPath.empty() ? prog.entry : interp.entry;
    uc_reg_write(m_uc, UC_X86_REG_RIP, &start);

    uc_hook h;
    uc_hook_add(m_uc, &h, UC_HOOK_INSN, (void*)hookSyscall, this,
                1, 0, UC_X86_INS_SYSCALL);
    uc_hook_add(m_uc, &h, UC_HOOK_CODE, (void*)hookCode, this, 1, 0);
    uc_hook_add(m_uc, &h, UC_HOOK_MEM_UNMAPPED, (void*)hookMemUnmapped, this, 1, 0);
    uc_hook_add(m_uc, &h, UC_HOOK_MEM_PROT, (void*)hookMemProt, this, 1, 0);

    // Intercept RDTSC/RDTSCP for spoofing and CPUID for control.
    uc_hook_add(m_uc, &h, UC_HOOK_INSN, (void*)hookInsn_rdtsc, this,
                1, 0, UC_X86_INS_RDTSC);
    uc_hook_add(m_uc, &h, UC_HOOK_INSN, (void*)hookInsn_cpuid, this,
                1, 0, UC_X86_INS_CPUID);

    m_insnCount = 0;
    m_traceLog.clear();
    m_syscallLog.clear();

    return true;
}

WaitResult Emulator::step() {
    WaitResult wr;
    if (!m_alive || m_exited) { wr.reason = StopReason::None; return wr; }

    uint64_t rip;
    uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);

    m_stepping = true;
    m_hitBreakpoint = false;

    uc_err err = uc_emu_start(m_uc, rip, 0, 0, 1);
    m_stepping = false;

    if (m_exited) {
        wr.reason = StopReason::Exited;
        wr.exitCode = m_exitCode;
        m_alive = false;
        return wr;
    }
    if (err != UC_ERR_OK && err != UC_ERR_FETCH_UNMAPPED) {
        // Deliver to a guest handler if one is installed; the next step resumes
        // at the handler entry. Otherwise terminate with the signal.
        int sig = faultToSignal(err);
        if (sig && deliverSignal(sig)) {
            wr.reason = StopReason::SingleStep;
            return wr;
        }
        uint64_t failRip;
        uc_reg_read(m_uc, UC_X86_REG_RIP, &failRip);
        fprintf(stderr, "[emu] Unicorn error at RIP=0x%lx: %s\n",
                (unsigned long)failRip, uc_strerror(err));
        wr.reason = StopReason::Terminated;
        wr.signal = sig ? sig : 11;
        m_exitCode = 128 + wr.signal;
        m_alive = false;
        m_exited = true;
        return wr;
    }
    wr.reason = StopReason::SingleStep;
    return wr;
}

WaitResult Emulator::cont() {
    WaitResult wr;
    if (!m_alive || m_exited) { wr.reason = StopReason::None; return wr; }

    if (m_multithreaded) return contMulti();

    m_waitingForInput = false;

    uint64_t rip;
    uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);

    // If RIP is sitting on a breakpoint, single-step past it first so we
    // don't immediately re-hit the same breakpoint.
    if (m_breakpoints.count(rip)) {
        m_stepping = true;
        m_hitBreakpoint = false;
        uc_emu_start(m_uc, rip, 0, 0, 1);
        if (m_exited) { wr.reason = StopReason::Exited; wr.exitCode = m_exitCode; m_alive = false; return wr; }
        uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);
    }

    m_stepping = false;
    m_hitBreakpoint = false;

    for (;;) {
        m_sigreturnPending = false;
        uc_err err = uc_emu_start(m_uc, rip, 0, 0, 0);

        if (m_exited) {
            wr.reason = StopReason::Exited;
            wr.exitCode = m_exitCode;
            m_alive = false;
            return wr;
        }
        if (m_waitingForInput) {
            wr.reason = StopReason::WaitingForInput;
            return wr;
        }
        if (m_hitBreakpoint) {
            wr.reason = StopReason::Breakpoint;
            return wr;
        }
        if (m_sigreturnPending) {
            // A signal handler returned; resume at the restored register state.
            // Use the saved RIP — the uc's RIP was clobbered by the post-SYSCALL
            // advance after the rt_sigreturn trampoline.
            rip = m_resumeRip;
            continue;
        }
        if (m_multithreaded) {
            // A clone() created the first additional thread during this run and
            // the main thread has since blocked/yielded/exited. Save its context
            // and hand execution to the round-robin scheduler.
            saveThreadContext(m_curThread);
            return contMulti();
        }
        if (err == UC_ERR_OK) {
            wr.reason = StopReason::None;
            return wr;
        }

        // A CPU fault. If the guest installed a catchable handler, deliver the
        // signal and resume at the handler; otherwise terminate the process.
        int sig = faultToSignal(err);
        if (sig && deliverSignal(sig)) {
            uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);
            continue;
        }

        uint64_t failRip;
        uc_reg_read(m_uc, UC_X86_REG_RIP, &failRip);
        fprintf(stderr, "[emu] Unicorn error at RIP=0x%lx: %s\n",
                (unsigned long)failRip, uc_strerror(err));
        wr.reason = StopReason::Terminated;
        wr.signal = sig ? sig : 11;
        m_exitCode = 128 + wr.signal;
        m_alive = false;
        m_exited = true;
        return wr;
    }
}

bool Emulator::getRegisters(Registers& out) const {
    if (!m_uc) return false;
    uc_reg_read(m_uc, UC_X86_REG_RAX, &out.rax);
    uc_reg_read(m_uc, UC_X86_REG_RBX, &out.rbx);
    uc_reg_read(m_uc, UC_X86_REG_RCX, &out.rcx);
    uc_reg_read(m_uc, UC_X86_REG_RDX, &out.rdx);
    uc_reg_read(m_uc, UC_X86_REG_RSI, &out.rsi);
    uc_reg_read(m_uc, UC_X86_REG_RDI, &out.rdi);
    uc_reg_read(m_uc, UC_X86_REG_RBP, &out.rbp);
    uc_reg_read(m_uc, UC_X86_REG_RSP, &out.rsp);
    uc_reg_read(m_uc, UC_X86_REG_R8,  &out.r8);
    uc_reg_read(m_uc, UC_X86_REG_R9,  &out.r9);
    uc_reg_read(m_uc, UC_X86_REG_R10, &out.r10);
    uc_reg_read(m_uc, UC_X86_REG_R11, &out.r11);
    uc_reg_read(m_uc, UC_X86_REG_R12, &out.r12);
    uc_reg_read(m_uc, UC_X86_REG_R13, &out.r13);
    uc_reg_read(m_uc, UC_X86_REG_R14, &out.r14);
    uc_reg_read(m_uc, UC_X86_REG_R15, &out.r15);
    uc_reg_read(m_uc, UC_X86_REG_RIP, &out.rip);
    uc_reg_read(m_uc, UC_X86_REG_EFLAGS, &out.rflags);
    return true;
}

bool Emulator::setRegisters(const Registers& r) {
    if (!m_uc) return false;
    uc_reg_write(m_uc, UC_X86_REG_RAX, &r.rax);
    uc_reg_write(m_uc, UC_X86_REG_RBX, &r.rbx);
    uc_reg_write(m_uc, UC_X86_REG_RCX, &r.rcx);
    uc_reg_write(m_uc, UC_X86_REG_RDX, &r.rdx);
    uc_reg_write(m_uc, UC_X86_REG_RSI, &r.rsi);
    uc_reg_write(m_uc, UC_X86_REG_RDI, &r.rdi);
    uc_reg_write(m_uc, UC_X86_REG_RBP, &r.rbp);
    uc_reg_write(m_uc, UC_X86_REG_RSP, &r.rsp);
    uc_reg_write(m_uc, UC_X86_REG_R8,  &r.r8);
    uc_reg_write(m_uc, UC_X86_REG_R9,  &r.r9);
    uc_reg_write(m_uc, UC_X86_REG_R10, &r.r10);
    uc_reg_write(m_uc, UC_X86_REG_R11, &r.r11);
    uc_reg_write(m_uc, UC_X86_REG_R12, &r.r12);
    uc_reg_write(m_uc, UC_X86_REG_R13, &r.r13);
    uc_reg_write(m_uc, UC_X86_REG_R14, &r.r14);
    uc_reg_write(m_uc, UC_X86_REG_R15, &r.r15);
    uc_reg_write(m_uc, UC_X86_REG_RIP, &r.rip);
    uc_reg_write(m_uc, UC_X86_REG_EFLAGS, &r.rflags);
    return true;
}

bool Emulator::getRip(uint64_t& rip) const {
    if (!m_uc) return false;
    return uc_reg_read(m_uc, UC_X86_REG_RIP, &rip) == UC_ERR_OK;
}

bool Emulator::setRip(uint64_t rip) {
    if (!m_uc) return false;
    return uc_reg_write(m_uc, UC_X86_REG_RIP, &rip) == UC_ERR_OK;
}

size_t Emulator::readMemory(uint64_t addr, void* out, size_t len) const {
    if (!m_uc || len == 0) return 0;
    if (uc_mem_read(m_uc, addr, out, len) == UC_ERR_OK) return len;
    // Try reading byte-by-byte to handle partial reads
    auto* dst = static_cast<uint8_t*>(out);
    size_t done = 0;
    while (done < len) {
        if (uc_mem_read(m_uc, addr + done, dst + done, 1) != UC_ERR_OK) break;
        ++done;
    }
    return done;
}

bool Emulator::writeMemory(uint64_t addr, const void* data, size_t len) {
    if (!m_uc || len == 0) return false;
    return uc_mem_write(m_uc, addr, data, len) == UC_ERR_OK;
}

std::vector<uint8_t> Emulator::readBuffer(uint64_t addr, size_t len) const {
    std::vector<uint8_t> buf(len);
    size_t n = readMemory(addr, buf.data(), len);
    buf.resize(n);
    return buf;
}

bool Emulator::addBreakpoint(uint64_t addr) {
    m_breakpoints.insert(addr);
    return true;
}

bool Emulator::removeBreakpoint(uint64_t addr) {
    m_breakpoints.erase(addr);
    m_conditions.erase(addr);
    m_scripts.erase(addr);
    return true;
}

bool Emulator::hasBreakpoint(uint64_t addr) const {
    return m_breakpoints.count(addr) > 0;
}

void Emulator::clearBreakpoints() {
    m_breakpoints.clear();
    m_conditions.clear();
    m_scripts.clear();
}

void Emulator::setCondition(uint64_t addr, const std::string& cond) {
    if (cond.empty()) m_conditions.erase(addr);
    else m_conditions[addr] = cond;
}

std::string Emulator::conditionOf(uint64_t addr) const {
    auto it = m_conditions.find(addr);
    return it != m_conditions.end() ? it->second : std::string{};
}

void Emulator::setScript(uint64_t addr, const std::string& script) {
    if (script.empty()) m_scripts.erase(addr);
    else m_scripts[addr] = script;
}

std::string Emulator::scriptOf(uint64_t addr) const {
    auto it = m_scripts.find(addr);
    return it != m_scripts.end() ? it->second : std::string{};
}

void Emulator::hookSyscall(uc_engine*, void* user_data) {
    static_cast<Emulator*>(user_data)->dispatchSyscall();
}

void Emulator::hookCode(uc_engine* uc, uint64_t address, uint32_t size, void* user_data) {
    auto* self = static_cast<Emulator*>(user_data);
    ++self->m_insnCount;

    if (self->m_traceEnabled) {
        constexpr size_t kMaxTrace = 10000;
        if (self->m_traceLog.size() < kMaxTrace) {
            uint8_t buf[16] = {};
            size_t n = std::min((uint32_t)sizeof(buf), size);
            uc_mem_read(uc, address, buf, n);
            char hex[48];
            int pos = 0;
            for (size_t i = 0; i < n && pos < 44; ++i)
                pos += std::snprintf(hex + pos, sizeof(hex) - pos, "%02x ", buf[i]);
            if (pos > 0) hex[pos - 1] = '\0';
            self->m_traceLog.push_back(
                fmt::format("0x{:x}: {}", address, hex));
        }
    }

    if (self->m_stepping) return;
    if (!self->m_breakpoints.empty() && self->m_breakpoints.count(address)) {
        self->m_hitBreakpoint = true;
        uc_emu_stop(uc);
    }
}

void Emulator::hookInsn_rdtsc(uc_engine* uc, void* user_data) {
    auto* self = static_cast<Emulator*>(user_data);
    if (self->m_spoofRdtsc) {
        // Return a monotonically increasing counter with small, realistic deltas
        // (~50-200 cycles per instruction — looks like bare metal)
        self->m_fakeTsc += 73;
        uint32_t lo = (uint32_t)(self->m_fakeTsc & 0xFFFFFFFF);
        uint32_t hi = (uint32_t)(self->m_fakeTsc >> 32);
        uc_reg_write(uc, UC_X86_REG_RAX, &lo);
        uc_reg_write(uc, UC_X86_REG_RDX, &hi);
    }
    // If not spoofing, Unicorn's default RDTSC behavior applies
}

int Emulator::hookInsn_cpuid(uc_engine* uc, void* user_data) {
    (void)user_data;
    uint32_t eax, ecx_in;
    uc_reg_read(uc, UC_X86_REG_EAX, &eax);
    uc_reg_read(uc, UC_X86_REG_ECX, &ecx_in);

    // Pass through the host's real CPUID so glibc sees the correct ISA
    // features, then strip bits that Unicorn can't back at runtime.
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid"
                     : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(eax), "c"(ecx_in));

    if (eax == 1) {
        c &= ~(1u << 31); // hypervisor bit — hide VM
        // Unicorn's QEMU TCG doesn't set up CR4.OSXSAVE / XCR0 for AVX
        // state, so xgetbv faults if code thinks AVX is available.
        // Strip XSAVE/OSXSAVE/AVX/FMA/F16C so nothing tries xgetbv.
        c &= ~(1u << 26); // XSAVE
        c &= ~(1u << 27); // OSXSAVE
        c &= ~(1u << 28); // AVX
        c &= ~(1u << 12); // FMA
        c &= ~(1u << 29); // F16C
    }
    if (eax == 7 && ecx_in == 0) {
        // Strip AVX2 and AVX-512 from extended features.
        b &= ~(1u << 5);  // AVX2
        b &= ~(1u << 16); // AVX-512F
        b &= ~(1u << 17); // AVX-512DQ
        b &= ~(1u << 26); // AVX-512PF
        b &= ~(1u << 27); // AVX-512ER
        b &= ~(1u << 28); // AVX-512CD
        b &= ~(1u << 30); // AVX-512BW
        b &= ~(1u << 31); // AVX-512VL
    }
    if (eax == 0x40000000)
        a = b = c = d = 0; // hide hypervisor brand

    uc_reg_write(uc, UC_X86_REG_RAX, &a);
    uc_reg_write(uc, UC_X86_REG_RBX, &b);
    uc_reg_write(uc, UC_X86_REG_RCX, &c);
    uc_reg_write(uc, UC_X86_REG_RDX, &d);
    return 1; // skip Unicorn's native CPUID
}

bool Emulator::hookMemUnmapped(uc_engine* uc, int type, uint64_t address,
                                int, int64_t, void* user_data) {
    auto* self = static_cast<Emulator*>(user_data);
    self->m_lastFaultAddr = address;
    self->m_lastFaultWrite = (type == UC_MEM_WRITE_UNMAPPED);
    uint64_t page = pageAlign(address);
    if (self->m_pageProt.count(page)) return false;  // mapped (e.g. PROT_NONE) -> real fault

    // In strict mode, only legitimate stack growth is auto-mapped; everything
    // else faults so genuine wild-pointer bugs surface (handled as a signal).
    if (self->m_strictMemory) {
        bool stackGrow = address < kStackTop && address >= kStackTop - kStackGrowMax;
        if (!stackGrow) return false;
    }

    int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
    if (uc_mem_map(uc, page, kPageSize, toUcProt(prot)) == UC_ERR_OK) {
        self->m_pageProt[page] = prot;
        return true;
    }
    return false;
}

// Protection violation (write to RO page, exec NX, etc). Record the fault and
// deny so uc_emu_start returns an error that step()/cont() turn into a signal.
bool Emulator::hookMemProt(uc_engine*, int type, uint64_t address,
                           int, int64_t, void* user_data) {
    auto* self = static_cast<Emulator*>(user_data);
    self->m_lastFaultAddr = address;
    self->m_lastFaultWrite = (type == UC_MEM_WRITE_PROT);
    return false;
}

void Emulator::dispatchSyscall() {
    uint64_t nr, rdi, rsi, rdx, r10, r8, r9;
    uc_reg_read(m_uc, UC_X86_REG_RAX, &nr);
    uc_reg_read(m_uc, UC_X86_REG_RDI, &rdi);
    uc_reg_read(m_uc, UC_X86_REG_RSI, &rsi);
    uc_reg_read(m_uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(m_uc, UC_X86_REG_R10, &r10);
    uc_reg_read(m_uc, UC_X86_REG_R8, &r8);
    uc_reg_read(m_uc, UC_X86_REG_R9, &r9);

    int64_t ret = -ENOSYS;

    switch (nr) {
    case __NR_read:        ret = sysRead((int)rdi, rsi, rdx); break;
    case __NR_write:       ret = sysWrite((int)rdi, rsi, rdx); break;
    case __NR_open:        ret = sysOpen(rdi, (int)rsi, (int)rdx); break;
    case __NR_close:       ret = sysClose((int)rdi); break;
    case __NR_stat:        // fallthrough — path-based stat
    case __NR_lstat: {
        std::string p = readCString(rdi);
        struct ::stat st;
        int r = (nr == __NR_lstat) ? ::lstat(p.c_str(), &st) : ::stat(p.c_str(), &st);
        if (r < 0) ret = -errno; else { writeStatBuf(rsi, st); ret = 0; }
        break;
    }
    case __NR_fstat:       ret = sysFstat((int)rdi, rsi); break;
    case __NR_lseek:       ret = sysLseek((int)rdi, (int64_t)rsi, (int)rdx); break;
    case __NR_mmap:        ret = sysMmap(rdi, rsi, (int)rdx, (int)r10, (int)r8, (int64_t)r9); break;
    case __NR_mprotect:    ret = sysMprotect(rdi, rsi, (int)rdx); break;
    case __NR_munmap:      ret = sysMunmap(rdi, rsi); break;
    case __NR_brk:         ret = sysBrk(rdi); break;
    case __NR_rt_sigaction: ret = sysRtSigaction((int)rdi, rsi, rdx); break;
    case __NR_rt_sigprocmask: ret = 0; break;
    case __NR_rt_sigreturn:
        sysRtSigreturn();  // restores regs + stops emulation; do not clobber RAX
        return;
    case __NR_ioctl:       ret = -ENOTTY; break;
    case __NR_pread64:     ret = sysPread64((int)rdi, rsi, rdx, (int64_t)r10); break;
    case __NR_pwrite64: {
        auto it = m_fdTable.find((int)rdi);
        if (it == m_fdTable.end()) { ret = -EBADF; break; }
        std::vector<uint8_t> buf(std::min(rdx, (uint64_t)0x100000));
        uc_mem_read(m_uc, rsi, buf.data(), buf.size());
        ssize_t n = ::pwrite(it->second, buf.data(), buf.size(), (off_t)r10);
        ret = n < 0 ? -errno : n;
        break;
    }
    case __NR_access:      ret = sysAccess(rdi, (int)rsi); break;
    case __NR_writev: {
        auto it = m_fdTable.find((int)rdi);
        if (it == m_fdTable.end()) { ret = -EBADF; break; }
        int fd = (int)rdi;
        int64_t total = 0;
        for (uint64_t i = 0; i < rdx; ++i) {
            uint64_t base = 0, len = 0;
            uc_mem_read(m_uc, rsi + i * 16, &base, 8);
            uc_mem_read(m_uc, rsi + i * 16 + 8, &len, 8);
            if (len == 0) continue;
            std::vector<uint8_t> buf(std::min(len, (uint64_t)0x100000));
            uc_mem_read(m_uc, base, buf.data(), buf.size());
            ssize_t n;
            if ((fd == 1 || fd == 2) && m_captureOnly)
                n = (ssize_t)buf.size();
            else
                n = ::write(it->second, buf.data(), buf.size());
            if (n > 0) {
                total += n;
                if (fd == 1 || fd == 2) {
                    ConsoleEntry entry;
                    entry.stream = (fd == 2) ? ConsoleEntry::Stderr : ConsoleEntry::Stdout;
                    entry.text = std::string(reinterpret_cast<char*>(buf.data()), n);
                    m_consoleOutput.push_back(std::move(entry));
                }
            }
        }
        ret = total;
        break;
    }
    case __NR_madvise:     ret = 0; break;
    case __NR_nanosleep:   ret = 0; break;
    case 230:              ret = 0; break; // clock_nanosleep
    case __NR_getpid:      ret = 1; break;
    case __NR_getppid:     ret = 1; break;
    case __NR_clone:       ret = sysClone(rdi, rsi, rdx, r10, r8); break;
    case 435 /*clone3*/:   ret = sysClone3(rdi, rsi); break;
    case __NR_fork:
    case __NR_vfork:
    case __NR_execve:      ret = -ENOSYS; break;
    case __NR_exit:
        if (m_multithreaded) {
            // Per-thread exit: retire this thread, leave the process running.
            m_threadExited = true;
            uc_emu_stop(m_uc);
            return;
        }
        [[fallthrough]];
    case __NR_exit_group:
        if (m_traceSyscalls && m_syscallLog.size() < 5000) {
            m_syscallLog.push_back(
                fmt::format("syscall {:>3} ({:#x}) => exit", nr, rdi));
            SyscallRecord rec;
            rec.nr = (int)nr; rec.args[0] = rdi; rec.ret = (int64_t)rdi;
            rec.detail = "exit";
            m_syscallRecords.push_back(rec);
        }
        m_exited = true;
        m_exitCode = (int)rdi;
        uc_emu_stop(m_uc);
        return;
    case __NR_uname:       ret = sysUname(rdi); break;
    case __NR_sched_yield:
        if (m_multithreaded) { m_threadYielded = true; uc_emu_stop(m_uc); }
        ret = 0; break;
    case __NR_set_robust_list:
    case __NR_get_robust_list: ret = 0; break;
    case __NR_fcntl:       ret = 0; break;
    case __NR_getcwd:      ret = sysGetcwd(rdi, rsi); break;
    case __NR_readlink:    ret = sysReadlink(rdi, rsi, rdx); break;
    case __NR_getuid:
    case __NR_getgid:
    case __NR_geteuid:
    case __NR_getegid:     ret = 1000; break;
    case __NR_sigaltstack: ret = sysSigaltstack(rdi, rsi); break;
    case __NR_arch_prctl:  ret = sysArchPrctl((int)rdi, rsi); break;
    case __NR_gettid:      ret = m_multithreaded ? m_threads[m_curThread].tid : 1; break;
    case __NR_futex: {
        int op = (int)rsi & 0x7f;
        if (op == 0 /*FUTEX_WAIT*/) {
            uint32_t curVal = 0;
            uc_mem_read(m_uc, rdi, &curVal, 4);
            if (curVal != (uint32_t)rdx) { ret = -EAGAIN; break; }
            if (m_multithreaded) {
                // Block this thread until another wakes the futex word. RAX is
                // set to 0 (success) at wake time by wakeFutex().
                Thread& cur = m_threads[m_curThread];
                cur.state = ThreadState::Blocked;
                cur.futexAddr = rdi;
                cur.futexVal = (uint32_t)rdx;
                m_threadYielded = true;
                uc_emu_stop(m_uc);
                return;
            }
            // Single-threaded: nobody will wake us — pretend unlocked.
            uint32_t zero = 0;
            uc_mem_write(m_uc, rdi, &zero, 4);
            ret = 0;
        } else if (op == 1 /*FUTEX_WAKE*/) {
            ret = m_multithreaded ? wakeFutex(rdi, (int)rdx) : 0;
        } else {
            ret = 0;
        }
        break;
    }
    case __NR_set_tid_address:
        if (m_multithreaded) m_threads[m_curThread].clearChildTid = rdi;
        ret = m_multithreaded ? m_threads[m_curThread].tid : 1;
        break;
    case __NR_clock_gettime: ret = sysClockGettime((int)rdi, rsi); break;
    case __NR_openat:      ret = sysOpenat((int)rdi, rsi, (int)rdx, (int)r10); break;
    case __NR_newfstatat:  ret = sysNewfstatat((int)rdi, rsi, rdx, (int)r10); break;
    case __NR_prlimit64:   ret = sysPrlimit64((int)rdi, (int)rsi, rdx, r10); break;
    case __NR_getrandom:   ret = sysGetrandom(rdi, rsi, (int)rdx); break;
    case 334: ret = -ENOSYS; break; // rseq
    default: ret = -ENOSYS; break;
    }

    uint64_t result = (uint64_t)ret;
    uc_reg_write(m_uc, UC_X86_REG_RAX, &result);

    if (m_traceSyscalls) {
        constexpr size_t kMaxSyscallLog = 5000;

        // Build detail string for key syscalls.
        std::string detail;
        switch (nr) {
        case __NR_open:
            detail = readCString(rdi);
            break;
        case __NR_openat:
            detail = readCString(rsi);
            break;
        case __NR_access:
            detail = readCString(rdi);
            break;
        case __NR_readlink:
            detail = readCString(rdi);
            break;
        case __NR_newfstatat:
            detail = readCString(rsi);
            break;
        case __NR_ptrace:
            detail = fmt::format("req={}", (int)rdi);
            break;
        case __NR_write:
        case __NR_writev: {
            int fd = (int)rdi;
            if (ret > 0 && (fd == 1 || fd == 2)) {
                size_t len = std::min((size_t)ret, (size_t)256);
                std::vector<uint8_t> buf(len);
                uc_mem_read(m_uc, rsi, buf.data(), len);
                std::string s;
                for (size_t i = 0; i < len; ++i) {
                    char c = (char)buf[i];
                    if (c >= 32 && c < 127) s += c;
                    else if (c == '\n') s += "\\n";
                    else if (c == '\t') s += "\\t";
                    else s += fmt::format("\\x{:02x}", buf[i]);
                }
                detail = fmt::format("fd={} \"{}\"", fd, s);
            } else {
                detail = fmt::format("fd={}", fd);
            }
            break;
        }
        case __NR_read: {
            int fd = (int)rdi;
            if (ret > 0 && fd == 0) {
                size_t len = std::min((size_t)ret, (size_t)256);
                std::vector<uint8_t> buf(len);
                uc_mem_read(m_uc, rsi, buf.data(), len);
                std::string s;
                for (size_t i = 0; i < len; ++i) {
                    char c = (char)buf[i];
                    if (c >= 32 && c < 127) s += c;
                    else if (c == '\n') s += "\\n";
                    else s += fmt::format("\\x{:02x}", buf[i]);
                }
                detail = fmt::format("fd=0(stdin) \"{}\"", s);
            } else {
                detail = fmt::format("fd={}", fd);
            }
            break;
        }
        default:
            break;
        }

        if (m_syscallLog.size() < kMaxSyscallLog) {
            if (detail.empty())
                m_syscallLog.push_back(
                    fmt::format("syscall {:>3} ({:#x}, {:#x}, {:#x}) = {}",
                                nr, rdi, rsi, rdx, ret));
            else
                m_syscallLog.push_back(
                    fmt::format("syscall {:>3} ({:#x}, {:#x}, {:#x}) = {} | {}",
                                nr, rdi, rsi, rdx, ret, detail));
        }
        if (m_syscallRecords.size() < kMaxSyscallLog) {
            SyscallRecord rec;
            rec.nr = (int)nr;
            rec.args[0] = rdi; rec.args[1] = rsi; rec.args[2] = rdx;
            rec.ret = ret;
            rec.detail = std::move(detail);
            m_syscallRecords.push_back(std::move(rec));
        }
    }
}

void Emulator::feedStdin(const std::string& data) {
    m_stdinBuffer += data;
    if (m_waitingForInput && !m_stdinBuffer.empty()) {
        m_waitingForInput = false;
        size_t n = std::min(m_stdinBuffer.size(), (size_t)m_pendingReadCount);
        uc_mem_write(m_uc, m_pendingReadBuf, m_stdinBuffer.data(), n);
        m_stdinBuffer.erase(0, n);
        uint64_t ret = (uint64_t)n;
        uc_reg_write(m_uc, UC_X86_REG_RAX, &ret);
    }
}

int64_t Emulator::sysRead(int fd, uint64_t bufAddr, uint64_t count) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;

    if (fd == 0) {
        if (m_analysisMode)
            return 0;  // EOF — analysis mode doesn't provide interactive input

        if (m_stdinBuffer.empty()) {
            m_waitingForInput = true;
            m_pendingReadBuf = bufAddr;
            m_pendingReadCount = count;
            uc_emu_stop(m_uc);
            return 0;  // return value will be overwritten by feedStdin()
        }
        size_t n = std::min(m_stdinBuffer.size(), (size_t)count);
        uc_mem_write(m_uc, bufAddr, m_stdinBuffer.data(), n);
        m_stdinBuffer.erase(0, n);
        return (int64_t)n;
    }

    std::vector<uint8_t> buf(std::min(count, (uint64_t)0x100000));
    ssize_t n = ::read(it->second, buf.data(), buf.size());
    if (n < 0) return -errno;
    if (n > 0) uc_mem_write(m_uc, bufAddr, buf.data(), n);
    return n;
}

int64_t Emulator::sysWrite(int fd, uint64_t bufAddr, uint64_t count) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;
    std::vector<uint8_t> buf(std::min(count, (uint64_t)0x100000));
    uc_mem_read(m_uc, bufAddr, buf.data(), buf.size());

    if (fd == 1 || fd == 2) {
        // Capture to console buffer. Only write through to host if not in
        // capture-only mode (MCP/analysis set m_captureOnly to avoid polluting
        // their stdout transport).
        ssize_t n = (ssize_t)buf.size();
        if (!m_captureOnly)
            n = ::write(it->second, buf.data(), buf.size());
        ConsoleEntry entry;
        entry.stream = (fd == 2) ? ConsoleEntry::Stderr : ConsoleEntry::Stdout;
        entry.text = std::string(reinterpret_cast<char*>(buf.data()), buf.size());
        m_consoleOutput.push_back(std::move(entry));
        return n < 0 ? -errno : n;
    }

    ssize_t n = ::write(it->second, buf.data(), buf.size());
    return n < 0 ? -errno : n;
}

int64_t Emulator::sysOpen(uint64_t pathAddr, int flags, int mode) {
    std::string path = readCString(pathAddr);
    if (path.empty()) return -EFAULT;
    if (path == "/proc/self/exe") path = m_progPath;
    int hostFd = ::open(path.c_str(), flags & ~O_CLOEXEC, mode);
    if (hostFd < 0) return -errno;
    int emuFd = m_nextFd++;
    m_fdTable[emuFd] = hostFd;
    return emuFd;
}

int64_t Emulator::sysClose(int fd) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;
    if (fd >= 3) ::close(it->second);
    m_fdTable.erase(it);
    return 0;
}

int64_t Emulator::sysFstat(int fd, uint64_t statAddr) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;
    struct ::stat st;
    if (::fstat(it->second, &st) < 0) return -errno;
    writeStatBuf(statAddr, st);
    return 0;
}

int64_t Emulator::sysLseek(int fd, int64_t offset, int whence) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;
    off_t r = ::lseek(it->second, offset, whence);
    return r < 0 ? -errno : r;
}

int64_t Emulator::sysMmap(uint64_t addr, uint64_t length, int prot, int flags,
                           int fd, int64_t offset) {
    if (length == 0) return -EINVAL;
    uint64_t aligned = pageUp(length);

    uint64_t mapAddr;
    if (flags & MAP_FIXED) {
        mapAddr = pageAlign(addr);
    } else if (addr != 0) {
        mapAddr = pageAlign(addr);
    } else {
        mapAddr = m_mmapNext;
        m_mmapNext += aligned;
    }

    // Honor the requested protection. PROT_NONE models a reserved region
    // (MEM_RESERVE analog): the pages are mapped but every access faults until
    // a later mprotect commits them. mapForce overrides prot on MAP_FIXED
    // remaps of already-reserved address space (the loader's reserve+map dance).
    mapForce(mapAddr, aligned, prot, "mmap");

    if (!(flags & 0x20 /*MAP_ANONYMOUS*/) && fd >= 0) {
        auto it = m_fdTable.find(fd);
        if (it != m_fdTable.end()) {
            std::vector<uint8_t> data(aligned);
            ssize_t n = ::pread(it->second, data.data(), length, offset);
            if (n > 0) uc_mem_write(m_uc, mapAddr, data.data(), n);
        }
    }
    return (int64_t)mapAddr;
}

int64_t Emulator::sysMprotect(uint64_t addr, uint64_t length, int prot) {
    if (length == 0) return 0;
    // mapForce commits reserved pages (maps them) or re-protects mapped ones,
    // and unmaps pages dropped to PROT_NONE — the MEM_COMMIT/decommit analog.
    // tag is left null so existing region labels ("mmap"/"[heap]") are kept.
    mapForce(addr, length, prot, nullptr);
    return 0;
}

int64_t Emulator::sysMunmap(uint64_t addr, uint64_t length) {
    if (length == 0) return 0;
    uint64_t start = pageAlign(addr), end = pageUp(addr + length);
    for (uint64_t p = start; p < end; p += kPageSize) {
        auto it = m_pageProt.find(p);
        if (it == m_pageProt.end()) continue;
        if ((it->second & 0x7) != 0) uc_mem_unmap(m_uc, p, kPageSize);  // reserved pages aren't uc-mapped
        m_pageProt.erase(it);
        m_pageTag.erase(p);
    }
    return 0;
}

int64_t Emulator::sysBrk(uint64_t addr) {
    if (addr == 0 || addr < m_brkBase) return (int64_t)m_brkCurrent;
    uint64_t newBrk = pageUp(addr);
    if (newBrk > m_brkCurrent)
        mapRegion(m_brkCurrent, newBrk - m_brkCurrent, PROT_READ | PROT_WRITE, "[heap]");
    m_brkCurrent = newBrk;
    return (int64_t)addr;
}

int64_t Emulator::sysPread64(int fd, uint64_t bufAddr, uint64_t count, int64_t offset) {
    auto it = m_fdTable.find(fd);
    if (it == m_fdTable.end()) return -EBADF;
    std::vector<uint8_t> buf(std::min(count, (uint64_t)0x100000));
    ssize_t n = ::pread(it->second, buf.data(), buf.size(), offset);
    if (n < 0) return -errno;
    if (n > 0) uc_mem_write(m_uc, bufAddr, buf.data(), n);
    return n;
}

int64_t Emulator::sysAccess(uint64_t pathAddr, int mode) {
    std::string path = readCString(pathAddr);
    if (path.empty()) return -EFAULT;
    return ::access(path.c_str(), mode) < 0 ? -errno : 0;
}

int64_t Emulator::sysUname(uint64_t bufAddr) {
    uint8_t buf[5 * 65] = {};
    std::strncpy((char*)buf + 0, "Linux", 64);
    std::strncpy((char*)buf + 65, "emulated", 64);
    std::strncpy((char*)buf + 130, "6.1.0-emu", 64);
    std::strncpy((char*)buf + 195, "#1 SMP", 64);
    std::strncpy((char*)buf + 260, "x86_64", 64);
    uc_mem_write(m_uc, bufAddr, buf, sizeof(buf));
    return 0;
}

int64_t Emulator::sysGetcwd(uint64_t bufAddr, uint64_t size) {
    char cwd[PATH_MAX];
    if (!::getcwd(cwd, sizeof(cwd))) return -errno;
    size_t len = std::strlen(cwd) + 1;
    if (len > size) return -ERANGE;
    uc_mem_write(m_uc, bufAddr, cwd, len);
    return (int64_t)len;
}

int64_t Emulator::sysReadlink(uint64_t pathAddr, uint64_t bufAddr, uint64_t bufsiz) {
    std::string path = readCString(pathAddr);
    if (path == "/proc/self/exe") {
        size_t len = std::min(m_progPath.size(), (size_t)bufsiz);
        uc_mem_write(m_uc, bufAddr, m_progPath.c_str(), len);
        return (int64_t)len;
    }
    char buf[PATH_MAX];
    ssize_t n = ::readlink(path.c_str(), buf, std::min((size_t)bufsiz, sizeof(buf)));
    if (n < 0) return -errno;
    uc_mem_write(m_uc, bufAddr, buf, n);
    return n;
}

int64_t Emulator::sysArchPrctl(int code, uint64_t addr) {
    switch (code) {
    case 0x1002: // ARCH_SET_FS
        m_fsBase = addr;
        uc_reg_write(m_uc, UC_X86_REG_FS_BASE, &addr);
        return 0;
    case 0x1003: { // ARCH_GET_FS
        uc_mem_write(m_uc, addr, &m_fsBase, 8);
        return 0;
    }
    case 0x1001: // ARCH_SET_GS
        uc_reg_write(m_uc, UC_X86_REG_GS_BASE, &addr);
        return 0;
    case 0x1004: { // ARCH_GET_GS
        uint64_t gs = 0;
        uc_reg_read(m_uc, UC_X86_REG_GS_BASE, &gs);
        uc_mem_write(m_uc, addr, &gs, 8);
        return 0;
    }
    }
    return -EINVAL;
}

int64_t Emulator::sysClockGettime(int, uint64_t tp) {
    uint64_t sec = 1700000000ULL;
    uint64_t nsec = 0;
    uc_mem_write(m_uc, tp, &sec, 8);
    uc_mem_write(m_uc, tp + 8, &nsec, 8);
    return 0;
}

int64_t Emulator::sysOpenat(int dirfd, uint64_t pathAddr, int flags, int mode) {
    std::string path = readCString(pathAddr);
    if (path.empty()) return -EFAULT;
    if (path == "/proc/self/exe") path = m_progPath;

    int hostFd;
    if (dirfd == -100 || path[0] == '/') {
        hostFd = ::open(path.c_str(), flags & ~O_CLOEXEC, mode);
    } else {
        auto it = m_fdTable.find(dirfd);
        int realDir = it != m_fdTable.end() ? it->second : dirfd;
        hostFd = ::openat(realDir, path.c_str(), flags & ~O_CLOEXEC, mode);
    }
    if (hostFd < 0) return -errno;
    int emuFd = m_nextFd++;
    m_fdTable[emuFd] = hostFd;
    return emuFd;
}

int64_t Emulator::sysNewfstatat(int dirfd, uint64_t pathAddr, uint64_t statAddr,
                                 int flags) {
    std::string path = readCString(pathAddr);
    struct ::stat st;
    int result;

    if (flags & 0x1000 /*AT_EMPTY_PATH*/) {
        auto it = m_fdTable.find(dirfd);
        if (it == m_fdTable.end()) return -EBADF;
        result = ::fstat(it->second, &st);
    } else if (dirfd == -100 || (!path.empty() && path[0] == '/')) {
        result = (flags & AT_SYMLINK_NOFOLLOW) ? ::lstat(path.c_str(), &st)
                                                : ::stat(path.c_str(), &st);
    } else {
        auto it = m_fdTable.find(dirfd);
        int realDir = it != m_fdTable.end() ? it->second : dirfd;
        result = ::fstatat(realDir, path.c_str(), &st, flags);
    }

    if (result < 0) return -errno;
    writeStatBuf(statAddr, st);
    return 0;
}

int64_t Emulator::sysPrlimit64(int, int, uint64_t, uint64_t oldLim) {
    if (oldLim != 0) {
        uint64_t soft = 8 * 1024 * 1024;
        uint64_t hard = UINT64_MAX;
        uc_mem_write(m_uc, oldLim, &soft, 8);
        uc_mem_write(m_uc, oldLim + 8, &hard, 8);
    }
    return 0;
}

int64_t Emulator::sysGetrandom(uint64_t bufAddr, uint64_t len, int) {
    size_t n = std::min(len, (uint64_t)256);
    std::vector<uint8_t> buf(n);
    for (size_t i = 0; i < n; ++i) buf[i] = (uint8_t)(i * 37 + 13);
    uc_mem_write(m_uc, bufAddr, buf.data(), n);
    return (int64_t)n;
}

// The kernel's struct kernel_sigaction layout (what glibc passes to the
// rt_sigaction syscall): handler@0, flags@8, restorer@16, mask@24.
int64_t Emulator::sysRtSigaction(int signum, uint64_t act, uint64_t oldact) {
    if (oldact) {
        SigAction old{};
        auto it = m_sigactions.find(signum);
        if (it != m_sigactions.end()) old = it->second;
        uc_mem_write(m_uc, oldact + 0, &old.handler, 8);
        uc_mem_write(m_uc, oldact + 8, &old.flags, 8);
        uc_mem_write(m_uc, oldact + 16, &old.restorer, 8);
        uc_mem_write(m_uc, oldact + 24, &old.mask, 8);
    }
    if (act) {
        SigAction sa{};
        uc_mem_read(m_uc, act + 0, &sa.handler, 8);
        uc_mem_read(m_uc, act + 8, &sa.flags, 8);
        uc_mem_read(m_uc, act + 16, &sa.restorer, 8);
        uc_mem_read(m_uc, act + 24, &sa.mask, 8);
        m_sigactions[signum] = sa;
    }
    return 0;
}

// stack_t layout: ss_sp@0, ss_flags@8 (int), ss_size@16.
int64_t Emulator::sysSigaltstack(uint64_t ss, uint64_t oldss) {
    constexpr uint32_t SS_DISABLE = 2;
    if (oldss) {
        uint64_t sp = m_altStackSet ? m_altStackSp : 0;
        uint32_t flags = m_altStackSet ? 0u : SS_DISABLE;
        uint64_t size = m_altStackSize;
        uc_mem_write(m_uc, oldss + 0, &sp, 8);
        uc_mem_write(m_uc, oldss + 8, &flags, 4);
        uc_mem_write(m_uc, oldss + 16, &size, 8);
    }
    if (ss) {
        uint64_t sp = 0, size = 0;
        uint32_t flags = 0;
        uc_mem_read(m_uc, ss + 0, &sp, 8);
        uc_mem_read(m_uc, ss + 8, &flags, 4);
        uc_mem_read(m_uc, ss + 16, &size, 8);
        if (flags & SS_DISABLE) {
            m_altStackSet = false;
        } else {
            m_altStackSp = sp;
            m_altStackSize = size;
            m_altStackSet = true;
        }
    }
    return 0;
}

bool Emulator::deliverSignal(int sig) {
    auto it = m_sigactions.find(sig);
    if (it == m_sigactions.end()) return false;
    const SigAction sa = it->second;
    if (sa.handler == 0 /*SIG_DFL*/ || sa.handler == 1 /*SIG_IGN*/) return false;

    constexpr uint64_t SA_ONSTACK_F = 0x08000000;

    Registers regs;
    getRegisters(regs);

    // Choose the stack: the alternate signal stack (if requested & configured),
    // otherwise the current stack with the 128-byte red zone skipped.
    uint64_t sp;
    if ((sa.flags & SA_ONSTACK_F) && m_altStackSet)
        sp = m_altStackSp + m_altStackSize;  // alt stacks grow down from the top
    else
        sp = regs.rsp - 128;

    // siginfo_t (128 bytes): si_signo@0, si_addr@16 (for SIGSEGV/SIGBUS).
    sp -= 128;
    sp &= ~15ULL;
    uint64_t infoAddr = sp;
    uint8_t info[128] = {};
    uint32_t signo = (uint32_t)sig;
    std::memcpy(info + 0, &signo, 4);
    std::memcpy(info + 16, &m_lastFaultAddr, 8);
    uc_mem_write(m_uc, infoAddr, info, sizeof(info));

    // ucontext_t. rt_sigreturn only needs uc_mcontext.gregs (23 longs at
    // offset 40); we also fill uc_stack (offset 16) so handlers can inspect it.
    sp -= 1024;
    sp &= ~15ULL;
    uint64_t ucAddr = sp;
    uint8_t uctx[1024] = {};
    if (m_altStackSet) {
        std::memcpy(uctx + 16, &m_altStackSp, 8);
        std::memcpy(uctx + 32, &m_altStackSize, 8);
    }
    uint64_t g[23] = {};
    g[0]=regs.r8;  g[1]=regs.r9;  g[2]=regs.r10; g[3]=regs.r11;
    g[4]=regs.r12; g[5]=regs.r13; g[6]=regs.r14; g[7]=regs.r15;
    g[8]=regs.rdi; g[9]=regs.rsi; g[10]=regs.rbp; g[11]=regs.rbx;
    g[12]=regs.rdx; g[13]=regs.rax; g[14]=regs.rcx; g[15]=regs.rsp;
    g[16]=regs.rip; g[17]=regs.rflags; g[22]=m_lastFaultAddr; // gregs[REG_CR2]
    std::memcpy(uctx + 40, g, sizeof(g));
    uc_mem_write(m_uc, ucAddr, uctx, sizeof(uctx));

    // pretcode (the rt_sigreturn trampoline) sits just below the ucontext, so
    // after the handler's `ret` pops it, RSP points at the ucontext.
    uint64_t frame = ucAddr - 8;
    uc_mem_write(m_uc, frame, &sa.restorer, 8);

    // Enter the handler. SysV ABI: RDI=signo, RSI=&siginfo, RDX=&ucontext.
    uint64_t a0 = (uint64_t)sig;
    uc_reg_write(m_uc, UC_X86_REG_RDI, &a0);
    uc_reg_write(m_uc, UC_X86_REG_RSI, &infoAddr);
    uc_reg_write(m_uc, UC_X86_REG_RDX, &ucAddr);
    uc_reg_write(m_uc, UC_X86_REG_RSP, &frame);
    uc_reg_write(m_uc, UC_X86_REG_RIP, &sa.handler);
    return true;
}

int64_t Emulator::sysRtSigreturn() {
    // At the trampoline's syscall, RSP points at the ucontext we built. Restore
    // the saved GP register state and resume there.
    uint64_t rsp;
    uc_reg_read(m_uc, UC_X86_REG_RSP, &rsp);
    uint64_t g[23] = {};
    uc_mem_read(m_uc, rsp + 40, g, sizeof(g));

    Registers regs;
    getRegisters(regs);
    regs.r8=g[0];  regs.r9=g[1];  regs.r10=g[2]; regs.r11=g[3];
    regs.r12=g[4]; regs.r13=g[5]; regs.r14=g[6]; regs.r15=g[7];
    regs.rdi=g[8]; regs.rsi=g[9]; regs.rbp=g[10]; regs.rbx=g[11];
    regs.rdx=g[12]; regs.rax=g[13]; regs.rcx=g[14]; regs.rsp=g[15];
    regs.rip=g[16]; regs.rflags=g[17];
    setRegisters(regs);

    m_resumeRip = g[16];
    m_sigreturnPending = true;
    uc_emu_stop(m_uc);
    return 0;
}

int64_t Emulator::sysClone(uint64_t flags, uint64_t childStack, uint64_t ptid,
                           uint64_t ctid, uint64_t tls) {
    constexpr uint64_t kCloneThread = 0x00010000, kCloneSetTls = 0x00080000,
                       kCloneParentSetTid = 0x00100000,
                       kCloneChildClearTid = 0x00200000,
                       kCloneChildSetTid = 0x01000000;

    // Only thread creation (shared VM) is supported; real fork/process clone
    // would need a second address space, which we don't model.
    if (!(flags & kCloneThread)) return -ENOSYS;
    if (childStack == 0) return -EINVAL;

    // First clone promotes the emulator to multithreaded mode and registers the
    // currently-running main thread as index 0 (its context is captured the
    // first time the scheduler switches away from it).
    if (!m_multithreaded) {
        Thread mainThread;
        mainThread.tid = 1;
        mainThread.state = ThreadState::Runnable;
        mainThread.fsBase = m_fsBase;
        m_threads.assign(1, mainThread);
        m_curThread = 0;
        m_multithreaded = true;
    }

    int tid = m_nextTid++;
    Thread child;
    child.tid = tid;
    getRegisters(child.regs);            // inherit the parent's register state
    child.regs.rax = 0;                  // the child returns 0 from clone
    child.regs.rsp = childStack;
    uint64_t rip = 0;
    uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);
    child.regs.rip = rip + 2;            // resume just after the syscall insn
    child.fsBase = (flags & kCloneSetTls) ? tls : m_fsBase;
    child.state = ThreadState::Runnable;
    if (flags & kCloneChildClearTid) child.clearChildTid = ctid;

    if (flags & kCloneParentSetTid) {
        uint32_t t = (uint32_t)tid; uc_mem_write(m_uc, ptid, &t, 4);
    }
    if (flags & kCloneChildSetTid) {
        uint32_t t = (uint32_t)tid; uc_mem_write(m_uc, ctid, &t, 4);
    }

    m_threads.push_back(child);
    // Force a return from uc_emu_start so the (quantum-preempted) scheduler
    // takes over. Otherwise the parent, which may adaptively spin-wait for the
    // new thread rather than block, would monopolize the CPU forever.
    uc_emu_stop(m_uc);
    return tid;                          // the parent receives the child's tid
}

// clone3 passes a struct clone_args by pointer. The u64 fields we need are at
// indices: flags[0], child_tid[2], parent_tid[3], stack[5], stack_size[6],
// tls[7]. Unlike clone, `stack` is the base, so the child SP is stack+size.
int64_t Emulator::sysClone3(uint64_t argsPtr, uint64_t size) {
    uint64_t a[11] = {};
    size_t n = std::min((size_t)size, sizeof(a));
    uc_mem_read(m_uc, argsPtr, a, n);
    return sysClone(a[0], a[5] + a[6], a[3], a[2], a[7]);
}

void Emulator::saveThreadContext(int idx) {
    Thread& t = m_threads[idx];
    getRegisters(t.regs);
    uc_reg_read(m_uc, UC_X86_REG_FS_BASE, &t.fsBase);
}

void Emulator::switchToThread(int idx) {
    Thread& t = m_threads[idx];
    setRegisters(t.regs);
    uc_reg_write(m_uc, UC_X86_REG_FS_BASE, &t.fsBase);
    m_curThread = idx;
}

int Emulator::pickNextRunnable(int after) const {
    int n = (int)m_threads.size();
    if (n == 0) return -1;
    for (int i = 1; i <= n; ++i) {
        int idx = (after + i) % n;
        if (m_threads[idx].state == ThreadState::Runnable) return idx;
    }
    return -1;
}

int Emulator::wakeFutex(uint64_t addr, int count) {
    int woken = 0;
    for (auto& t : m_threads) {
        if (woken >= count) break;
        if (t.state == ThreadState::Blocked && t.futexAddr == addr) {
            t.state = ThreadState::Runnable;
            t.regs.rax = 0;          // FUTEX_WAIT returns 0 when woken
            t.futexAddr = 0;
            ++woken;
        }
    }
    return woken;
}

WaitResult Emulator::contMulti() {
    WaitResult wr;
    m_waitingForInput = false;

    for (;;) {
        // Make sure the current thread can run; otherwise schedule another.
        if (m_threads[m_curThread].state != ThreadState::Runnable) {
            int nx = pickNextRunnable(m_curThread);
            if (nx < 0) {  // nothing runnable: process finished (or deadlocked)
                wr.reason = StopReason::Exited;
                wr.exitCode = m_exitCode;
                m_alive = false; m_exited = true;
                return wr;
            }
            switchToThread(nx);
        }

        uint64_t rip = 0;
        uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);

        // Step off a breakpoint we're parked on so we don't immediately re-hit.
        if (m_breakpoints.count(rip)) {
            m_stepping = true;
            uc_emu_start(m_uc, rip, 0, 0, 1);
            m_stepping = false;
            if (m_exited) {
                wr.reason = StopReason::Exited; wr.exitCode = m_exitCode;
                m_alive = false; return wr;
            }
            uc_reg_read(m_uc, UC_X86_REG_RIP, &rip);
        }

        m_threadYielded = false;
        m_threadExited = false;
        m_hitBreakpoint = false;
        m_sigreturnPending = false;

        uc_err err = uc_emu_start(m_uc, rip, 0, 0, kQuantum);

        if (m_exited) {  // exit_group: the whole process is done
            wr.reason = StopReason::Exited; wr.exitCode = m_exitCode;
            m_alive = false; return wr;
        }
        if (m_waitingForInput) {
            saveThreadContext(m_curThread);
            wr.reason = StopReason::WaitingForInput; return wr;
        }
        if (m_threadExited) {
            Thread& t = m_threads[m_curThread];
            t.state = ThreadState::Exited;
            // Wake any joiner waiting on the thread's clear_child_tid futex.
            if (t.clearChildTid) {
                uint32_t zero = 0;
                uc_mem_write(m_uc, t.clearChildTid, &zero, 4);
                wakeFutex(t.clearChildTid, INT_MAX);
            }
            int nx = pickNextRunnable(m_curThread);
            if (nx < 0) {
                wr.reason = StopReason::Exited; wr.exitCode = m_exitCode;
                m_alive = false; m_exited = true; return wr;
            }
            switchToThread(nx);
            continue;
        }
        if (m_hitBreakpoint) {
            saveThreadContext(m_curThread);
            wr.reason = StopReason::Breakpoint; return wr;
        }
        if (m_sigreturnPending) {
            setRip(m_resumeRip);   // same thread resumes at restored RIP
            continue;
        }
        if (m_threadYielded) {
            // Thread blocked on a futex or yielded — run someone else.
            saveThreadContext(m_curThread);
            int nx = pickNextRunnable(m_curThread);
            if (nx < 0) {
                wr.reason = StopReason::Exited; wr.exitCode = m_exitCode;
                m_alive = false; m_exited = true; return wr;
            }
            switchToThread(nx);
            continue;
        }
        if (err != UC_ERR_OK) {
            int sig = faultToSignal(err);
            if (sig && deliverSignal(sig)) continue;  // run this thread's handler
            uint64_t failRip = 0;
            uc_reg_read(m_uc, UC_X86_REG_RIP, &failRip);
            fprintf(stderr, "[emu] Unicorn error at RIP=0x%lx (tid %d): %s\n",
                    (unsigned long)failRip, m_threads[m_curThread].tid,
                    uc_strerror(err));
            wr.reason = StopReason::Terminated; wr.signal = sig ? sig : 11;
            m_exitCode = 128 + wr.signal; m_alive = false; m_exited = true;
            return wr;
        }

        // Quantum expired: save and round-robin to the next runnable thread.
        saveThreadContext(m_curThread);
        int nx = pickNextRunnable(m_curThread);
        switchToThread(nx < 0 ? m_curThread : nx);
    }
}

std::vector<Emulator::ThreadInfo> Emulator::threadList() const {
    std::vector<ThreadInfo> out;
    if (!m_multithreaded) {
        ThreadInfo ti;
        ti.tid = 1;
        ti.current = true;
        ti.state = m_exited ? 2 : 0;
        if (m_uc) uc_reg_read(m_uc, UC_X86_REG_RIP, &ti.rip);
        out.push_back(ti);
        return out;
    }
    for (int i = 0; i < (int)m_threads.size(); ++i) {
        const Thread& t = m_threads[i];
        ThreadInfo ti;
        ti.tid = t.tid;
        ti.current = (i == m_curThread);
        ti.state = t.state == ThreadState::Runnable ? 0
                 : t.state == ThreadState::Blocked  ? 1 : 2;
        ti.rip = t.regs.rip;
        if (ti.current && m_uc) uc_reg_read(m_uc, UC_X86_REG_RIP, &ti.rip);
        out.push_back(ti);
    }
    return out;
}

Emulator::Snapshot Emulator::snapshot() const {
    Snapshot s;
    getRegisters(s.regs);
    uc_reg_read(m_uc, UC_X86_REG_FS_BASE, &s.fsBase);
    s.pageProt = m_pageProt;
    s.pageTag = m_pageTag;
    // Capture the bytes of every uc-mapped page (prot != 0), in pageProt order.
    // Reserved pages (prot 0) carry no backing bytes.
    for (const auto& [page, prot] : m_pageProt) {
        if ((prot & 0x7) == 0) continue;
        size_t off = s.pageData.size();
        s.pageData.resize(off + kPageSize);
        uc_mem_read(m_uc, page, s.pageData.data() + off, kPageSize);
    }
    s.brkBase = m_brkBase;
    s.brkCurrent = m_brkCurrent;
    s.mmapNext = m_mmapNext;
    s.sigactions = m_sigactions;
    s.threads = m_threads;
    s.curThread = m_curThread;
    s.nextTid = m_nextTid;
    s.multithreaded = m_multithreaded;
    s.exited = m_exited;
    s.exitCode = m_exitCode;
    return s;
}

bool Emulator::restore(const Snapshot& s) {
    if (!m_uc) return false;

    // Unmap everything currently mapped, coalescing contiguous runs into single
    // uc calls (per-page unmap/map each flushes Unicorn's translation cache).
    auto forEachRun = [](const std::map<uint64_t, int>& m,
                         const std::function<void(uint64_t, uint64_t, int)>& fn) {
        auto it = m.begin();
        while (it != m.end()) {
            if ((it->second & 0x7) == 0) { ++it; continue; }  // reserved: no uc mapping
            uint64_t start = it->first, next = start;
            int prot = it->second;
            auto run = it;
            while (run != m.end() && run->first == next && run->second == prot) {
                next += kPageSize; ++run;
            }
            fn(start, next - start, prot);
            it = run;
        }
    };
    forEachRun(m_pageProt, [&](uint64_t a, uint64_t len, int) { uc_mem_unmap(m_uc, a, len); });

    // Re-map from the snapshot, then refill page contents.
    forEachRun(s.pageProt, [&](uint64_t a, uint64_t len, int prot) {
        uc_mem_map(m_uc, a, len, toUcProt(prot));
    });
    size_t off = 0;
    for (const auto& [page, prot] : s.pageProt) {
        if ((prot & 0x7) == 0) continue;
        if (off + kPageSize <= s.pageData.size()) {
            uc_mem_write(m_uc, page, s.pageData.data() + off, kPageSize);
            off += kPageSize;
        }
    }

    m_pageProt = s.pageProt;
    m_pageTag = s.pageTag;
    setRegisters(s.regs);
    uc_reg_write(m_uc, UC_X86_REG_FS_BASE, &s.fsBase);
    m_fsBase = s.fsBase;
    m_brkBase = s.brkBase;
    m_brkCurrent = s.brkCurrent;
    m_mmapNext = s.mmapNext;
    m_sigactions = s.sigactions;
    m_threads = s.threads;
    m_curThread = s.curThread;
    m_nextTid = s.nextTid;
    m_multithreaded = s.multithreaded;
    m_exited = s.exited;
    m_exitCode = s.exitCode;
    m_alive = !s.exited;
    return true;
}

namespace {
template <class T> void wrPod(std::ostream& o, const T& v) {
    o.write(reinterpret_cast<const char*>(&v), sizeof(T));
}
template <class T> void rdPod(std::istream& i, T& v) {
    i.read(reinterpret_cast<char*>(&v), sizeof(T));
}
void wrBytes(std::ostream& o, const void* p, uint64_t n) {
    wrPod(o, n);
    o.write(reinterpret_cast<const char*>(p), n);
}
}  // namespace

bool Emulator::saveState(const std::string& path) const {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    const char magic[8] = {'X','6','4','E','M','U','\0','2'};
    f.write(magic, 8);

    Snapshot s = snapshot();
    wrPod(f, s.regs);
    wrPod(f, s.fsBase);
    wrPod(f, s.brkBase); wrPod(f, s.brkCurrent); wrPod(f, s.mmapNext);
    wrPod(f, s.curThread); wrPod(f, s.nextTid);
    wrPod(f, s.multithreaded); wrPod(f, s.exited); wrPod(f, s.exitCode);

    wrPod(f, (uint64_t)s.pageProt.size());
    for (const auto& [p, prot] : s.pageProt) { wrPod(f, p); wrPod(f, (int32_t)prot); }
    wrPod(f, (uint64_t)s.pageTag.size());
    for (const auto& [p, tag] : s.pageTag) { wrPod(f, p); wrBytes(f, tag.data(), tag.size()); }
    wrBytes(f, s.pageData.data(), s.pageData.size());

    wrPod(f, (uint64_t)s.sigactions.size());
    for (const auto& [sig, sa] : s.sigactions) { wrPod(f, (int32_t)sig); wrPod(f, sa); }
    wrPod(f, (uint64_t)s.threads.size());
    for (const auto& t : s.threads) wrPod(f, t);
    return (bool)f;
}

bool Emulator::loadState(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    char magic[8] = {};
    f.read(magic, 8);
    static const char kMagic[8] = {'X','6','4','E','M','U','\0','2'};
    if (std::memcmp(magic, kMagic, 8) != 0) return false;

    Snapshot s;
    rdPod(f, s.regs);
    rdPod(f, s.fsBase);
    rdPod(f, s.brkBase); rdPod(f, s.brkCurrent); rdPod(f, s.mmapNext);
    rdPod(f, s.curThread); rdPod(f, s.nextTid);
    rdPod(f, s.multithreaded); rdPod(f, s.exited); rdPod(f, s.exitCode);

    uint64_t n = 0;
    rdPod(f, n);
    for (uint64_t k = 0; k < n; ++k) { uint64_t p; int32_t prot; rdPod(f, p); rdPod(f, prot); s.pageProt[p] = prot; }
    rdPod(f, n);
    for (uint64_t k = 0; k < n; ++k) {
        uint64_t p, len; rdPod(f, p); rdPod(f, len);
        std::string tag(len, '\0'); f.read(tag.data(), len); s.pageTag[p] = std::move(tag);
    }
    rdPod(f, n); s.pageData.resize(n); f.read(reinterpret_cast<char*>(s.pageData.data()), n);

    rdPod(f, n);
    for (uint64_t k = 0; k < n; ++k) { int32_t sig; SigAction sa; rdPod(f, sig); rdPod(f, sa); s.sigactions[sig] = sa; }
    rdPod(f, n);
    s.threads.resize(n);
    for (auto& t : s.threads) rdPod(f, t);
    if (!f) return false;
    return restore(s);
}

} // namespace x64dbgr
