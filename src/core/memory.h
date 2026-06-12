#pragma once

#include <cstddef>
#include <cstdint>
#include <sys/types.h>
#include <vector>

namespace x64dbgr {

// Reads and writes the address space of a traced process.
//
// Reads use process_vm_readv for fast bulk transfers; writes use
// PTRACE_POKEDATA word-by-word (required to patch a running tracee's code,
// e.g. for software breakpoints).
class Memory {
public:
    explicit Memory(pid_t pid) : m_pid(pid) {}

    void setPid(pid_t pid) { m_pid = pid; }

    // Reads `len` bytes at `addr` into `out`. Returns the number of bytes read,
    // which may be short if the read crosses unmapped memory.
    size_t read(uint64_t addr, void* out, size_t len) const;

    // Convenience: read into a freshly sized vector. The vector is resized to
    // the number of bytes actually read.
    std::vector<uint8_t> readBuffer(uint64_t addr, size_t len) const;

    // Writes `len` bytes from `data` to `addr`. Returns true on full success.
    bool write(uint64_t addr, const void* data, size_t len) const;

    // Reads/writes a single byte (used by software breakpoints).
    bool readByte(uint64_t addr, uint8_t& out) const;
    bool writeByte(uint64_t addr, uint8_t value) const;

private:
    pid_t m_pid = -1;
};

} // namespace x64dbgr
