#include "core/memory.h"

#include <cerrno>
#include <cstring>
#include <sys/ptrace.h>
#include <sys/uio.h>

namespace x64dbgr {

size_t Memory::read(uint64_t addr, void* out, size_t len) const {
    if (m_pid <= 0 || len == 0) {
        return 0;
    }

    iovec local{};
    local.iov_base = out;
    local.iov_len = len;

    iovec remote{};
    remote.iov_base = reinterpret_cast<void*>(addr);
    remote.iov_len = len;

    ssize_t n = process_vm_readv(m_pid, &local, 1, &remote, 1, 0);
    if (n < 0) {
        // Fall back to word-by-word ptrace reads (e.g. if process_vm_readv is
        // blocked by Yama/ptrace_scope on some configurations).
        size_t done = 0;
        auto* dst = static_cast<uint8_t*>(out);
        while (done < len) {
            errno = 0;
            long word = ptrace(PTRACE_PEEKDATA, m_pid, addr + done, nullptr);
            if (word == -1 && errno != 0) {
                break;
            }
            size_t chunk = sizeof(long);
            if (len - done < chunk) {
                chunk = len - done;
            }
            std::memcpy(dst + done, &word, chunk);
            done += chunk;
        }
        return done;
    }
    return static_cast<size_t>(n);
}

std::vector<uint8_t> Memory::readBuffer(uint64_t addr, size_t len) const {
    std::vector<uint8_t> buf(len);
    size_t n = read(addr, buf.data(), len);
    buf.resize(n);
    return buf;
}

bool Memory::write(uint64_t addr, const void* data, size_t len) const {
    if (m_pid <= 0 || len == 0) {
        return false;
    }
    const auto* src = static_cast<const uint8_t*>(data);
    size_t done = 0;
    while (done < len) {
        uint64_t wordAddr = addr + done;
        errno = 0;
        long existing = ptrace(PTRACE_PEEKDATA, m_pid, wordAddr, nullptr);
        if (existing == -1 && errno != 0) {
            return false;
        }
        uint8_t bytes[sizeof(long)];
        std::memcpy(bytes, &existing, sizeof(long));

        size_t chunk = sizeof(long);
        if (len - done < chunk) {
            chunk = len - done;
        }
        std::memcpy(bytes, src + done, chunk);

        long updated = 0;
        std::memcpy(&updated, bytes, sizeof(long));
        if (ptrace(PTRACE_POKEDATA, m_pid, wordAddr, (void*) updated) < 0) {
            return false;
        }
        done += chunk;
    }
    return true;
}

bool Memory::readByte(uint64_t addr, uint8_t& out) const {
    return read(addr, &out, 1) == 1;
}

bool Memory::writeByte(uint64_t addr, uint8_t value) const {
    return write(addr, &value, 1);
}

} // namespace x64dbgr
