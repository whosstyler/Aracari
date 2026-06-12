#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace x64dbgr {

class Memory;
class MemoryMap;

struct Gadget {
    uint64_t address = 0;
    std::string disasm;  // e.g. "pop rdi ; ret"
    std::string bytes;   // hex byte string
    std::string module;
    int length = 0;      // total byte length
};

// Scans executable memory regions for ROP gadgets: instruction sequences ending
// in ret (0xC3), syscall (0x0F 0x05), or int 0x80.
class GadgetScanner {
public:
    // Max instructions per gadget (excluding the terminator).
    static constexpr int kMaxDepth = 5;
    // Max bytes to look back from a terminator.
    static constexpr int kMaxBack = 20;

    static std::vector<Gadget> scan(const Memory& mem, const MemoryMap& map);
};

} // namespace x64dbgr
