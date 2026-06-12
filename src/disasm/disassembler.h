#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace x64dbgr {

// One decoded instruction line, ready for display in the disassembly pane.
struct Instruction {
    uint64_t address = 0;
    size_t length = 0;
    std::string bytes;    // hex byte string, e.g. "48 89 e5"
    std::string mnemonic; // e.g. "mov"
    std::string operands; // e.g. "rbp, rsp"
    std::string text;     // full "mov rbp, rsp"
    bool isCall = false;    // true for CALL (used by step-over)
    bool isRet = false;     // true for RET/RETN
    bool isJmp = false;     // true for unconditional JMP
    uint64_t callTarget = 0; // resolved target for direct CALL/JMP (0 if indirect)
    bool isValid = false;
};

// Thin wrapper over Zydis for 64-bit decoding.
class Disassembler {
public:
    Disassembler();

    // Decodes a single instruction from `code` (size `len`) that lives at
    // runtime address `runtimeAddress`. Returns an Instruction; check isValid.
    Instruction decodeOne(const uint8_t* code, size_t len, uint64_t runtimeAddress) const;

    // Decodes up to `maxInstructions` starting at `runtimeAddress` from a byte
    // buffer. Stops early on an invalid instruction or buffer end.
    std::vector<Instruction> decode(const uint8_t* code, size_t len, uint64_t runtimeAddress,
                                    size_t maxInstructions) const;
};

} // namespace x64dbgr
