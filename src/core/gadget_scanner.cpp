#include "core/gadget_scanner.h"

#include <algorithm>
#include <set>
#include <unordered_set>

#include <fmt/format.h>

#include "core/memory.h"
#include "core/memory_map.h"
#include "disasm/disassembler.h"

namespace x64dbgr {

namespace {

constexpr size_t kChunkSize = 64 * 1024;

// Terminators we search for.
struct Terminator {
    const uint8_t* bytes;
    int len;
    const char* text;
};

const uint8_t kRet[] = {0xC3};
const uint8_t kSyscall[] = {0x0F, 0x05};
const uint8_t kInt80[] = {0xCD, 0x80};

const Terminator kTerminators[] = {
    {kRet, 1, "ret"},
    {kSyscall, 2, "syscall"},
    {kInt80, 2, "int 0x80"},
};

std::string bytesToHex(const uint8_t* data, int len) {
    std::string out;
    for (int i = 0; i < len; ++i) {
        if (i) out += ' ';
        out += fmt::format("{:02x}", data[i]);
    }
    return out;
}

} // namespace

std::vector<Gadget> GadgetScanner::scan(const Memory& mem, const MemoryMap& map) {
    // Dedup by disassembly text to avoid thousands of identical gadgets.
    std::unordered_set<std::string> seen;
    std::vector<Gadget> gadgets;

    Disassembler disasm;
    std::vector<uint8_t> buf(kChunkSize + kMaxBack);

    for (const auto& region : map.regions()) {
        if (region.perms.size() < 3 || region.perms[2] != 'x') continue;

        // Find the module name for this region.
        std::string modName;
        for (const auto& mod : map.modules()) {
            if (region.start >= mod.base && region.start < mod.end) {
                modName = mod.name;
                break;
            }
        }

        uint64_t addr = region.start;
        uint64_t end = region.end;

        while (addr < end) {
            size_t toRead = std::min((size_t)(end - addr), kChunkSize);
            size_t got = mem.read(addr, buf.data(), toRead);
            if (got == 0) break;

            // Scan for terminators in this chunk.
            for (const auto& term : kTerminators) {
                for (size_t pos = 0; pos + term.len <= got; ++pos) {
                    bool match = true;
                    for (int j = 0; j < term.len; ++j) {
                        if (buf[pos + j] != term.bytes[j]) { match = false; break; }
                    }
                    if (!match) continue;

                    uint64_t termAddr = addr + pos;

                    // Try decoding backwards from 1..kMaxBack bytes before the
                    // terminator. For each starting offset, decode forward and
                    // check if the decoded instructions land exactly at the
                    // terminator.
                    for (int back = 1; back <= kMaxBack && back <= (int)pos; ++back) {
                        size_t startOff = pos - back;
                        uint64_t startAddr = addr + startOff;
                        int totalLen = back + term.len;
                        const uint8_t* code = buf.data() + startOff;

                        auto insns = disasm.decode(code, totalLen, startAddr, kMaxDepth + 1);
                        if (insns.empty()) continue;

                        // Check: instructions must cover exactly back bytes,
                        // then the terminator sits right after.
                        size_t decodedBytes = 0;
                        for (const auto& in : insns) decodedBytes += in.length;
                        if (decodedBytes != (size_t)totalLen) continue;

                        // Last instruction must be the terminator.
                        const auto& lastInsn = insns.back();
                        if (lastInsn.address != termAddr) continue;

                        // Skip trivially useless gadgets (just the terminator
                        // alone, or gadgets starting with another ret).
                        if (insns.size() <= 1) continue;
                        if (insns[0].mnemonic == "ret") continue;

                        // Build the disassembly string.
                        std::string disasmStr;
                        for (const auto& in : insns) {
                            if (!disasmStr.empty()) disasmStr += " ; ";
                            disasmStr += in.text;
                        }

                        // Dedup: keep the shortest gadget for each unique
                        // disassembly (within same module).
                        std::string key = modName + "|" + disasmStr;
                        if (seen.count(key)) continue;
                        seen.insert(key);

                        Gadget g;
                        g.address = startAddr;
                        g.disasm = std::move(disasmStr);
                        g.bytes = bytesToHex(code, totalLen);
                        g.module = modName;
                        g.length = totalLen;
                        gadgets.push_back(std::move(g));
                    }
                }
            }
            addr += got;
        }
    }

    std::sort(gadgets.begin(), gadgets.end(),
              [](const Gadget& a, const Gadget& b) { return a.address < b.address; });
    return gadgets;
}

} // namespace x64dbgr
