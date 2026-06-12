#include "core/function_analyzer.h"

#include <algorithm>
#include <cstring>
#include <set>

#include "core/memory.h"
#include "core/memory_map.h"
#include "core/symbols.h"
#include "disasm/disassembler.h"

namespace x64dbgr {

namespace {

// Read executable memory in chunks of this size.
constexpr size_t kChunkSize = 64 * 1024;

// Maximum instructions to decode per chunk (generous upper bound).
constexpr size_t kMaxInsns = kChunkSize;

// Prologue: endbr64 = f3 0f 1e fa (Intel CET, nearly universal on modern Linux)
bool isEndbr64(const uint8_t* p, size_t remaining) {
    if (remaining < 4) return false;
    return p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e && p[3] == 0xfa;
}

// Prologue: push rbp; mov rbp, rsp = 55 48 89 e5
bool isPushRbpMovRbpRsp(const uint8_t* p, size_t remaining) {
    if (remaining < 4) return false;
    return p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5;
}

// Prologue: push rbp; mov rbp, rsp (alternate encoding) = 55 48 8b ec
bool isPushRbpMovRbpRspAlt(const uint8_t* p, size_t remaining) {
    if (remaining < 4) return false;
    return p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x8b && p[3] == 0xec;
}

// Check if a byte looks like inter-function padding (int3 or nop).
bool isPadding(uint8_t b) {
    return b == 0xcc || b == 0x90 || b == 0x00;
}

} // namespace

std::vector<FunctionAnalyzer::Entry>
FunctionAnalyzer::analyze(const Memory& mem, const MemoryMap& map,
                          const SymbolIndex& symbols) {
    std::set<uint64_t> discovered;

    // Collect addresses already known from the symbol table so we skip them.
    std::set<uint64_t> known;
    for (const auto& f : symbols.functions()) {
        known.insert(f.address);
    }

    Disassembler disasm;
    std::vector<uint8_t> buf(kChunkSize);

    for (const auto& region : map.regions()) {
        // Only scan executable regions.
        if (region.perms.size() < 3 || region.perms[2] != 'x') continue;

        uint64_t addr = region.start;
        uint64_t end = region.end;

        while (addr < end) {
            size_t toRead = std::min((size_t)(end - addr), kChunkSize);
            size_t got = mem.read(addr, buf.data(), toRead);
            if (got == 0) break;

            // Pass 1: disassemble, collect direct CALL targets
            auto insns = disasm.decode(buf.data(), got, addr, kMaxInsns);
            for (const auto& insn : insns) {
                if (insn.isCall && insn.callTarget != 0) {
                    if (known.find(insn.callTarget) == known.end()) {
                        discovered.insert(insn.callTarget);
                    }
                }
                // Tail-call detection: unconditional JMP whose target is far
                // from the current instruction (> 4KB away, likely cross-function).
                if (insn.isJmp && insn.callTarget != 0) {
                    int64_t delta = (int64_t)insn.callTarget - (int64_t)insn.address;
                    if (delta < 0) delta = -delta;
                    if (delta > 0x1000) {
                        if (known.find(insn.callTarget) == known.end()) {
                            discovered.insert(insn.callTarget);
                        }
                    }
                }
            }

            // Pass 2: byte-pattern scan for prologues
            for (size_t i = 0; i < got; ++i) {
                uint64_t candidate = addr + i;
                if (known.count(candidate) || discovered.count(candidate)) continue;

                size_t rem = got - i;
                const uint8_t* p = buf.data() + i;

                // endbr64 at any position in executable memory is a valid entry.
                if (isEndbr64(p, rem)) {
                    discovered.insert(candidate);
                    i += 3; // skip past the 4-byte instruction
                    continue;
                }

                // push rbp; mov rbp, rsp — only trust it when preceded by
                // padding (int3/nop/zero) or at region start, to avoid false
                // positives inside function bodies.
                if (isPushRbpMovRbpRsp(p, rem) || isPushRbpMovRbpRspAlt(p, rem)) {
                    if (i == 0 || isPadding(buf[i - 1])) {
                        discovered.insert(candidate);
                        i += 3;
                    }
                }
            }

            addr += got;
        }
    }

    // Validate: only keep addresses that actually fall within an executable
    // region (call targets may point outside).
    std::vector<Entry> result;
    result.reserve(discovered.size());
    for (uint64_t a : discovered) {
        if (known.count(a)) continue;
        const MemoryRegion* r = map.regionAt(a);
        if (!r || r->perms.size() < 3 || r->perms[2] != 'x') continue;

        Entry e;
        e.address = a;
        // Find owning module.
        for (const auto& mod : map.modules()) {
            if (a >= mod.base && a < mod.end) {
                e.module = mod.name;
                break;
            }
        }
        result.push_back(std::move(e));
    }

    std::sort(result.begin(), result.end(),
              [](const Entry& a, const Entry& b) { return a.address < b.address; });
    return result;
}

} // namespace x64dbgr
