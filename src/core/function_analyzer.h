#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace x64dbgr {

class Memory;
class MemoryMap;
class SymbolIndex;

// Discovers function entry points by scanning executable memory regions for
// CALL targets and prologue byte patterns. Produces sub_XXXX entries for any
// address not already covered by the symbol table.
class FunctionAnalyzer {
public:
    struct Entry {
        uint64_t address = 0;
        std::string module;
    };

    // Scans all executable regions of the tracee, extracts direct CALL targets
    // and matches prologue patterns (endbr64, push rbp; mov rbp,rsp).
    // Returns discovered entries that are NOT already in `symbols`.
    static std::vector<Entry> analyze(const Memory& mem, const MemoryMap& map,
                                      const SymbolIndex& symbols);
};

} // namespace x64dbgr
