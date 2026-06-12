#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace x64dbgr {

// A resolved symbol: a function/object name and the runtime address it starts
// at (after applying the module's load bias).
struct Symbol {
    uint64_t address = 0;
    std::string name;
};

// A function symbol, materialised for the Functions pane (kept with its owning
// module's basename for display).
struct FunctionSymbol {
    uint64_t address = 0;
    std::string name;
    std::string module;
};

// The outcome of resolving an address to a symbol.
struct SymbolHit {
    bool found = false;
    std::string name;     // bare symbol name
    uint64_t base = 0;    // symbol start address
    uint64_t offset = 0;  // addr - base
    std::string module;   // owning module (basename)

    // "name+0x10" / "name" / "" formatting.
    std::string display() const;
};

// An immutable, sorted index of symbols across all loaded modules of a process.
// Built once per launch/attach by SymbolIndex::build and then shared read-only
// with the GUI thread via shared_ptr.
class SymbolIndex {
public:
    // Parses /proc/<pid>/maps and the ELF symbol tables of every file-backed
    // executable mapping, applying each module's load bias.
    static SymbolIndex build(pid_t pid);

    // Builds from a single ELF file path with a given load bias (for emulation).
    static SymbolIndex build(const std::string& elfPath, uint64_t loadBias = 0);

    // Resolves an address to the nearest preceding symbol within maxDistance.
    SymbolHit resolve(uint64_t addr, uint64_t maxDistance = 0x100000) const;

    // Looks up the exact address of a symbol by name (first match). Returns
    // false if not found.
    bool lookup(const std::string& name, uint64_t& addrOut) const;

    size_t size() const { return m_symbols.size(); }

    // Function symbols (STT_FUNC + discovered) sorted by address, for the
    // Functions pane.
    const std::vector<FunctionSymbol>& functions() const { return m_functions; }

    // Merges analysis-discovered function entries into the function list.
    // Entries whose address already exists are skipped (real names win).
    // Must be called before the index is shared via shared_ptr.
    void mergeDiscovered(const std::vector<FunctionSymbol>& discovered);

private:
    struct Entry {
        uint64_t address;
        uint32_t nameOffset; // index into m_strings
        uint16_t moduleId;
    };

    std::vector<Entry> m_symbols;             // sorted by address
    std::vector<char> m_strings;              // packed NUL-terminated names
    std::vector<std::string> m_modules;
    std::vector<FunctionSymbol> m_functions;  // STT_FUNC only, sorted by address

    const char* nameAt(uint32_t off) const { return m_strings.data() + off; }
};

} // namespace x64dbgr
