#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace x64dbgr {

class Memory;

// One VMA line from /proc/<pid>/maps.
struct MemoryRegion {
    uint64_t start = 0;
    uint64_t end = 0;
    std::string perms;   // e.g. "r-xp"
    uint64_t offset = 0; // file offset of this mapping
    std::string path;    // empty for anonymous mappings
};

// File-backed module aggregated from one or more VMAs sharing the same path.
struct ModuleInfo {
    std::string path;
    std::string name; // basename of path
    uint64_t base = 0; // lowest mapping start
    uint64_t end = 0;  // highest mapping end (exclusive)
    std::vector<MemoryRegion> regions;
};

// Parsed /proc/<pid>/maps for a traced process. Built on launch/attach and
// shared with the script engine for module dumps and memory-map queries.
class MemoryMap {
public:
    static MemoryMap build(pid_t pid);

    const std::vector<MemoryRegion>& regions() const { return m_regions; }
    const std::vector<ModuleInfo>& modules() const { return m_modules; }

    // Finds a module whose basename or full path contains `query` (case
    // insensitive). Returns nullptr if no match.
    const ModuleInfo* findModule(const std::string& query) const;

    // Finds the region containing `addr`, or nullptr.
    const MemoryRegion* regionAt(uint64_t addr) const;

    // Writes readable portions of a module's in-memory image to `outPath`.
    // preserveLayout=true fills [base,end) with zeros and places each VMA at
    // its virtual offset (useful for rebasing / carving). false concatenates
    // readable VMAs only.
    bool dumpModule(Memory* mem, const std::string& query, const std::string& outPath,
                    bool preserveLayout = true) const;

    // Dumps a raw address range from the tracee to a host file.
    static bool dumpRange(Memory* mem, uint64_t addr, uint64_t size, const std::string& outPath);

    // Copies the on-disk file backing a module (from its maps path).
    static bool copyModuleFromDisk(const std::string& query, const MemoryMap& map,
                                   const std::string& outPath);

private:
    std::vector<MemoryRegion> m_regions;
    std::vector<ModuleInfo> m_modules;
};

} // namespace x64dbgr
