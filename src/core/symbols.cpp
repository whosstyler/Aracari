#include "core/symbols.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fmt/format.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace x64dbgr {

std::string SymbolHit::display() const {
    if (!found) {
        return {};
    }
    if (offset == 0) {
        return name;
    }
    return fmt::format("{}+0x{:x}", name, offset);
}

namespace {

// A file-backed module discovered in /proc/pid/maps.
struct MapModule {
    std::string path;
    uint64_t minStart = UINT64_MAX; // lowest mapping start for this file
};

std::vector<MapModule> parseMaps(pid_t pid) {
    std::unordered_map<std::string, MapModule> byPath;
    std::ifstream maps(fmt::format("/proc/{}/maps", pid));
    std::string line;
    while (std::getline(maps, line)) {
        // Format: start-end perms offset dev inode pathname
        uint64_t start = 0;
        uint64_t end = 0;
        char perms[8] = {};
        unsigned long long offset = 0;
        char dev[16] = {};
        unsigned long long inode = 0;
        int pathPos = 0;
        if (std::sscanf(line.c_str(), "%lx-%lx %7s %llx %15s %llu %n", &start, &end, perms, &offset,
                        dev, &inode, &pathPos) < 6) {
            continue;
        }
        std::string path;
        if (pathPos > 0 && (size_t) pathPos < line.size()) {
            path = line.substr(pathPos);
        }
        // Trim leading spaces.
        size_t firstNonSpace = path.find_first_not_of(' ');
        if (firstNonSpace == std::string::npos) {
            continue;
        }
        path = path.substr(firstNonSpace);
        if (path.empty() || path[0] == '[') {
            continue; // anonymous or special mapping
        }
        auto& mod = byPath[path];
        mod.path = path;
        mod.minStart = std::min(mod.minStart, start);
    }

    std::vector<MapModule> result;
    result.reserve(byPath.size());
    for (auto& [k, v] : byPath) {
        result.push_back(v);
    }
    return result;
}

std::string basename(const std::string& path) {
    size_t slash = path.find_last_of('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

// Reads an entire file into memory.
bool readFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return false;
    }
    std::streamsize size = f.tellg();
    if (size <= 0) {
        return false;
    }
    f.seekg(0);
    out.resize((size_t) size);
    return (bool) f.read(reinterpret_cast<char*>(out.data()), size);
}

} // namespace

SymbolIndex SymbolIndex::build(pid_t pid) {
    SymbolIndex index;
    index.m_strings.push_back('\0'); // offset 0 == empty name

    struct Collected {
        uint64_t address;
        std::string name;
        uint16_t moduleId;
        bool isFunc;
    };
    std::vector<Collected> collected;

    for (const auto& mod : parseMaps(pid)) {
        std::vector<uint8_t> data;
        if (!readFile(mod.path, data) || data.size() < sizeof(Elf64_Ehdr)) {
            continue;
        }
        const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(data.data());
        if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
            ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
            continue;
        }

        // Load bias: runtime base - lowest PT_LOAD vaddr. For ET_EXEC this is 0
        // (absolute vaddrs); for ET_DYN (PIE / .so) it's the mapping base.
        uint64_t minVaddr = UINT64_MAX;
        if (ehdr->e_phoff && ehdr->e_phnum) {
            const auto* phdrs =
                reinterpret_cast<const Elf64_Phdr*>(data.data() + ehdr->e_phoff);
            for (int i = 0; i < ehdr->e_phnum; ++i) {
                if (phdrs[i].p_type == PT_LOAD) {
                    minVaddr = std::min(minVaddr, (uint64_t) phdrs[i].p_vaddr);
                }
            }
        }
        if (minVaddr == UINT64_MAX) {
            minVaddr = 0;
        }
        uint64_t bias = 0;
        if (ehdr->e_type == ET_DYN) {
            bias = mod.minStart - (minVaddr & ~0xFFFULL);
        }

        const auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(data.data() + ehdr->e_shoff);
        if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) {
            continue;
        }
        uint16_t moduleId = (uint16_t) index.m_modules.size();
        std::string base = basename(mod.path);
        index.m_modules.push_back(base);

        bool any = false;
        for (int i = 0; i < ehdr->e_shnum; ++i) {
            if (shdrs[i].sh_type != SHT_SYMTAB && shdrs[i].sh_type != SHT_DYNSYM) {
                continue;
            }
            const Elf64_Shdr& sh = shdrs[i];
            if (sh.sh_link >= ehdr->e_shnum || sh.sh_entsize == 0) {
                continue;
            }
            const Elf64_Shdr& strSh = shdrs[sh.sh_link];
            if (sh.sh_offset + sh.sh_size > data.size() ||
                strSh.sh_offset + strSh.sh_size > data.size()) {
                continue;
            }
            const char* strtab = reinterpret_cast<const char*>(data.data() + strSh.sh_offset);
            size_t count = sh.sh_size / sh.sh_entsize;
            for (size_t s = 0; s < count; ++s) {
                const auto* sym = reinterpret_cast<const Elf64_Sym*>(
                    data.data() + sh.sh_offset + s * sh.sh_entsize);
                int type = ELF64_ST_TYPE(sym->st_info);
                if (type != STT_FUNC && type != STT_OBJECT) {
                    continue;
                }
                if (sym->st_value == 0 || sym->st_name == 0) {
                    continue;
                }
                if (strSh.sh_offset + sym->st_name >= data.size()) {
                    continue;
                }
                const char* name = strtab + sym->st_name;
                if (!name[0]) {
                    continue;
                }
                collected.push_back({sym->st_value + bias, name, moduleId, type == STT_FUNC});
                any = true;
            }
        }
        if (!any) {
            index.m_modules.pop_back();
        }
    }

    // Pack into the sorted index.
    std::sort(collected.begin(), collected.end(),
              [](const Collected& a, const Collected& b) { return a.address < b.address; });
    index.m_symbols.reserve(collected.size());
    for (const auto& c : collected) {
        Entry e;
        e.address = c.address;
        e.nameOffset = (uint32_t) index.m_strings.size();
        e.moduleId = c.moduleId;
        index.m_strings.insert(index.m_strings.end(), c.name.begin(), c.name.end());
        index.m_strings.push_back('\0');
        index.m_symbols.push_back(e);
        if (c.isFunc) {
            std::string mod = c.moduleId < index.m_modules.size()
                                  ? index.m_modules[c.moduleId]
                                  : std::string{};
            index.m_functions.push_back({c.address, c.name, std::move(mod)});
        }
    }
    return index;
}

SymbolIndex SymbolIndex::build(const std::string& elfPath, uint64_t loadBias) {
    SymbolIndex index;
    index.m_strings.push_back('\0');

    struct Collected {
        uint64_t address;
        std::string name;
        uint16_t moduleId;
        bool isFunc;
    };
    std::vector<Collected> collected;

    std::vector<uint8_t> data;
    if (!readFile(elfPath, data) || data.size() < sizeof(Elf64_Ehdr)) return index;

    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(data.data());
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64)
        return index;

    uint64_t bias = loadBias;
    if (ehdr->e_type == ET_DYN && bias == 0) {
        bias = 0x555555554000ULL;
    }

    uint16_t moduleId = (uint16_t)index.m_modules.size();
    index.m_modules.push_back(basename(elfPath));

    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) return index;
    const auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(data.data() + ehdr->e_shoff);

    for (int i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_type != SHT_SYMTAB && shdrs[i].sh_type != SHT_DYNSYM) continue;
        const Elf64_Shdr& sh = shdrs[i];
        if (sh.sh_link >= ehdr->e_shnum || sh.sh_entsize == 0) continue;
        const Elf64_Shdr& strSh = shdrs[sh.sh_link];
        if (sh.sh_offset + sh.sh_size > data.size() ||
            strSh.sh_offset + strSh.sh_size > data.size()) continue;
        const char* strtab = reinterpret_cast<const char*>(data.data() + strSh.sh_offset);
        size_t count = sh.sh_size / sh.sh_entsize;
        for (size_t s = 0; s < count; ++s) {
            const auto* sym = reinterpret_cast<const Elf64_Sym*>(
                data.data() + sh.sh_offset + s * sh.sh_entsize);
            int type = ELF64_ST_TYPE(sym->st_info);
            if (type != STT_FUNC && type != STT_OBJECT) continue;
            if (sym->st_value == 0 || sym->st_name == 0) continue;
            if (strSh.sh_offset + sym->st_name >= data.size()) continue;
            const char* name = strtab + sym->st_name;
            if (!name[0]) continue;
            collected.push_back({sym->st_value + bias, name, moduleId, type == STT_FUNC});
        }
    }

    std::sort(collected.begin(), collected.end(),
              [](const Collected& a, const Collected& b) { return a.address < b.address; });
    index.m_symbols.reserve(collected.size());
    for (const auto& c : collected) {
        Entry e;
        e.address = c.address;
        e.nameOffset = (uint32_t)index.m_strings.size();
        e.moduleId = c.moduleId;
        index.m_strings.insert(index.m_strings.end(), c.name.begin(), c.name.end());
        index.m_strings.push_back('\0');
        index.m_symbols.push_back(e);
        if (c.isFunc) {
            index.m_functions.push_back({c.address, c.name, index.m_modules[c.moduleId]});
        }
    }
    return index;
}

SymbolHit SymbolIndex::resolve(uint64_t addr, uint64_t maxDistance) const {
    SymbolHit hit;
    if (m_symbols.empty()) {
        return hit;
    }
    // Upper bound by address, then step back to the nearest preceding symbol.
    auto it = std::upper_bound(m_symbols.begin(), m_symbols.end(), addr,
                               [](uint64_t a, const Entry& e) { return a < e.address; });
    if (it == m_symbols.begin()) {
        return hit;
    }
    --it;
    if (addr - it->address > maxDistance) {
        return hit;
    }
    hit.found = true;
    hit.name = nameAt(it->nameOffset);
    hit.base = it->address;
    hit.offset = addr - it->address;
    if (it->moduleId < m_modules.size()) {
        hit.module = m_modules[it->moduleId];
    }
    return hit;
}

void SymbolIndex::mergeDiscovered(const std::vector<FunctionSymbol>& discovered) {
    if (discovered.empty()) return;

    // Build a set of existing addresses for O(log n) dedup.
    std::set<uint64_t> existing;
    for (const auto& f : m_functions) {
        existing.insert(f.address);
    }

    for (const auto& d : discovered) {
        if (existing.count(d.address)) continue;
        m_functions.push_back(d);
        existing.insert(d.address);
    }

    std::sort(m_functions.begin(), m_functions.end(),
              [](const FunctionSymbol& a, const FunctionSymbol& b) {
                  return a.address < b.address;
              });
}

bool SymbolIndex::lookup(const std::string& name, uint64_t& addrOut) const {
    for (const auto& e : m_symbols) {
        if (name == nameAt(e.nameOffset)) {
            addrOut = e.address;
            return true;
        }
    }
    return false;
}

} // namespace x64dbgr
