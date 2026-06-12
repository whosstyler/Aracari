#include "core/memory_map.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <fmt/format.h>
#include <map>

#include "core/memory.h"

namespace x64dbgr {

namespace {

std::string basename(const std::string& path) {
    size_t slash = path.find_last_of('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool containsCaseInsensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) {
        return true;
    }
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower((unsigned char) a) ==
                                     std::tolower((unsigned char) b);
                          });
    return it != haystack.end();
}

bool writeFile(const std::string& path, const void* data, size_t len) {
    std::ofstream f(path, std::ios::binary);
    if (!f) {
        return false;
    }
    if (len > 0) {
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    }
    return static_cast<bool>(f);
}

bool copyFile(const std::string& src, const std::string& dst) {
    std::ifstream in(src, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ofstream out(dst, std::ios::binary);
    if (!out) {
        return false;
    }
    out << in.rdbuf();
    return static_cast<bool>(out);
}

} // namespace

MemoryMap MemoryMap::build(pid_t pid) {
    MemoryMap map;
    std::ifstream maps(fmt::format("/proc/{}/maps", pid));
    std::string line;
    std::map<std::string, ModuleInfo> byPath;

    while (std::getline(maps, line)) {
        uint64_t start = 0;
        uint64_t end = 0;
        char perms[8] = {};
        unsigned long long offset = 0;
        char dev[16] = {};
        unsigned long long inode = 0;
        int pathPos = 0;
        if (std::sscanf(line.c_str(), "%lx-%lx %7s %llx %15s %llu %n", &start, &end, perms,
                        &offset, dev, &inode, &pathPos) < 6) {
            continue;
        }
        MemoryRegion r;
        r.start = start;
        r.end = end;
        r.perms = perms;
        r.offset = static_cast<uint64_t>(offset);
        if (pathPos > 0 && static_cast<size_t>(pathPos) < line.size()) {
            std::string path = line.substr(pathPos);
            size_t first = path.find_first_not_of(' ');
            if (first != std::string::npos) {
                r.path = path.substr(first);
            }
        }
        map.m_regions.push_back(r);

        if (!r.path.empty() && r.path[0] != '[') {
            auto& mod = byPath[r.path];
            if (mod.path.empty()) {
                mod.path = r.path;
                mod.name = basename(r.path);
                mod.base = start;
                mod.end = end;
            } else {
                mod.base = std::min(mod.base, start);
                mod.end = std::max(mod.end, end);
            }
            mod.regions.push_back(r);
        }
    }

    map.m_modules.reserve(byPath.size());
    for (auto& [k, v] : byPath) {
        map.m_modules.push_back(std::move(v));
    }
    std::sort(map.m_modules.begin(), map.m_modules.end(),
              [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });
    return map;
}

const ModuleInfo* MemoryMap::findModule(const std::string& query) const {
    const std::string baseQuery = basename(query);
    for (const auto& m : m_modules) {
        if (containsCaseInsensitive(m.name, query) || containsCaseInsensitive(m.path, query) ||
            (baseQuery != query && containsCaseInsensitive(m.name, baseQuery)) ||
            (baseQuery != query && containsCaseInsensitive(m.path, baseQuery))) {
            return &m;
        }
    }
    return nullptr;
}

const MemoryRegion* MemoryMap::regionAt(uint64_t addr) const {
    for (const auto& r : m_regions) {
        if (addr >= r.start && addr < r.end) {
            return &r;
        }
    }
    return nullptr;
}

bool MemoryMap::dumpRange(Memory* mem, uint64_t addr, uint64_t size, const std::string& outPath) {
    if (!mem || size == 0) {
        return false;
    }
    std::vector<uint8_t> buf = mem->readBuffer(addr, static_cast<size_t>(size));
    if (buf.empty()) {
        return false;
    }
    return writeFile(outPath, buf.data(), buf.size());
}

bool MemoryMap::dumpModule(Memory* mem, const std::string& query, const std::string& outPath,
                           bool preserveLayout) const {
    const ModuleInfo* mod = findModule(query);
    if (!mod || !mem) {
        return false;
    }
    if (mod->end <= mod->base) {
        return false;
    }

    if (!preserveLayout) {
        std::vector<uint8_t> out;
        for (const auto& r : mod->regions) {
            if (r.perms.find('r') == std::string::npos) {
                continue;
            }
            std::vector<uint8_t> chunk = mem->readBuffer(r.start, r.end - r.start);
            out.insert(out.end(), chunk.begin(), chunk.end());
        }
        if (out.empty()) {
            return false;
        }
        return writeFile(outPath, out.data(), out.size());
    }

    const size_t span = static_cast<size_t>(mod->end - mod->base);
    std::vector<uint8_t> buf(span, 0);
    for (const auto& r : mod->regions) {
        if (r.perms.find('r') == std::string::npos) {
            continue;
        }
        const size_t off = static_cast<size_t>(r.start - mod->base);
        const size_t len = static_cast<size_t>(r.end - r.start);
        if (off + len > buf.size()) {
            continue;
        }
        mem->read(r.start, buf.data() + off, len);
    }
    return writeFile(outPath, buf.data(), buf.size());
}

bool MemoryMap::copyModuleFromDisk(const std::string& query, const MemoryMap& map,
                                   const std::string& outPath) {
    const ModuleInfo* mod = map.findModule(query);
    if (!mod || mod->path.empty()) {
        return false;
    }
    return copyFile(mod->path, outPath);
}

} // namespace x64dbgr
