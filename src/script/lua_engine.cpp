#include "script/lua_engine.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <fmt/format.h>
#include <vector>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

#include "core/memory.h"
#include "core/memory_map.h"
#include "core/process.h"
#include "core/registers.h"
#include "core/symbols.h"

namespace x64dbgr {

namespace {

// Registry key under which the owning ScriptEngine* is stashed.
constexpr const char* kSelfKey = "x64dbgr.self";

ScriptEngine* self(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, kSelfKey);
    auto* p = static_cast<ScriptEngine*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    return p;
}

// Maps a register name to its field within a Registers snapshot. Returns null
// for unknown names.
uint64_t* regField(Registers& r, const std::string& name) {
    static const struct {
        const char* name;
        size_t offset;
    } kMap[] = {
        {"rax", offsetof(Registers, rax)}, {"rbx", offsetof(Registers, rbx)},
        {"rcx", offsetof(Registers, rcx)}, {"rdx", offsetof(Registers, rdx)},
        {"rsi", offsetof(Registers, rsi)}, {"rdi", offsetof(Registers, rdi)},
        {"rbp", offsetof(Registers, rbp)}, {"rsp", offsetof(Registers, rsp)},
        {"r8", offsetof(Registers, r8)},   {"r9", offsetof(Registers, r9)},
        {"r10", offsetof(Registers, r10)}, {"r11", offsetof(Registers, r11)},
        {"r12", offsetof(Registers, r12)}, {"r13", offsetof(Registers, r13)},
        {"r14", offsetof(Registers, r14)}, {"r15", offsetof(Registers, r15)},
        {"rip", offsetof(Registers, rip)}, {"rflags", offsetof(Registers, rflags)},
    };
    for (const auto& m : kMap) {
        if (name == m.name) {
            return reinterpret_cast<uint64_t*>(reinterpret_cast<char*>(&r) + m.offset);
        }
    }
    return nullptr;
}

uint64_t toAddr(lua_State* L, int idx) {
    return static_cast<uint64_t>(luaL_checkinteger(L, idx));
}

std::vector<uint8_t> parseHexPattern(const char* s);

// log / print

int l_log(lua_State* L) {
    ScriptEngine* eng = self(L);
    int n = lua_gettop(L);
    std::string out;
    for (int i = 1; i <= n; ++i) {
        size_t len = 0;
        const char* s = luaL_tolstring(L, i, &len); // converts any value to string
        if (i > 1) {
            out.push_back('\t');
        }
        out.append(s, len);
        lua_pop(L, 1); // luaL_tolstring pushes a copy
    }
    eng->emit(out);
    return 0;
}

// control

int l_cont(lua_State* L) {
    self(L)->requestContinue();
    return 0;
}

int l_pause(lua_State* L) {
    self(L)->requestPause();
    return 0;
}

// argument helpers (SysV AMD64 integer calling convention)

int l_arg(lua_State* L) {
    ScriptEngine* eng = self(L);
    lua_Integer n = luaL_checkinteger(L, 1);
    Process* p = eng->process();
    if (!p || !p->isRunning() || n < 1) {
        lua_pushnil(L);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    uint64_t value = 0;
    switch (n) {
    case 1: value = r.rdi; break;
    case 2: value = r.rsi; break;
    case 3: value = r.rdx; break;
    case 4: value = r.rcx; break;
    case 5: value = r.r8; break;
    case 6: value = r.r9; break;
    default: {
        // 7th+ integer args spill to the stack just above the return address.
        Memory* mem = eng->memory();
        if (!mem) {
            lua_pushnil(L);
            return 1;
        }
        uint64_t addr = r.rsp + 8 * static_cast<uint64_t>(n - 6);
        if (mem->read(addr, &value, sizeof(value)) != sizeof(value)) {
            lua_pushnil(L);
            return 1;
        }
    }
    }
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}

int l_ret(lua_State* L) {
    ScriptEngine* eng = self(L);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushnil(L);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    if (lua_gettop(L) >= 1) {
        // ret(addr) — spoof: write addr to [RSP]
        uint64_t addr = toAddr(L, 1);
        bool ok = mem->write(r.rsp, &addr, sizeof(addr));
        lua_pushboolean(L, ok);
        return 1;
    }
    // ret() — read current return address from [RSP]
    uint64_t value = 0;
    if (mem->read(r.rsp, &value, sizeof(value)) != sizeof(value)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}

// stack table

int stack_spoof(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushboolean(L, false);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushboolean(L, false);
        return 1;
    }
    bool ok = mem->write(r.rsp, &addr, sizeof(addr));
    if (ok)
        eng->emit(fmt::format("spoofed return -> 0x{:x}", addr));
    lua_pushboolean(L, ok);
    return 1;
}

int stack_read(lua_State* L) {
    ScriptEngine* eng = self(L);
    lua_Integer offset = luaL_checkinteger(L, 1);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushnil(L);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    uint64_t value = 0;
    if (mem->read(r.rsp + static_cast<uint64_t>(offset), &value, sizeof(value)) != sizeof(value)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}

int stack_write(lua_State* L) {
    ScriptEngine* eng = self(L);
    lua_Integer offset = luaL_checkinteger(L, 1);
    uint64_t value = toAddr(L, 2);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushboolean(L, false);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushboolean(L, false);
        return 1;
    }
    bool ok = mem->write(r.rsp + static_cast<uint64_t>(offset), &value, sizeof(value));
    lua_pushboolean(L, ok);
    return 1;
}

int stack_push(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t value = toAddr(L, 1);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushboolean(L, false);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushboolean(L, false);
        return 1;
    }
    r.rsp -= 8;
    bool ok = p->setRegisters(r) && mem->write(r.rsp, &value, sizeof(value));
    lua_pushboolean(L, ok);
    return 1;
}

int stack_pop(lua_State* L) {
    ScriptEngine* eng = self(L);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushnil(L);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    uint64_t value = 0;
    if (mem->read(r.rsp, &value, sizeof(value)) != sizeof(value)) {
        lua_pushnil(L);
        return 1;
    }
    r.rsp += 8;
    p->setRegisters(r);
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}

int stack_chain(lua_State* L) {
    ScriptEngine* eng = self(L);
    luaL_checktype(L, 1, LUA_TTABLE);
    Process* p = eng->process();
    Memory* mem = eng->memory();
    if (!p || !p->isRunning() || !mem) {
        lua_pushboolean(L, false);
        return 1;
    }
    Registers r{};
    if (!p->getRegisters(r)) {
        lua_pushboolean(L, false);
        return 1;
    }
    lua_Integer n = luaL_len(L, 1);
    uint64_t rsp = r.rsp;
    for (lua_Integer i = 1; i <= n; ++i) {
        lua_rawgeti(L, 1, i);
        uint64_t addr = static_cast<uint64_t>(luaL_checkinteger(L, -1));
        lua_pop(L, 1);
        if (!mem->write(rsp, &addr, sizeof(addr))) {
            lua_pushboolean(L, false);
            return 1;
        }
        rsp += 8;
    }
    eng->emit(fmt::format("wrote {} addresses to stack chain at RSP=0x{:x}", (int)n, r.rsp));
    lua_pushboolean(L, true);
    return 1;
}

// patch table

int patch_nop(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer len = luaL_checkinteger(L, 2);
    Memory* mem = eng->memory();
    if (!mem || len <= 0) {
        lua_pushboolean(L, false);
        return 1;
    }
    std::vector<uint8_t> nops(static_cast<size_t>(len), 0x90);
    bool ok = mem->write(addr, nops.data(), nops.size());
    lua_pushboolean(L, ok);
    return 1;
}

int patch_int3(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer len = luaL_checkinteger(L, 2);
    Memory* mem = eng->memory();
    if (!mem || len <= 0) {
        lua_pushboolean(L, false);
        return 1;
    }
    std::vector<uint8_t> cc(static_cast<size_t>(len), 0xCC);
    bool ok = mem->write(addr, cc.data(), cc.size());
    lua_pushboolean(L, ok);
    return 1;
}

int patch_bytes(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    const char* hex = luaL_checkstring(L, 2);
    Memory* mem = eng->memory();
    if (!mem) {
        lua_pushboolean(L, false);
        return 1;
    }
    std::vector<uint8_t> bytes = parseHexPattern(hex);
    if (bytes.empty()) {
        lua_pushboolean(L, false);
        return 1;
    }
    bool ok = mem->write(addr, bytes.data(), bytes.size());
    lua_pushboolean(L, ok);
    return 1;
}

// regs metatable

int regs_index(lua_State* L) {
    ScriptEngine* eng = self(L);
    const char* key = luaL_checkstring(L, 2);
    Process* p = eng->process();
    Registers r{};
    if (!p || !p->isRunning() || !p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    uint64_t* field = regField(r, key);
    if (!field) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(*field));
    return 1;
}

int regs_newindex(lua_State* L) {
    ScriptEngine* eng = self(L);
    const char* key = luaL_checkstring(L, 2);
    uint64_t value = static_cast<uint64_t>(luaL_checkinteger(L, 3));
    Process* p = eng->process();
    Registers r{};
    if (!p || !p->isRunning() || !p->getRegisters(r)) {
        return 0;
    }
    uint64_t* field = regField(r, key);
    if (!field) {
        return luaL_error(L, "unknown register '%s'", key);
    }
    *field = value;
    p->setRegisters(r);
    return 0;
}

// mem table

int mem_read(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer len = luaL_checkinteger(L, 2);
    Memory* mem = eng->memory();
    if (!mem || len <= 0) {
        lua_pushnil(L);
        return 1;
    }
    std::vector<uint8_t> buf = mem->readBuffer(addr, static_cast<size_t>(len));
    lua_pushlstring(L, reinterpret_cast<const char*>(buf.data()), buf.size());
    return 1;
}

int mem_write(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    size_t len = 0;
    const char* data = luaL_checklstring(L, 2, &len);
    Memory* mem = eng->memory();
    bool ok = mem && mem->write(addr, data, len);
    lua_pushboolean(L, ok);
    return 1;
}

template <typename T>
int mem_read_int(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    Memory* mem = eng->memory();
    T value{};
    if (!mem || mem->read(addr, &value, sizeof(value)) != sizeof(value)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}

template <typename T>
int mem_write_int(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    T value = static_cast<T>(luaL_checkinteger(L, 2));
    Memory* mem = eng->memory();
    bool ok = mem && mem->write(addr, &value, sizeof(value));
    lua_pushboolean(L, ok);
    return 1;
}

int mem_cstr(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer cap = luaL_optinteger(L, 2, 256);
    Memory* mem = eng->memory();
    if (!mem || cap <= 0) {
        lua_pushnil(L);
        return 1;
    }
    std::vector<uint8_t> buf = mem->readBuffer(addr, static_cast<size_t>(cap));
    size_t n = 0;
    while (n < buf.size() && buf[n] != 0) {
        ++n;
    }
    lua_pushlstring(L, reinterpret_cast<const char*>(buf.data()), n);
    return 1;
}

// sym table

int sym_resolve(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    const SymbolIndex* idx = eng->symbols();
    if (!idx) {
        lua_pushstring(L, "");
        return 1;
    }
    SymbolHit hit = idx->resolve(addr);
    lua_pushstring(L, hit.display().c_str());
    return 1;
}

int sym_addr(lua_State* L) {
    ScriptEngine* eng = self(L);
    const char* name = luaL_checkstring(L, 1);
    const SymbolIndex* idx = eng->symbols();
    uint64_t addr = 0;
    if (!idx || !idx->lookup(name, addr)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(addr));
    return 1;
}

// bp table

int bp_set(lua_State* L) {
    self(L)->requestBreakpoint("set", toAddr(L, 1));
    return 0;
}

int bp_remove(lua_State* L) {
    self(L)->requestBreakpoint("remove", toAddr(L, 1));
    return 0;
}

void setTableFn(lua_State* L, const char* name, lua_CFunction fn) {
    lua_pushcfunction(L, fn);
    lua_setfield(L, -2, name);
}

void pushRegion(lua_State* L, const MemoryRegion& r) {
    lua_newtable(L);
    lua_pushinteger(L, static_cast<lua_Integer>(r.start));
    lua_setfield(L, -2, "start");
    lua_pushinteger(L, static_cast<lua_Integer>(r.end));
    lua_setfield(L, -2, "end");
    lua_pushinteger(L, static_cast<lua_Integer>(r.end - r.start));
    lua_setfield(L, -2, "size");
    lua_pushstring(L, r.perms.c_str());
    lua_setfield(L, -2, "perms");
    lua_pushinteger(L, static_cast<lua_Integer>(r.offset));
    lua_setfield(L, -2, "offset");
    lua_pushstring(L, r.path.c_str());
    lua_setfield(L, -2, "path");
}

void pushModule(lua_State* L, const ModuleInfo& m) {
    lua_newtable(L);
    lua_pushstring(L, m.name.c_str());
    lua_setfield(L, -2, "name");
    lua_pushstring(L, m.path.c_str());
    lua_setfield(L, -2, "path");
    lua_pushinteger(L, static_cast<lua_Integer>(m.base));
    lua_setfield(L, -2, "base");
    lua_pushinteger(L, static_cast<lua_Integer>(m.end));
    lua_setfield(L, -2, "end");
    lua_pushinteger(L, static_cast<lua_Integer>(m.end - m.base));
    lua_setfield(L, -2, "size");
}

std::vector<uint8_t> parseHexPattern(const char* s) {
    std::vector<uint8_t> out;
    while (*s) {
        while (*s && std::isspace((unsigned char) *s)) {
            ++s;
        }
        if (!*s) {
            break;
        }
        char* end = nullptr;
        unsigned long byte = std::strtoul(s, &end, 16);
        if (end == s) {
            ++s;
            continue;
        }
        out.push_back(static_cast<uint8_t>(byte & 0xFF));
        s = end;
    }
    return out;
}

std::string toHexString(const uint8_t* data, size_t len, bool spaced) {
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        if (spaced && i > 0) {
            out.push_back(' ');
        }
        out += fmt::format("{:02x}", data[i]);
    }
    return out;
}

const ModuleInfo* moduleByName(lua_State* L, int idx) {
    ScriptEngine* eng = self(L);
    const MemoryMap* map = eng->memoryMap();
    if (!map) {
        return nullptr;
    }
    if (lua_isinteger(L, idx)) {
        lua_Integer i = lua_tointeger(L, idx);
        const auto& mods = map->modules();
        if (i < 0 || static_cast<size_t>(i) >= mods.size()) {
            return nullptr;
        }
        return &mods[static_cast<size_t>(i)];
    }
    const char* query = luaL_checkstring(L, idx);
    return map->findModule(query);
}

// proc

int proc_pid(lua_State* L) {
    Process* p = self(L)->process();
    if (!p || !p->isRunning()) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, p->pid());
    return 1;
}

// file (host filesystem)

int file_write(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    size_t len = 0;
    const char* data = luaL_checklstring(L, 2, &len);
    std::ofstream f(path, std::ios::binary);
    if (!f) {
        lua_pushboolean(L, false);
        return 1;
    }
    if (len > 0) {
        f.write(data, static_cast<std::streamsize>(len));
    }
    lua_pushboolean(L, static_cast<bool>(f));
    return 1;
}

int file_append(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    size_t len = 0;
    const char* data = luaL_checklstring(L, 2, &len);
    std::ofstream f(path, std::ios::binary | std::ios::app);
    if (!f) {
        lua_pushboolean(L, false);
        return 1;
    }
    if (len > 0) {
        f.write(data, static_cast<std::streamsize>(len));
    }
    lua_pushboolean(L, static_cast<bool>(f));
    return 1;
}

int file_read(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    lua_Integer maxBytes = luaL_optinteger(L, 2, 64 * 1024 * 1024);
    if (maxBytes <= 0) {
        lua_pushnil(L);
        return 1;
    }
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        lua_pushnil(L);
        return 1;
    }
    std::streamsize size = f.tellg();
    if (size < 0) {
        lua_pushnil(L);
        return 1;
    }
    if (size > maxBytes) {
        size = static_cast<std::streamsize>(maxBytes);
    }
    f.seekg(0);
    std::string buf(static_cast<size_t>(size), '\0');
    if (size > 0) {
        f.read(buf.data(), size);
    }
    lua_pushlstring(L, buf.data(), buf.size());
    return 1;
}

// util

int util_hex(lua_State* L) {
    size_t len = 0;
    const char* data = luaL_checklstring(L, 1, &len);
    bool spaced = lua_toboolean(L, 2);
    std::string hex = toHexString(reinterpret_cast<const uint8_t*>(data), len, spaced);
    lua_pushstring(L, hex.c_str());
    return 1;
}

int util_unhex(lua_State* L) {
    const char* s = luaL_checkstring(L, 1);
    std::vector<uint8_t> bytes = parseHexPattern(s);
    lua_pushlstring(L, reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return 1;
}

// extended mem

int mem_dump(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer size = luaL_checkinteger(L, 2);
    const char* path = luaL_checkstring(L, 3);
    Memory* mem = eng->memory();
    bool ok = mem && size > 0 && MemoryMap::dumpRange(mem, addr, static_cast<uint64_t>(size), path);
    lua_pushboolean(L, ok);
    return 1;
}

int mem_hex(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer len = luaL_checkinteger(L, 2);
    bool spaced = lua_toboolean(L, 3);
    Memory* mem = eng->memory();
    if (!mem || len <= 0) {
        lua_pushnil(L);
        return 1;
    }
    std::vector<uint8_t> buf = mem->readBuffer(addr, static_cast<size_t>(len));
    std::string hex = toHexString(buf.data(), buf.size(), spaced);
    lua_pushstring(L, hex.c_str());
    return 1;
}

int mem_scan(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    lua_Integer len = luaL_checkinteger(L, 2);
    const char* pattern = luaL_checkstring(L, 3);
    Memory* mem = eng->memory();
    std::vector<uint8_t> pat = parseHexPattern(pattern);
    if (!mem || len <= 0 || pat.empty()) {
        lua_pushnil(L);
        return 1;
    }
    std::vector<uint8_t> buf = mem->readBuffer(addr, static_cast<size_t>(len));
    if (buf.size() < pat.size()) {
        lua_pushnil(L);
        return 1;
    }
    for (size_t i = 0; i + pat.size() <= buf.size(); ++i) {
        if (std::memcmp(buf.data() + i, pat.data(), pat.size()) == 0) {
            lua_pushinteger(L, static_cast<lua_Integer>(addr + i));
            return 1;
        }
    }
    lua_pushnil(L);
    return 1;
}

int mem_region(lua_State* L) {
    ScriptEngine* eng = self(L);
    uint64_t addr = toAddr(L, 1);
    const MemoryMap* map = eng->memoryMap();
    if (!map) {
        lua_pushnil(L);
        return 1;
    }
    const MemoryRegion* r = map->regionAt(addr);
    if (!r) {
        lua_pushnil(L);
        return 1;
    }
    pushRegion(L, *r);
    return 1;
}

// extended sym

int sym_functions(lua_State* L) {
    ScriptEngine* eng = self(L);
    const SymbolIndex* idx = eng->symbols();
    const char* filter = luaL_optstring(L, 1, "");
    lua_newtable(L);
    if (!idx) {
        return 1;
    }
    int n = 1;
    for (const auto& f : idx->functions()) {
        if (filter[0] != '\0') {
            std::string lowerName = f.name;
            std::string lowerFilter = filter;
            for (char& c : lowerName) {
                c = (char) std::tolower((unsigned char) c);
            }
            for (char& c : lowerFilter) {
                c = (char) std::tolower((unsigned char) c);
            }
            if (lowerName.find(lowerFilter) == std::string::npos) {
                continue;
            }
        }
        lua_newtable(L);
        lua_pushstring(L, f.name.c_str());
        lua_setfield(L, -2, "name");
        lua_pushinteger(L, static_cast<lua_Integer>(f.address));
        lua_setfield(L, -2, "addr");
        lua_pushstring(L, f.module.c_str());
        lua_setfield(L, -2, "module");
        lua_rawseti(L, -2, n++);
    }
    return 1;
}

int sym_count(lua_State* L) {
    const SymbolIndex* idx = self(L)->symbols();
  lua_pushinteger(L, idx ? static_cast<lua_Integer>(idx->size()) : 0);
    return 1;
}

// mod (memory maps / module dump)

int mod_list(lua_State* L) {
    const MemoryMap* map = self(L)->memoryMap();
    lua_newtable(L);
    if (!map) {
        return 1;
    }
    int n = 1;
    for (const auto& m : map->modules()) {
        pushModule(L, m);
        lua_rawseti(L, -2, n++);
    }
    return 1;
}

int mod_find(lua_State* L) {
    const ModuleInfo* m = moduleByName(L, 1);
    if (!m) {
        lua_pushnil(L);
        return 1;
    }
    pushModule(L, *m);
    return 1;
}

int mod_base(lua_State* L) {
    const ModuleInfo* m = moduleByName(L, 1);
    if (!m) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(m->base));
    return 1;
}

int mod_end(lua_State* L) {
    const ModuleInfo* m = moduleByName(L, 1);
    if (!m) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(m->end));
    return 1;
}

int mod_size(lua_State* L) {
    const ModuleInfo* m = moduleByName(L, 1);
    if (!m) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(m->end - m->base));
    return 1;
}

int mod_path(lua_State* L) {
    const ModuleInfo* m = moduleByName(L, 1);
    if (!m) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, m->path.c_str());
    return 1;
}

int mod_regions(lua_State* L) {
    ScriptEngine* eng = self(L);
    const MemoryMap* map = eng->memoryMap();
    lua_newtable(L);
    if (!map) {
        return 1;
    }
    const ModuleInfo* mod = nullptr;
    if (lua_gettop(L) >= 1 && !lua_isnoneornil(L, 1)) {
        mod = moduleByName(L, 1);
        if (!mod) {
            return 1;
        }
    }
    int n = 1;
  for (const auto& r : map->regions()) {
        if (mod) {
            if (r.path != mod->path) {
                continue;
            }
        }
        pushRegion(L, r);
        lua_rawseti(L, -2, n++);
    }
    return 1;
}

int mod_dump(lua_State* L) {
    ScriptEngine* eng = self(L);
    const char* name = luaL_checkstring(L, 1);
    const char* path = luaL_checkstring(L, 2);
    bool layout = lua_toboolean(L, 3);
    const MemoryMap* map = eng->memoryMap();
    Memory* mem = eng->memory();
    bool ok = map && mem && map->dumpModule(mem, name, path, layout);
    lua_pushboolean(L, ok);
    return 1;
}

int mod_copy(lua_State* L) {
    const char* name = luaL_checkstring(L, 1);
    const char* path = luaL_checkstring(L, 2);
    const MemoryMap* map = self(L)->memoryMap();
    bool ok = map && MemoryMap::copyModuleFromDisk(name, *map, path);
    lua_pushboolean(L, ok);
    return 1;
}

// regs.get / regs.set

int regs_get(lua_State* L) {
    ScriptEngine* eng = self(L);
    Process* p = eng->process();
    Registers r{};
    if (!p || !p->isRunning() || !p->getRegisters(r)) {
        lua_pushnil(L);
        return 1;
    }
    lua_newtable(L);
    const char* names[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15", "rip", "rflags",
    };
    for (const char* n : names) {
        uint64_t* field = regField(r, n);
        if (field) {
            lua_pushinteger(L, static_cast<lua_Integer>(*field));
            lua_setfield(L, -2, n);
        }
    }
    return 1;
}

int regs_set(lua_State* L) {
    ScriptEngine* eng = self(L);
    luaL_checktype(L, 1, LUA_TTABLE);
    Process* p = eng->process();
    Registers r{};
    if (!p || !p->isRunning() || !p->getRegisters(r)) {
        lua_pushboolean(L, false);
        return 1;
    }
    const char* names[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15", "rip", "rflags",
    };
    for (const char* n : names) {
        lua_getfield(L, 1, n);
        if (lua_isinteger(L, -1)) {
            uint64_t* field = regField(r, n);
            if (field) {
                *field = static_cast<uint64_t>(lua_tointeger(L, -1));
            }
        }
        lua_pop(L, 1);
    }
    bool ok = p->setRegisters(r);
    lua_pushboolean(L, ok);
    return 1;
}

} // namespace

ScriptEngine::ScriptEngine() {
    m_state = luaL_newstate();
    if (!m_state) {
        return;
    }
    luaL_openlibs(m_state);
    lua_pushlightuserdata(m_state, this);
    lua_setfield(m_state, LUA_REGISTRYINDEX, kSelfKey);
    registerApi();
}

ScriptEngine::~ScriptEngine() {
    if (m_state) {
        lua_close(m_state);
        m_state = nullptr;
    }
}

void ScriptEngine::setLogger(std::function<void(const std::string&)> logger) {
    m_logger = std::move(logger);
}

void ScriptEngine::setBreakpointCallback(
    std::function<void(const std::string&, uint64_t)> cb) {
    m_bpCallback = std::move(cb);
}

void ScriptEngine::setContext(Process* process, Memory* memory, const SymbolIndex* symbols,
                              const MemoryMap* memoryMap) {
    m_process = process;
    m_memory = memory;
    m_symbols = symbols;
    m_memoryMap = memoryMap;
}

void ScriptEngine::emit(const std::string& msg) {
    if (m_logger) {
        m_logger(msg);
    }
}

void ScriptEngine::requestBreakpoint(const std::string& action, uint64_t addr) {
    if (m_bpCallback) {
        m_bpCallback(action, addr);
    }
}

void ScriptEngine::registerApi() {
    lua_State* L = m_state;

    // Globals: log/print/cont/pause/arg/ret.
    lua_pushcfunction(L, l_log);
    lua_setglobal(L, "log");
    lua_pushcfunction(L, l_log);
    lua_setglobal(L, "print"); // route Lua's print through our logger too
    lua_pushcfunction(L, l_cont);
    lua_setglobal(L, "cont");
    lua_pushcfunction(L, l_pause);
    lua_setglobal(L, "pause");
    lua_pushcfunction(L, l_arg);
    lua_setglobal(L, "arg");
    lua_pushcfunction(L, l_ret);
    lua_setglobal(L, "ret");

    // regs: metatable-backed GPR access plus bulk get/set.
    lua_newtable(L);
    setTableFn(L, "get", regs_get);
    setTableFn(L, "set", regs_set);
    lua_newtable(L);
    lua_pushcfunction(L, regs_index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, regs_newindex);
    lua_setfield(L, -2, "__newindex");
    lua_setmetatable(L, -2);
    lua_setglobal(L, "regs");

    // mem: read/write, integers, dump, scan, hex, region lookup.
    lua_newtable(L);
    setTableFn(L, "read", mem_read);
    setTableFn(L, "write", mem_write);
    setTableFn(L, "dump", mem_dump);
    setTableFn(L, "hex", mem_hex);
    setTableFn(L, "scan", mem_scan);
    setTableFn(L, "region", mem_region);
    setTableFn(L, "u8", mem_read_int<uint8_t>);
    setTableFn(L, "u16", mem_read_int<uint16_t>);
    setTableFn(L, "u32", mem_read_int<uint32_t>);
    setTableFn(L, "u64", mem_read_int<uint64_t>);
    setTableFn(L, "wu8", mem_write_int<uint8_t>);
    setTableFn(L, "wu16", mem_write_int<uint16_t>);
    setTableFn(L, "wu32", mem_write_int<uint32_t>);
    setTableFn(L, "wu64", mem_write_int<uint64_t>);
    setTableFn(L, "cstr", mem_cstr);
    lua_setglobal(L, "mem");

    // sym: resolve, lookup, function list.
    lua_newtable(L);
    setTableFn(L, "resolve", sym_resolve);
    setTableFn(L, "addr", sym_addr);
    setTableFn(L, "functions", sym_functions);
    setTableFn(L, "count", sym_count);
    lua_setglobal(L, "sym");

    // mod: loaded modules, regions, memory/disk dumps.
    lua_newtable(L);
    setTableFn(L, "list", mod_list);
    setTableFn(L, "find", mod_find);
    setTableFn(L, "base", mod_base);
    setTableFn(L, "end", mod_end);
    setTableFn(L, "size", mod_size);
    setTableFn(L, "path", mod_path);
    setTableFn(L, "regions", mod_regions);
    setTableFn(L, "dump", mod_dump);
    setTableFn(L, "copy", mod_copy);
    lua_setglobal(L, "mod");

    // proc: target process metadata.
    lua_newtable(L);
    setTableFn(L, "pid", proc_pid);
    lua_setglobal(L, "proc");

    // file: host filesystem I/O (write dumps, read payloads).
    lua_newtable(L);
    setTableFn(L, "write", file_write);
    setTableFn(L, "read", file_read);
    setTableFn(L, "append", file_append);
    lua_setglobal(L, "file");

    // util: hex encoding helpers.
    lua_newtable(L);
    setTableFn(L, "hex", util_hex);
    setTableFn(L, "unhex", util_unhex);
    lua_setglobal(L, "util");

    // bp: breakpoint control (routed back to the engine).
    lua_newtable(L);
    setTableFn(L, "set", bp_set);
    setTableFn(L, "remove", bp_remove);
    lua_setglobal(L, "bp");

    // stack: stack manipulation / return spoofing.
    lua_newtable(L);
    setTableFn(L, "spoof", stack_spoof);
    setTableFn(L, "read", stack_read);
    setTableFn(L, "write", stack_write);
    setTableFn(L, "push", stack_push);
    setTableFn(L, "pop", stack_pop);
    setTableFn(L, "chain", stack_chain);
    lua_setglobal(L, "stack");

    // patch: memory patching helpers.
    lua_newtable(L);
    setTableFn(L, "nop", patch_nop);
    setTableFn(L, "int3", patch_int3);
    setTableFn(L, "bytes", patch_bytes);
    lua_setglobal(L, "patch");
}

bool ScriptEngine::runChunk(const std::string& code, const std::string& chunkName) {
    if (!m_state) {
        return false;
    }
    std::string named = "=" + chunkName;
    if (luaL_loadbuffer(m_state, code.data(), code.size(), named.c_str()) != LUA_OK ||
        lua_pcall(m_state, 0, 0, 0) != LUA_OK) {
        const char* err = lua_tostring(m_state, -1);
        emit(fmt::format("error: {}", err ? err : "unknown"));
        lua_pop(m_state, 1);
        return false;
    }
    return true;
}

HookDecision ScriptEngine::runHook(const std::string& code, uint64_t address) {
    m_decision = HookDecision::Pause;
    if (!m_state) {
        return m_decision;
    }
    std::string chunk = fmt::format("hook@{:#x}", address);
    if (!runChunk(code, chunk)) {
        // On error, keep the default (Pause) so the user notices.
        m_decision = HookDecision::Pause;
    }
    return m_decision;
}

} // namespace x64dbgr
