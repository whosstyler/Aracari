#pragma once

#include <cstdint>
#include <map>
#include <string>

#include "core/memory.h"

namespace x64dbgr {

// A single software breakpoint: the original byte at the address is saved and
// replaced with 0xCC (INT3). Restoring writes the original byte back.
//
// An optional condition (e.g. "rax==0x5") makes the breakpoint fire only when
// the predicate holds; otherwise the engine silently resumes.
struct Breakpoint {
    uint64_t address = 0;
    uint8_t originalByte = 0;
    bool enabled = false;
    std::string condition; // empty == unconditional
    std::string script;    // empty == no hook; Lua run on hit, decides cont/pause
};

// Manages the set of software breakpoints for one tracee.
//
// The 0xCC convention: on hit the CPU executes INT3 and RIP ends up one byte
// past the breakpoint, so the engine must rewind RIP by one. Stepping over an
// existing breakpoint requires temporarily restoring the original byte,
// single-stepping, then re-arming it.
class BreakpointManager {
public:
    explicit BreakpointManager(Memory* memory) : m_memory(memory) {}

    void setMemory(Memory* memory) { m_memory = memory; }

    // Adds and arms a breakpoint at `addr`. Returns false if memory write fails.
    // A no-op (returns true) if one already exists there.
    bool add(uint64_t addr);

    // Disarms and removes the breakpoint at `addr`. Returns false if none.
    bool remove(uint64_t addr);

    // Toggles a breakpoint at `addr`; returns the resulting enabled state.
    bool toggle(uint64_t addr);

    bool has(uint64_t addr) const { return m_breakpoints.count(addr) > 0; }

    // Sets (or clears, if empty) the condition expression for a breakpoint,
    // adding the breakpoint first if needed. Returns false if the add fails.
    bool setCondition(uint64_t addr, const std::string& condition);

    // Returns the condition for `addr`, or empty if none / not present.
    std::string conditionOf(uint64_t addr) const;

    // Sets (or clears, if empty) the Lua hook script for a breakpoint, adding
    // the breakpoint first if needed. Returns false if the add fails.
    bool setScript(uint64_t addr, const std::string& script);

    // Returns the hook script for `addr`, or empty if none / not present.
    std::string scriptOf(uint64_t addr) const;

    // Re-writes 0xCC for every enabled breakpoint (after a write that may have
    // clobbered it, or after restore-for-step).
    void rearmAll() const;

    // Temporarily restores the original byte at `addr` (for step-over).
    bool disarm(uint64_t addr) const;

    // Re-arms a single breakpoint at `addr`.
    bool arm(uint64_t addr) const;

    const std::map<uint64_t, Breakpoint>& all() const { return m_breakpoints; }

    void clear() { m_breakpoints.clear(); }

private:
    static constexpr uint8_t kInt3 = 0xCC;

    Memory* m_memory = nullptr;
    std::map<uint64_t, Breakpoint> m_breakpoints;
};

} // namespace x64dbgr
