#include "core/breakpoint.h"

namespace x64dbgr {

bool BreakpointManager::add(uint64_t addr) {
    if (!m_memory) {
        return false;
    }
    if (m_breakpoints.count(addr)) {
        return true;
    }

    Breakpoint bp;
    bp.address = addr;
    if (!m_memory->readByte(addr, bp.originalByte)) {
        return false;
    }
    if (!m_memory->writeByte(addr, kInt3)) {
        return false;
    }
    bp.enabled = true;
    m_breakpoints[addr] = bp;
    return true;
}

bool BreakpointManager::remove(uint64_t addr) {
    auto it = m_breakpoints.find(addr);
    if (it == m_breakpoints.end()) {
        return false;
    }
    if (m_memory && it->second.enabled) {
        m_memory->writeByte(addr, it->second.originalByte);
    }
    m_breakpoints.erase(it);
    return true;
}

bool BreakpointManager::toggle(uint64_t addr) {
    if (has(addr)) {
        remove(addr);
        return false;
    }
    add(addr);
    return true;
}

bool BreakpointManager::setCondition(uint64_t addr, const std::string& condition) {
    if (!has(addr)) {
        if (!add(addr)) {
            return false;
        }
    }
    m_breakpoints[addr].condition = condition;
    return true;
}

std::string BreakpointManager::conditionOf(uint64_t addr) const {
    auto it = m_breakpoints.find(addr);
    return it == m_breakpoints.end() ? std::string() : it->second.condition;
}

bool BreakpointManager::setScript(uint64_t addr, const std::string& script) {
    if (!has(addr)) {
        if (!add(addr)) {
            return false;
        }
    }
    m_breakpoints[addr].script = script;
    return true;
}

std::string BreakpointManager::scriptOf(uint64_t addr) const {
    auto it = m_breakpoints.find(addr);
    return it == m_breakpoints.end() ? std::string() : it->second.script;
}

void BreakpointManager::rearmAll() const {
    if (!m_memory) {
        return;
    }
    for (const auto& [addr, bp] : m_breakpoints) {
        if (bp.enabled) {
            m_memory->writeByte(addr, kInt3);
        }
    }
}

bool BreakpointManager::disarm(uint64_t addr) const {
    auto it = m_breakpoints.find(addr);
    if (it == m_breakpoints.end() || !m_memory) {
        return false;
    }
    return m_memory->writeByte(addr, it->second.originalByte);
}

bool BreakpointManager::arm(uint64_t addr) const {
    auto it = m_breakpoints.find(addr);
    if (it == m_breakpoints.end() || !m_memory) {
        return false;
    }
    return m_memory->writeByte(addr, kInt3);
}

} // namespace x64dbgr
