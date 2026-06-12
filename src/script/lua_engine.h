#pragma once

#include <cstdint>
#include <functional>
#include <string>

struct lua_State;

namespace x64dbgr {

class Process;
class Memory;
class MemoryMap;
class SymbolIndex;

// What a hook script tells the engine to do after it runs.
enum class HookDecision {
    Pause,    // break to the UI (default)
    Continue, // silently resume the tracee
};

// Embedded Lua 5.4 interpreter exposing a small debugger API used by breakpoint
// hooks and the interactive script console.
//
// Every binding touches the traced process (registers/memory), so all methods
// MUST be called on the engine (ptrace-owning) thread.
class ScriptEngine {
public:
    ScriptEngine();
    ~ScriptEngine();

    ScriptEngine(const ScriptEngine&) = delete;
    ScriptEngine& operator=(const ScriptEngine&) = delete;

    // Sink for log()/print()/error output produced by scripts.
    void setLogger(std::function<void(const std::string&)> logger);

    // Optional callback so scripts can request breakpoint changes. The action is
    // one of "set"/"remove"; the engine performs the change on its own thread.
    void setBreakpointCallback(std::function<void(const std::string& action, uint64_t addr)> cb);

    // Live target the bindings operate on. Pointers may be null when nothing is
    // loaded; bindings guard against that.
    void setContext(Process* process, Memory* memory, const SymbolIndex* symbols,
                    const MemoryMap* memoryMap);

    // Runs an arbitrary chunk (console/REPL). Returns false on error (logged).
    bool runChunk(const std::string& code, const std::string& chunkName = "console");

    // Runs a hook body at a breakpoint and returns its decision. Defaults to
    // Pause unless the script calls cont().
    HookDecision runHook(const std::string& code, uint64_t address);

    bool valid() const { return m_state != nullptr; }

    // Accessors used by the Lua bindings (engine thread only).
    Process* process() const { return m_process; }
    Memory* memory() const { return m_memory; }
    const SymbolIndex* symbols() const { return m_symbols; }
    const MemoryMap* memoryMap() const { return m_memoryMap; }
    void emit(const std::string& msg);
    void requestContinue() { m_decision = HookDecision::Continue; }
    void requestPause() { m_decision = HookDecision::Pause; }
    void requestBreakpoint(const std::string& action, uint64_t addr);

private:
    void registerApi();

    lua_State* m_state = nullptr;
    std::function<void(const std::string&)> m_logger;
    std::function<void(const std::string&, uint64_t)> m_bpCallback;
    Process* m_process = nullptr;
    Memory* m_memory = nullptr;
    const SymbolIndex* m_symbols = nullptr;
    const MemoryMap* m_memoryMap = nullptr;
    HookDecision m_decision = HookDecision::Pause;
};

} // namespace x64dbgr
