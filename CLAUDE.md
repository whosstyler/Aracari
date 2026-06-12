# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Code style

Follow [CODESTYLE.md](CODESTYLE.md) for all changes. A few points that matter
most here:

- **No banner / section-divider comments** (e.g. `// ----- ELF loading -----`).
  They're noise. Don't add comment headers before functions either — the
  declaration already names them. Comment only to explain *why*, not *what*.
- Run `clang-format -i` on changed files before committing.

## Writing Lua for the debugger

Aracari embeds Lua for hooks and an interactive console. When asked to write a
debugger script or hook, use the full API in [LUA_API.md](LUA_API.md) — namespaces
`regs`, `mem`, `sym`, `mod`, `stack`, `patch`, `bp`, `file`, `proc`, `util`, and
the globals `log` / `arg` / `ret` / `cont` / `pause`. A hook script ends in
`cont()` to resume silently or `pause()` to break into the UI.

## Build

```bash
cmake --build build --target x64dbgr_core   # core library
cmake --build build --target aracari-mcp     # MCP server
cmake --build build --target aracari         # ImGui GUI
```

The emulator lives in `src/core/emulator.{h,cpp}` and is exercised through the
MCP server (`src/mcp/main.cpp`) and the GUI (`src/gui/`).
