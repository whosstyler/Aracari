# Lua scripting API

x64dbgr embeds Lua for two things:

- **Hooks** — a software breakpoint with an attached script that the engine runs
  (on the engine thread) each time the address is hit. The script decides whether
  to resume silently (`cont()`) or break into the UI (`pause()`, the default).
- **Script Console** — an interactive REPL against the current (stopped) target.

Standard Lua `io`/`os`/`string`/`math` are available. Everything below is the
debugger-specific surface. Addresses and values are Lua integers (64-bit).

## Namespaces

| Namespace | Functions |
|-----------|-----------|
| **regs** | `regs.rax`…`regs.rflags` read/write; `regs.get()` → table; `regs.set(tbl)` bulk write |
| **mem** | `read(addr,len)`, `write(addr,data)`, `u8/u16/u32/u64(addr)`, `wu8/wu16/wu32/wu64(addr,val)`, `cstr(addr)`, `dump(addr,size,path)`, `hex(addr,len[,spaced])`, `scan(addr,len,pattern)`, `region(addr)` |
| **sym** | `resolve(addr)`, `addr(name)`, `functions([filter])`, `count()` |
| **mod** | `list()`, `find(name)`, `base/end/size/path(name)`, `regions([name])`, `dump(name,path[,layout])`, `copy(name,path)` |
| **file** | `write(path,data)`, `read(path[,max])`, `append(path,data)` — host filesystem |
| **proc** | `pid()` |
| **util** | `hex(data[,spaced])`, `unhex(hexstr)` |
| **bp** | `set(addr)`, `remove(addr)` |
| **stack** | `spoof(addr)`, `read(offset)`, `write(offset,val)`, `push(val)`, `pop()`, `chain({addr, ...})` |
| **patch** | `nop(addr,len)`, `int3(addr,len)`, `bytes(addr,hexstr)` |
| **globals** | `log(...)`, `arg(n)`, `ret([addr])`, `cont()`, `pause()` |

## Notes

- `arg(n)` reads the n-th integer argument per the SysV AMD64 calling convention
  (`rdi, rsi, rdx, rcx, r8, r9`).
- `ret()` reads the current return address from `[RSP]`; `ret(addr)` spoofs it by
  writing `addr` to `[RSP]`. `stack.spoof(addr)` is equivalent.
- `stack.push(val)` decrements RSP by 8 and writes `val`; `stack.pop()` reads
  `[RSP]` and increments RSP by 8; `stack.chain({a, b, c})` writes a ROP chain
  starting at `[RSP]`, one qword per entry, ascending.
- `patch.nop(addr,len)` fills with NOPs, `patch.int3(addr,len)` with INT3s,
  `patch.bytes(addr, "CC 90 48 31 C0")` writes arbitrary hex bytes.
- `mod.dump(name, path, true)` writes the in-memory module image (VMA layout
  preserved, gaps zero-filled); `mod.copy(name, path)` copies the on-disk file.
  `mem.dump(addr, size, path)` writes any address range to the host.

## Examples

Log every `malloc` with its caller, break on large allocations:

```lua
log(string.format("malloc(%d) <- %s", arg(1), sym.resolve(ret())))
if arg(1) > 0x10000 then pause() else cont() end
```

Dump the main binary when `main` is hit:

```lua
local out = '/tmp/' .. mod.find('sample_target').name .. '.dump.bin'
if mod.dump('sample_target', out, true) then
  log('dumped ' .. out .. ' (' .. mod.size('sample_target') .. ' bytes virtual)')
end
cont()
```

Redirect a function's return to another function:

```lua
stack.spoof(sym.addr("target_function"))
cont()
```

Build a ROP chain on the stack:

```lua
local pop_rdi = 0x401234   -- pop rdi; ret
local bin_sh  = 0x402000   -- "/bin/sh" address
stack.chain({pop_rdi, bin_sh, sym.addr("system")})
cont()
```

NOP out a check and patch in a short jump:

```lua
patch.nop(0x401100, 6)            -- wipe a 6-byte instruction
patch.bytes(0x401200, "EB 10")    -- jmp +0x10
```
