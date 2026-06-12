# Code style

These rules are enforced by `.clang-format` where possible; the rest are
conventions. Run `clang-format -i` on changed files before committing.

## Formatting

- C++20. 4-space indentation, never tabs.
- 100-column line limit.
- Pointer/reference binds left: `int* p`, `const Foo& f`.
- Braces attach to the statement (`if (x) {`), opening brace on the same line.
- One statement per line; no single-line `if`/`for` bodies.

## Naming

- Types (classes, structs, enums, aliases): `PascalCase`.
- Functions, methods, locals, parameters: `camelCase`.
- Private/protected member variables: `m_` prefix, e.g. `m_pid`.
- Constants and enum values: `PascalCase` (e.g. `enum class StopReason { Breakpoint }`).
- File names: `snake_case`, with `.h` headers and `.cpp` sources.

## Headers and includes

- Use `#pragma once` for include guards.
- Project includes use quotes: `#include "core/process.h"`.
- System and third-party includes use angle brackets: `#include <sys/ptrace.h>`.

## Comments

- No banner / section-divider comments. Do not write decorative dividers like:
  ```cpp
  // ---------------------------------------------------------------------------
  // ELF loading
  // ---------------------------------------------------------------------------
  ```
  This also covers the single-line form — `// --- ELF loading ---`,
  `// ===== helpers =====`, `// ---------- Execution control ----------`, and
  any comment padded with runs of `-`, `=`, or `*`. Just write `// ELF loading`
  if a label is genuinely useful, otherwise drop it.
  They add noise, not information. If a file has grown enough to "need" section
  banners, that's a signal to split it, not to decorate it.
- Don't write a comment header before a function just to restate its name or
  signature. The declaration already says what it is.
- Comment to explain *why* — a non-obvious constraint, a workaround, a subtle
  invariant. Skip comments that merely narrate *what* the next line does.

## Practices

- Prefer RAII; wrap OS resources. No raw `new`/`delete` outside resource owners;
  prefer `std::unique_ptr`.
- Use `enum class`, not unscoped enums.
- Mark overrides with `override`; be const-correct.
- No exceptions across the GUI/engine boundary. The engine reports errors via
  status/result types and log messages rather than throwing.
