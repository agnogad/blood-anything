# Source-language notes

`blood-anything languages [--json]` is the authoritative 57-language registry
(ids, aliases, extensions, comment syntax, runtimes, package registries, and
harness status). Native `json-function` drivers ship for Python,
JavaScript/TypeScript, Ruby, PHP, and Perl; every other language uses a `--cmd`
wrapper or pre-recorded cases.

These notes list edge cases worth recording before porting. Prefer the real
original runtime when generating expectations, pin its version, and use UTF-8
explicitly.

## Python

- Distinguish `int` from `float` in responses (`$float`), big integers (`$int`),
  `bool` from `int`, `None` from missing keys, and `NaN`/`Infinity`/`-0.0`.
- Floor division and modulo signs, negative slicing/step, truthiness of empty
  and custom objects, iterator exhaustion, generator vs list return, keyword
  defaults, and `*args`/`**kwargs` arity.
- Exceptions: class name and message; builtins vs module-qualified types.
- `bytes` vs `str`, regex patterns, `set`/`frozenset` order, dict key types.

## JavaScript / TypeScript

- `undefined` vs `null` vs missing key, `NaN`, `-0`, `Infinity`, huge integers
  outside `Number.MAX_SAFE_INTEGER` (`BigInt`), sparse arrays, symbols.
- `===` vs `==` coercion, truthiness (`0`, `""`, `[]`, `{}`), `Array.sort`
  lexicographic default, `slice`/`splice` bounds, promise/async return, thrown
  values that are not `Error`.
- Object key order and numeric-string keys; `Map`/`Set` vs plain objects;
  typed arrays and `Buffer`/`Uint8Array`; regex flags and lastIndex state.
- TypeScript: erased types do not change runtime behavior; strip types via the
  runtime or a pinned tool. Export the target function from an ES module or
  CommonJS file.

## Ruby

- Preserve symbol vs string; `nil` return conventions; implicit block returns;
  integer/float distinction and arbitrary-precision integers; `Rational`.
- Truthiness of only `nil`/`false`; method missing/implicit coercion; exceptions
  as objects; `Hash` insertion order vs key equality; `Set`; `Range`; encoding.

## PHP

- Numeric-string keys in arrays, ordered associative arrays, `null` vs missing
  vs `false`/`0`/`""`, loose vs strict comparisons, integer overflow to float.
- Warnings/notices on stderr vs exceptions; references; object identity;
  `json_encode` float/empty-array quirks; string/byte functions require UTF-8
  conversion (`mb_*`) if the contract is Unicode.

## Perl

- Scalar/array/hash context, `undef` vs empty string vs `0`, string/number dual
  vars, regex captures and side effects, `wantarray`, localized globals and
  `$_`, tied/filehandle state, exception strings (`die`), UTF-8/byte semantics.

## Java / Kotlin / C#

- Record JVM/CLR runtime, target and locale. Exercise UTF-16 string offsets,
  integer narrowing/overflow, boxing identity vs equality, `null` vs empty,
  arrays vs lists, checked/unchecked exceptions, and exception types/messages.
- Kotlin: default/named arguments and Java overload resolution can obscure which
  method runs; preserve nullability and `data class` structural equality.
- C#: value/reference types, decimal vs double, `string` immutability and
  culture-sensitive formatting (`CultureInfo.InvariantCulture` for determinism),
  LINQ laziness and deferred execution, null-coalescing.

## Go

- Platform-sized `int`/`uint` vs fixed widths, integer division/modulo, rune
  vs byte iteration, `nil` slices/maps vs empty, slice aliasing and capacity,
  map iteration order (must normalize or sort), error strings vs error types,
  panics as errors, goroutine scheduling/nondeterminism.

## C / C++ / Rust / Swift / Objective-C

- Integer widths, signed overflow (Rust panics on overflow in debug builds;
  decide the contract), UB-sensitive shifts, endianness, alignment, struct
  padding, pointer identity, float rounding and `NaN` payloads.
- Explicit ownership/lifetimes; C strings/NUL bytes; C++ exceptions; Rust
  `Option`/`Result` and panic vs error return; Swift optionals and traps;
  Objective-C `nil` message semantics, autorelease and exceptions.
- Record compiler, target triple, optimization flags, and standard library
  version.

## Dynamic / scripting long tail

- Lua: 1-based tables, integer vs float subtype, metatables, `nil` cannot be a
  table value, varargs.
- R: vectorization and NA/NaN, factors vs strings, 1-based indexing, copy-on-modify,
  numeric precision (`digits`), `NULL` vs `NA`.
- Elixir/Haskell/OCaml/F#/Clojure/Scheme/Common Lisp/Prolog: immutable data and
  structural equality, atoms/keywords/symbols vs strings, pattern-match failures,
  laziness/backtracking, and error values vs exceptions.
- Shell/AWK/PowerShell: locale, word splitting, exit codes vs command output,
  CRLF/LF, quoting; always run through the recorded shell command.

`blood-anything analyze` flags risk patterns per language and the `gate`
anti-hardcoding check scans the Blood port for embedded recorded outputs; keep
wrappers deterministic and avoid encoding expected answers in the port.
