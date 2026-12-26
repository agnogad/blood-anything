# `json-function` protocol

Use this mode to port one exported function without writing a stdin/stdout
wrapper. `blood-anything` calls the original function through a built-in driver
or a `--cmd` wrapper and calls the Blood port through the scaffolded `handle`
function.

## Enable it

```sh
blood-anything bridge math-ops --language python --file src/math_ops.py --function add
# optional: --protocol json-function --arity 2
blood-anything record math-ops
```

The manifest (`blood-anything.json`, schema 1) gains optional fields:

```json
{
  "unit": "math-ops",
  "protocol": "json-function",
  "language": "python",
  "original_file": "src/math_ops.py",
  "function": "add",
  "arity": 2
}
```

Legacy manifests without these fields remain `stdio` units. `--cmd '<wrapper>'`
overrides the resolved oracle or supplies one for languages without a native
driver. `--arity` controls generated function-edge cases; otherwise the driver
probes the declared function's arity.

## Request

One JSON object per process on stdin:

```json
{"fn": "add", "args": [1, 2]}
```

`<function>` must match the manifest's target function name (or the scaffolded
`handle` of the port expects the quoted `fn` and calls `__FUNC__(args)`).

## Response envelope

The oracle and the Blood port each print exactly one canonical JSON object to
stdout:

```json
{"ok":true,"value":3,"stdout":"","stderr":""}
{"ok":false,"error":{"type":"ValueError","message":"bad"},"stdout":"","stderr":""}
```

The Blood scaffold provides `response_ok(value)` and `response_err(kind, message)`
helpers; `handle` matches the request `fn`, parses `args` from `std.json.Value`,
and calls the ported function. Keep the function's own prints/errors inside the
envelope (`stdout`/`stderr` fields), and let the driver catch thrown errors into
`{ok:false,error:{type,message}}`.

## Type-preserving markers

Plain JSON loses values that matter for exact ports. The protocol reuses the
markers from rust-anything:

| Marker | Meaning |
| --- | --- |
| `{"$num":"NaN"}`, `"Infinity"`, `"-Infinity"`, `"-0"` | special floats |
| `{"$float":"1.0"}` | whole-valued float in languages that distinguish int vs float |
| `{"$int":"9007199254740993"}` (or `$bigint`) | integers beyond JSON's exact range |
| `{"$undefined":true}` | JavaScript/TypeScript `undefined` |
| `{"$sym":"name"}` / `{"$symbol":"name"}` | symbols |
| `{"$bytes":"<base64>"}` / `{"$buffer":...}` | bytes/buffers |
| `{"$tuple":[...]}` | tuples |
| `{"$set":[...]}` | sets (order-insensitive) |
| `{"$hash":[[k,v],...]}` / `{"$map":...}` / `{"$dict":...}` | non-string-keyed maps |
| `{"$regexp":"pattern/flags"}` | regular expressions |
| `{"$date":"<iso>"}` and related date/time markers | dates/times |
| `{"$complex":[re,im]}` | complex numbers |
| `{"$range":[start,end,step]}` | ranges |
| `{"$fn":"name"}` | function references |
| `{"$error":{"type":"...","message":"..."}}` | error values |
| `{"$object":{...}}` | escapes a real object whose single key would collide with a marker |

The comparator checks types (int vs float, map vs object, null vs undefined),
values, object key sets ignoring key order, array order, error class and message,
captured stdout/stderr, marker distinctions, and envelope keys. Mismatch reports
include the channel (`value`, `throw`, `stdout`, `stderr`, `protocol`), JSON path,
kind, and likely cause.

## Oracle drivers

Built-in native drivers exist for **Python, JavaScript, TypeScript, Ruby, PHP,
and Perl** (runtimes detected via PATH; `blood-anything doctor` shows status).
Other languages use a small executable wrapper passed with `--cmd` that reads
the request JSON on stdin and writes the response envelope on stdout, or you can
record expected responses in a cases file. Keep wrappers deterministic and
UTF-8; see `references/languages.md` for per-language pitfalls.
