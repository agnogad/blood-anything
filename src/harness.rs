//! Native JSON-function oracle drivers for original-language sources.
//!
//! The `json-function` protocol is deliberately small: one request per process,
//! `{"fn":"name","args":[...]}` on stdin, one canonical
//! `{ok,value|error,stdout,stderr}` JSON object on stdout. Each native driver
//! below calls the exported function by name, redirects the function's own
//! stdout/stderr into the response envelope, catches thrown errors as envelope
//! errors, and uses the same type-preserving value markers as `protocol.rs`.
//!
//! Languages without a native driver use a user supplied wrapper command via
//! `--cmd` speaking the same protocol, or precomputed expected cases.

use crate::blood::{UnitManifest, UnitPaths};
use crate::fs_util::write_file_atomic;
use crate::json::Json;
use crate::process::shell_quote;
use std::fs;
use std::path::{Path, PathBuf};

pub const HARNESS_DIR: &str = ".blood-anything";

const DRIVER_PY: &str = r###"import asyncio, base64, contextlib, importlib.util, inspect, io, json, math, os, re, sys

MARKERS = frozenset((
    "$bytes", "$codepoints", "$complex", "$cycle", "$date", "$datetime", "$decimal", "$dict",
    "$float", "$fraction", "$int", "$map", "$num", "$object", "$path", "$range", "$regexp",
    "$repr", "$set", "$sym", "$symbol", "$time", "$timedelta", "$tuple", "$undefined", "$utf16",
))

class _Undefined:
    def __repr__(self):
        return "undefined"

class _Symbol:
    def __init__(self, name):
        self.name = name
    def __repr__(self):
        return self.name

UNDEFINED = _Undefined()

def enc(v, seen=None):
    if seen is None:
        seen = set()
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, int):
        if -(2 ** 53 - 1) <= v <= 2 ** 53 - 1:
            return v
        return {"$int": str(v)}
    if isinstance(v, float):
        if math.isnan(v):
            return {"$num": "NaN"}
        if math.isinf(v):
            return {"$num": "Infinity" if v > 0 else "-Infinity"}
        if v == 0.0 and math.copysign(1.0, v) < 0:
            return {"$num": "-0"}
        if v.is_integer():
            return {"$float": repr(v)}
        return v
    if isinstance(v, str):
        return v
    if isinstance(v, (bytes, bytearray)):
        return {"$bytes": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, complex):
        return {"$complex": [enc(v.real, seen), enc(v.imag, seen)]}
    if isinstance(v, range):
        return {"$range": [v.start, v.stop, v.step]}
    if isinstance(v, tuple):
        return {"$tuple": [enc(x, seen) for x in v]}
    if isinstance(v, (set, frozenset)):
        items = [enc(x, seen) for x in v]
        items.sort(key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
        return {"$set": items}
    if isinstance(v, list):
        if id(v) in seen:
            return {"$cycle": True}
        seen.add(id(v))
        out = [enc(x, seen) for x in v]
        seen.discard(id(v))
        return out
    if isinstance(v, dict):
        if id(v) in seen:
            return {"$cycle": True}
        seen.add(id(v))
        if all(isinstance(k, str) for k in v):
            out = {k: enc(x, seen) for k, x in v.items()}
            if len(out) == 1 and next(iter(out)) in MARKERS:
                out = {"$object": out}
        else:
            out = {"$hash": [[enc(k, seen), enc(x, seen)] for k, x in v.items()]}
        seen.discard(id(v))
        return out
    if isinstance(v, re.Pattern):
        return {"$regexp": v.pattern}
    if isinstance(v, (bytes,)):
        return {"$bytes": base64.b64encode(v).decode("ascii")}
    if hasattr(v, "isoformat"):
        try:
            return {"$date": v.isoformat()}
        except Exception:
            pass
    if hasattr(v, "name"):
        return {"$fn": str(v.name)}
    return {"$object": {"class": type(v).__name__, "repr": repr(v)}}

def dec(v):
    if isinstance(v, list):
        return [dec(x) for x in v]
    if not isinstance(v, dict):
        return v
    if len(v) == 1:
        k = next(iter(v))
        inner = v[k]
        if k == "$object":
            return {kk: dec(vv) for kk, vv in inner.items()}
        if k == "$undefined":
            return UNDEFINED
        if k == "$num":
            return {"NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf"), "-0": -0.0}[inner]
        if k == "$float":
            return float(inner)
        if k in ("$int", "$bigint"):
            return int(inner)
        if k in ("$sym", "$symbol"):
            return _Symbol(inner)
        if k in ("$bytes", "$buffer"):
            return base64.b64decode(inner)
        if k == "$tuple":
            return tuple(dec(x) for x in inner)
        if k == "$set":
            return set(dec(x) for x in inner)
        if k in ("$hash", "$map", "$dict"):
            return {dec(pair[0]): dec(pair[1]) for pair in inner}
        if k == "$range":
            return range(int(inner[0]), int(inner[1]), int(inner[2]) if len(inner) > 2 else 1)
        if k == "$complex":
            return complex(inner[0], inner[1])
        if k == "$regexp":
            return re.compile(inner)
    return {k: dec(x) for k, x in v.items()}

def error_payload(exc):
    cls = type(exc)
    kind = cls.__name__ if cls.__module__ == "builtins" else "%s.%s" % (cls.__module__, cls.__name__)
    return {"type": kind, "message": str(exc)}

def response_error(kind, message, out="", err=""):
    return {"ok": False, "error": {"type": kind, "message": message}, "stdout": out, "stderr": err}

def load_module(path):
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    if directory not in sys.path:
        sys.path.insert(0, directory)
    stem = os.path.splitext(os.path.basename(path))[0] or "module"
    spec = importlib.util.spec_from_file_location(stem, path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load module from " + path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[stem] = module
    spec.loader.exec_module(module)
    return module

BLOCKED_PY_MODULES = frozenset((
    "builtins", "codecs", "ctypes", "glob", "http", "importlib", "io", "os",
    "pathlib", "pickle", "shutil", "signal", "socket", "subprocess", "sys",
    "tempfile", "urllib",
))
BLOCKED_PY_NAMES = frozenset(("eval", "exec", "compile", "open", "__import__"))

def resolve_callable(module, name):
    parts = name.split(".")
    if any(not part or (part.startswith("__") and part.endswith("__")) for part in parts):
        raise AttributeError("function '%s' is not allowed" % name)
    if parts[0] in BLOCKED_PY_NAMES or parts[0] in BLOCKED_PY_MODULES:
        raise AttributeError("function '%s' is not allowed" % name)
    target = module
    for part in parts:
        if hasattr(target, part):
            target = getattr(target, part)
            continue
        default = getattr(module, "default", None)
        if default is not None:
            candidate = default
            ok = True
            for piece in parts:
                if hasattr(candidate, piece):
                    candidate = getattr(candidate, piece)
                else:
                    ok = False
                    break
            if ok:
                return candidate
        raise AttributeError("function '%s' not found" % name)
    return target

def main():
    if len(sys.argv) < 2:
        sys.stdout.write(json.dumps(response_error("ProtocolError", "missing source file argument"), ensure_ascii=False))
        return
    source = sys.argv[1]
    default_fn = sys.argv[2] if len(sys.argv) > 2 else ""
    raw = sys.stdin.read()
    try:
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise ValueError("request must be a JSON object")
    except Exception as exc:
        sys.stdout.write(json.dumps(response_error("ProtocolError", str(exc)), ensure_ascii=False))
        return
    name = request.get("fn") or default_fn
    if not isinstance(name, str) or not name:
        sys.stdout.write(json.dumps(response_error("BadRequest", "missing fn"), ensure_ascii=False))
        return
    raw_args = request.get("args", [])
    if not isinstance(raw_args, list):
        sys.stdout.write(json.dumps(response_error("BadRequest", "args must be an array"), ensure_ascii=False))
        return
    try:
        args = [dec(x) for x in raw_args]
    except Exception as exc:
        sys.stdout.write(json.dumps(response_error("ProtocolError", "invalid argument marker: " + str(exc)), ensure_ascii=False))
        return
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ok = True
    value = None
    error = None
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            os.environ["BLOOD_MODE"] = "original"
            module = load_module(source)
            func = resolve_callable(module, name)
            if not callable(func):
                raise TypeError("'%s' is not callable" % name)
            result = func(*args)
            if inspect.isawaitable(result):
                result = asyncio.run(result)
            value = enc(result)
        except Exception as exc:
            ok = False
            error = error_payload(exc)
    response = {"ok": True, "value": value, "stdout": out_buf.getvalue(), "stderr": err_buf.getvalue()}
    if not ok:
        response = {"ok": False, "error": error, "stdout": out_buf.getvalue(), "stderr": err_buf.getvalue()}
    sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False))

main()
"###;

const DRIVER_JS: &str = r###"import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import path from 'node:path'
import util from 'node:util'

const realOut = process.stdout.write.bind(process.stdout)
const realErr = process.stderr.write.bind(process.stderr)
const writeResponse = (value) => {
  realOut(JSON.stringify(value))
}
const frame = () => ({ out: '', err: '' })
const installCapture = (buf) => {
  const write = (chunk, encoding, cb) => {
    buf.out += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk)
    if (typeof encoding === 'function') encoding()
    else if (typeof cb === 'function') cb()
    return true
  }
  const writeErr = (chunk, encoding, cb) => {
    buf.err += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk)
    if (typeof encoding === 'function') encoding()
    else if (typeof cb === 'function') cb()
    return true
  }
  process.stdout.write = write
  process.stderr.write = writeErr
  const saved = {}
  for (const level of ['log', 'info', 'warn', 'error', 'debug', 'trace', 'dir']) {
    saved[level] = console[level]
    console[level] = (...args) => {
      const line = util.format(...args) + '\n'
      if (level === 'warn' || level === 'error') buf.err += line
      else buf.out += line
    }
  }
  return () => {
    process.stdout.write = realOut
    process.stderr.write = realErr
    for (const level of Object.keys(saved)) console[level] = saved[level]
  }
}

const TYPED_ARRAYS = new Set(['Int8Array', 'Uint8Array', 'Uint8ClampedArray', 'Int16Array', 'Uint16Array', 'Int32Array', 'Uint32Array', 'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array'])
const MARKERS = new Set(['$undefined', '$num', '$bigint', '$utf16', '$map', '$set', '$date', '$regexp', '$bytes', '$buffer', '$typed', '$object'])
const looksLikeMarker = (v) => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const keys = Object.keys(v)
  return keys.length === 1 && MARKERS.has(keys[0])
}
const enc = (v, stack = []) => {
  if (v === undefined) return { $undefined: true }
  if (typeof v === 'number') {
    if (Number.isNaN(v)) return { $num: 'NaN' }
    if (!Number.isFinite(v)) return { $num: v > 0 ? 'Infinity' : '-Infinity' }
    if (Object.is(v, -0)) return { $num: '-0' }
    return v
  }
  if (typeof v === 'string') {
    if (typeof v.isWellFormed === 'function' && !v.isWellFormed()) {
      return { $utf16: Array.from({ length: v.length }, (_, i) => v.charCodeAt(i)) }
    }
    return v
  }
  if (typeof v === 'bigint') return { $bigint: String(v) }
  if (typeof v === 'function') return { $function: v.name }
  if (typeof v === 'symbol') return { $symbol: String(v.description ?? '') }
  if (v === null || typeof v !== 'object') return v
  if (stack.includes(v)) return { $cycle: true }
  const next = [...stack, v]
  if (Array.isArray(v)) return v.map(x => enc(x, next))
  if (typeof Buffer !== 'undefined' && Buffer.isBuffer(v)) return { $buffer: [...v] }
  if (v instanceof Uint8Array) return { $bytes: [...v] }
  if (ArrayBuffer.isView(v) && !(v instanceof DataView)) {
    return { $typed: { kind: v.constructor.name, values: [...v].map(x => enc(x, next)) } }
  }
  if (v instanceof Map) return { $map: [...v].map(([k, x]) => [enc(k, next), enc(x, next)]) }
  if (v instanceof Set) return { $set: [...v].map(x => enc(x, next)) }
  if (v instanceof Date) return { $date: Number.isNaN(v.getTime()) ? 'Invalid' : v.toISOString() }
  if (v instanceof RegExp) return { $regexp: { source: v.source, flags: v.flags } }
  if (v instanceof Error) return { $error: v.message }
  const plain = Object.fromEntries(Object.keys(v).map(k => [k, enc(v[k], next)]))
  if (looksLikeMarker(plain)) return { $object: plain }
  return plain
}
const dec = (v) => {
  if (Array.isArray(v)) return v.map(dec)
  if (v === null || typeof v !== 'object') return v
  if (!looksLikeMarker(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, dec(x)]))
  if ('$object' in v) return Object.fromEntries(Object.entries(v.$object).map(([k, x]) => [k, dec(x)]))
  if ('$undefined' in v) return undefined
  if ('$num' in v) return Number(v.$num)
  if ('$bigint' in v) return BigInt(v.$bigint)
  if ('$utf16' in v) {
    let text = ''
    for (let i = 0; i < v.$utf16.length; i += 8192) {
      text += String.fromCharCode(...v.$utf16.slice(i, i + 8192))
    }
    return text
  }
  if ('$map' in v) return new Map(v.$map.map(([k, x]) => [dec(k), dec(x)]))
  if ('$set' in v) return new Set(v.$set.map(dec))
  if ('$date' in v) return new Date(v.$date)
  if ('$regexp' in v) {
    const r = v.$regexp
    if (typeof r === 'string') {
      const end = r.lastIndexOf('/')
      return new RegExp(r.slice(1, end), r.slice(end + 1))
    }
    return new RegExp(r.source, r.flags)
  }
  if ('$bytes' in v) return Uint8Array.from(v.$bytes)
  if ('$buffer' in v) return Buffer.from(v.$buffer)
  if ('$typed' in v) {
    if (!TYPED_ARRAYS.has(v.$typed.kind) || typeof globalThis[v.$typed.kind] !== 'function') {
      throw new Error(`unsupported typed array kind: ${v.$typed.kind}`)
    }
    return globalThis[v.$typed.kind].from(v.$typed.values.map(dec))
  }
  return v
}
const errorType = (e) => {
  if (!(e instanceof Error)) return 'Error'
  const name = e?.constructor?.name
  return name && name !== 'Error' ? name : (typeof e.name === 'string' && e.name ? e.name : 'Error')
}
const errorMessage = (e) => {
  if (e instanceof Error) return String(e.message)
  return String(e)
}
const resolveFunction = (mod, name) => {
  const parts = String(name).split('.')
  let candidate = mod
  for (const part of parts) {
    if (candidate != null && typeof candidate[part] === 'function') {
      candidate = candidate[part]
      continue
    }
    const d = mod.default
    if (d != null) {
      let cur = d
      let ok = true
      for (const piece of parts) {
        if (cur != null && (typeof cur === 'object' || typeof cur === 'function') && piece in cur) {
          cur = cur[piece]
        } else {
          ok = false
          break
        }
      }
      if (ok) return cur
    }
    candidate = candidate != null ? candidate[part] : undefined
  }
  if (typeof candidate === 'function') return candidate
  throw new TypeError(`function '${name}' not found`)
}
const main = async () => {
  const file = process.argv[2]
  const defaultFn = process.argv[3] ?? ''
  if (!file) {
    writeResponse({ ok: false, error: { type: 'ProtocolError', message: 'missing source file argument' }, stdout: '', stderr: '' })
    return
  }
  const raw = readFileSync(0, 'utf8')
  let request
  try {
    request = JSON.parse(raw)
    if (request === null || typeof request !== 'object' || Array.isArray(request)) throw new Error('request must be a JSON object')
  } catch (error) {
    writeResponse({ ok: false, error: { type: 'ProtocolError', message: String(error.message ?? error) }, stdout: '', stderr: '' })
    return
  }
  const name = typeof request.fn === 'string' && request.fn ? request.fn : defaultFn
  if (!name) {
    writeResponse({ ok: false, error: { type: 'BadRequest', message: 'missing fn' }, stdout: '', stderr: '' })
    return
  }
  if (!Array.isArray(request.args ?? [])) {
    writeResponse({ ok: false, error: { type: 'BadRequest', message: 'args must be an array' }, stdout: '', stderr: '' })
    return
  }
  let args
  try {
    args = (request.args ?? []).map(dec)
  } catch (error) {
    writeResponse({ ok: false, error: { type: 'ProtocolError', message: `invalid argument marker: ${error.message ?? error}` }, stdout: '', stderr: '' })
    return
  }
  const buf = frame()
  const restore = installCapture(buf)
  let ok = true
  let value = null
  let error = null
  try {
    process.env.BLOOD_MODE = 'original'
    const mod = await import(pathToFileURL(path.resolve(file)).href)
    const fn = resolveFunction(mod, name)
    const result = await fn(...args)
    value = enc(result)
  } catch (err) {
    ok = false
    error = { type: errorType(err), message: errorMessage(err) }
  } finally {
    restore()
  }
  const response = ok
    ? { ok: true, value, stdout: buf.out, stderr: buf.err }
    : { ok: false, error, stdout: buf.out, stderr: buf.err }
  writeResponse(response)
}
main().catch((err) => {
  writeResponse({ ok: false, error: { type: errorType(err), message: errorMessage(err) }, stdout: '', stderr: '' })
})
"###;

const DRIVER_RB: &str = r###"require 'json'
require 'stringio'
require 'base64'

MARKERS = %w[$bytes $complex $cycle $date $datetime $float $hash $int $map $num $object $range $regexp $set $sym $symbol $tuple $undefined].freeze

def enc(v, seen = {})
  case v
  when nil, true, false, String
    v
  when Integer
    v
  when Float
    return { '$num' => 'NaN' } if v.nan?
    return { '$num' => v.positive? ? 'Infinity' : '-Infinity' } if v.infinite?
    return { '$num' => '-0' } if v.zero? && (1.0 / v).negative?
    return { '$float' => v.to_s } if v == v.round.to_f
    v
  when Symbol
    { '$sym' => v.to_s }
  when Array
    return { '$cycle' => true } if seen[v.object_id]
    seen[v.object_id] = true
    out = v.map { |x| enc(x, seen) }
    seen.delete(v.object_id)
    out
  when Hash
    return { '$cycle' => true } if seen[v.object_id]
    seen[v.object_id] = true
    out = if v.keys.all? { |k| k.is_a?(String) }
      h = v.transform_values { |x| enc(x, seen) }
      (h.size == 1 && MARKERS.include?(h.keys.first)) ? { '$object' => h } : h
    else
      { '$hash' => v.map { |k, x| [enc(k, seen), enc(x, seen)] } }
    end
    seen.delete(v.object_id)
    out
  when Range
    { '$range' => [v.begin, v.end, v.exclude_end? ? -1 : 1] }
  when Regexp
    { '$regexp' => { 'source' => v.source, 'flags' => v.options.to_s } }
  when Time
    { '$date' => v.iso8601 }
  else
    if defined?(Complex) && v.is_a?(Complex)
      { '$complex' => [enc(v.real, seen), enc(v.imag, seen)] }
    else
      { '$object' => { 'class' => v.class.name, 'repr' => v.inspect } }
    end
  end
end

def dec(v)
  case v
  when Array
    v.map { |x| dec(x) }
  when Hash
    if v.size == 1
      key = v.keys.first
      inner = v[key]
      case key
      when '$object'
        inner.transform_values { |x| dec(x) }
      when '$undefined'
        nil
      when '$num'
        { 'NaN' => Float::NAN, 'Infinity' => Float::INFINITY, '-Infinity' => -Float::INFINITY, '-0' => -0.0 }.fetch(inner, Float::NAN)
      when '$float'
        inner.to_f
      when '$int', '$bigint'
        inner.to_i
      when '$sym', '$symbol'
        inner.to_sym
      when '$bytes', '$buffer'
        Base64.decode64(inner)
      when '$tuple', '$set'
        inner.map { |x| dec(x) }
      when '$hash', '$map', '$dict'
        inner.to_h { |pair| [dec(pair[0]), dec(pair[1])] }
      when '$range'
        Range.new(dec(inner[0]), dec(inner[1]), inner[2].to_i.negative?)
      when '$complex'
        Complex(dec(inner[0]), dec(inner[1]))
      when '$regexp'
        source = inner.is_a?(Hash) ? inner['source'] : inner
        Regexp.new(source.to_s)
      else
        v.transform_values { |x| dec(x) }
      end
    else
      v.transform_values { |x| dec(x) }
    end
  else
    v
  end
end

BLOCKED_METHODS = %w[
  eval instance_eval class_eval module_eval system exec spawn popen
  send __send__ public_send load require require_relative open syscall fork
  binding const_get const_set remove_const const_defined? method
  instance_variable_get instance_variable_set
  delete unlink rmdir write binwrite chmod chown symlink link rename truncate
  capture2 capture2e capture3 read binread readlines glob kill exit exit! abort trap
].freeze
BLOCKED_CONSTS = %w[IO File Dir Kernel Process Open3 FileUtils ENV Object BasicObject Module Class].freeze

def resolve_callable(name)
  raise NoMethodError, "method '#{name}' is not allowed" if BLOCKED_METHODS.include?(name)
  receiver = Object.new
  if receiver.respond_to?(name, true)
    return ->(*args) { receiver.send(name, *args) }
  end
  parts = name.split('.')
  if parts.size > 1
    raise NoMethodError, "method '#{name}' is not allowed" if BLOCKED_CONSTS.include?(parts.first) || parts.any? { |p| BLOCKED_METHODS.include?(p) }
    begin
      mod = Object.const_get(parts.first)
      return ->(*args) { mod.send(parts[1..].join('.'), *args) }
    rescue NameError
    end
  end
  raise NoMethodError, "undefined method '#{name}'"
end

def error_payload(exc)
  { 'type' => exc.class.name, 'message' => exc.message.to_s }
end

def response_error(kind, message, out = '', err = '')
  { 'ok' => false, 'error' => { 'type' => kind, 'message' => message }, 'stdout' => out, 'stderr' => err }
end

if ARGV.empty?
  puts JSON.generate(response_error('ProtocolError', 'missing source file argument'))
  exit 0
end
source = File.expand_path(ARGV[0])
default_fn = ARGV[1].to_s
raw = STDIN.read
begin
  request = JSON.parse(raw)
  raise 'request must be a JSON object' unless request.is_a?(Hash)
rescue StandardError => e
  puts JSON.generate(response_error('ProtocolError', e.message))
  exit 0
end
name = request['fn'].to_s
name = default_fn if name.empty?
if name.empty?
  puts JSON.generate(response_error('BadRequest', 'missing fn'))
  exit 0
end
raw_args = request['args'].nil? ? [] : request['args']
unless raw_args.is_a?(Array)
  puts JSON.generate(response_error('BadRequest', 'args must be an array'))
  exit 0
end
begin
  args = raw_args.map { |x| dec(x) }
rescue StandardError => e
  puts JSON.generate(response_error('ProtocolError', "invalid argument marker: #{e.message}"))
  exit 0
end
out_buf = StringIO.new
err_buf = StringIO.new
old_out = $stdout
old_err = $stderr
$stdout = out_buf
$stderr = err_buf
ok = true
value = nil
error = nil
begin
  load(source)
  callable = resolve_callable(name)
  value = enc(callable.call(*args))
rescue Exception => e
  ok = false
  error = error_payload(e)
ensure
  $stdout = old_out
  $stderr = old_err
end
response = if ok
  { 'ok' => true, 'value' => value, 'stdout' => out_buf.string, 'stderr' => err_buf.string }
else
  { 'ok' => false, 'error' => error, 'stdout' => out_buf.string, 'stderr' => err_buf.string }
end
STDOUT.write(JSON.generate(response))
"###;

const DRIVER_PHP: &str = r###"<?php
$MARKERS = ['$bytes', '$complex', '$cycle', '$date', '$decimal', '$float', '$hash', '$int', '$map', '$num', '$object', '$range', '$regexp', '$set', '$sym', '$symbol', '$tuple', '$undefined'];

function ba_enc($v, $seen = []) {
    global $MARKERS;
    if ($v === null || is_bool($v) || is_string($v)) return $v;
    if (is_int($v)) return $v;
    if (is_float($v)) {
        if (is_nan($v)) return ['$num' => 'NaN'];
        if (is_infinite($v)) return ['$num' => $v > 0 ? 'Infinity' : '-Infinity'];
        if ($v == 0.0 && fdiv(1.0, $v) < 0) return ['$num' => '-0'];
        if (floor($v) == $v && is_finite($v) && abs($v) < 9007199254740992.0) {
            return ['$float' => sprintf('%.17g', $v)];
        }
        return $v;
    }
    if (is_array($v)) {
        if (array_is_list($v)) {
            $out = [];
            foreach ($v as $x) $out[] = ba_enc($x, $seen);
            return $out;
        }
        $out = [];
        foreach ($v as $k => $x) $out[(string)$k] = ba_enc($x, $seen);
        if (count($out) === 1) {
            $key = array_key_first($out);
            if (in_array($key, $MARKERS, true)) return ['$object' => $out];
        }
        return (object)$out;
    }
    if ($v instanceof stdClass) {
        $out = [];
        foreach (get_object_vars($v) as $k => $x) $out[$k] = ba_enc($x, $seen);
        return (object)$out;
    }
    return ['$object' => ['class' => get_class($v), 'repr' => (string)$v]];
}

function ba_dec($v) {
    if (is_array($v)) {
        if (count($v) === 1) {
            $key = array_key_first($v);
            $inner = $v[$key];
            if ($key === '$object') {
                $out = [];
                foreach ($inner as $k => $x) $out[$k] = ba_dec($x);
                return $out;
            }
            if ($key === '$undefined') return null;
            if ($key === '$num') {
                if ($inner === 'NaN') return NAN;
                if ($inner === 'Infinity') return INF;
                if ($inner === '-Infinity') return -INF;
                if ($inner === '-0') return -0.0;
            }
            if ($key === '$float') return (float)$inner;
            if ($key === '$int' || $key === '$bigint') {
                $int = intval($inner);
                return $int;
            }
            if ($key === '$bytes' || $key === '$buffer') {
                $raw = base64_decode((string)$inner);
                return $raw === false ? [] : array_values(unpack('C*', $raw));
            }
            if ($key === '$tuple' || $key === '$set') {
                $out = [];
                foreach ($inner as $x) $out[] = ba_dec($x);
                return $out;
            }
            if ($key === '$hash' || $key === '$map' || $key === '$dict') {
                $out = [];
                foreach ($inner as $pair) $out[ba_dec($pair[0])] = ba_dec($pair[1]);
                return $out;
            }
        }
        $out = [];
        foreach ($v as $k => $x) $out[$k] = ba_dec($x);
        return $out;
    }
    return $v;
}

function ba_response_error($type, $message, $out = '', $err = '') {
    return ['ok' => false, 'error' => ['type' => $type, 'message' => $message], 'stdout' => $out, 'stderr' => $err];
}

function ba_emit($value) {
    $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION;
    $encoded = json_encode($value, $flags);
    if ($encoded === false) {
        $encoded = json_encode(ba_response_error('ProtocolError', 'response encoding failed: ' . json_last_error_msg()), $flags);
    }
    fwrite(STDOUT, $encoded);
}

if ($argc < 2) {
    ba_emit(ba_response_error('ProtocolError', 'missing source file argument'));
    exit(0);
}
$source = realpath($argv[1]);
if ($source === false) {
    ba_emit(ba_response_error('ProtocolError', 'source file not found: ' . $argv[1]));
    exit(0);
}
$defaultFn = $argc > 2 ? $argv[2] : '';
$raw = stream_get_contents(STDIN);
$request = json_decode($raw, true);
if (!is_array($request)) {
    ba_emit(ba_response_error('ProtocolError', 'invalid JSON request'));
    exit(0);
}
$name = isset($request['fn']) && is_string($request['fn']) && $request['fn'] !== '' ? $request['fn'] : $defaultFn;
if ($name === '') {
    ba_emit(ba_response_error('BadRequest', 'missing fn'));
    exit(0);
}
$rawArgs = array_key_exists('args', $request) ? $request['args'] : [];
if (!is_array($rawArgs) || !array_is_list($rawArgs)) {
    ba_emit(ba_response_error('BadRequest', 'args must be an array'));
    exit(0);
}
$args = [];
foreach ($rawArgs as $item) $args[] = ba_dec($item);

ob_start();
$ok = true;
$value = null;
$error = null;
try {
    require $source;
    if (!function_exists($name)) {
        if (str_contains($name, '::')) {
            [$class, $method] = explode('::', $name, 2);
            if (!class_exists($class) && !interface_exists($class)) throw new Error("Class '$class' not found");
            $ref = new ReflectionMethod($class, $method);
            $value = ba_enc($ref->isStatic() ? $ref->invokeArgs(null, $args) : $ref->invokeArgs(new $class(), $args));
        } else {
            throw new Error("Call to undefined function $name()");
        }
    } else {
        $ref = new ReflectionFunction($name);
        if ($ref->isInternal()) {
            throw new Error("Calling internal PHP function '$name' is not allowed");
        }
        $value = ba_enc($name(...$args));
    }
} catch (Throwable $e) {
    $ok = false;
    $error = ['type' => get_class($e), 'message' => $e->getMessage()];
}
$stdout = ob_get_clean();
$response = $ok
    ? ['ok' => true, 'value' => $value, 'stdout' => $stdout, 'stderr' => '']
    : ['ok' => false, 'error' => $error, 'stdout' => $stdout, 'stderr' => ''];
ba_emit($response);
"###;

const DRIVER_PL: &str = r###"use strict;
use warnings;
use JSON::PP;
use MIME::Base64 qw(encode_base64 decode_base64);
use Scalar::Util qw(blessed);

my @MARKERS = qw($bytes $complex $cycle $date $float $hash $int $map $num $object $range $regexp $set $sym $symbol $tuple $undefined);

sub ba_enc {
    my ($v, $seen) = @_;
    $seen ||= {};
    return $v if !defined($v) || ref($v) eq '';
    if (ref($v) eq 'HASH') {
        my %out;
        for my $k (keys %$v) { $out{$k} = ba_enc($v->{$k}, $seen); }
        if (scalar(keys %out) == 1) {
            my ($key) = keys %out;
            return { '$object' => \%out } if grep { $_ eq $key } @MARKERS;
        }
        return \%out;
    }
    if (ref($v) eq 'ARRAY') {
        return [ map { ba_enc($_, $seen) } @$v ];
    }
    return { '$object' => { class => ref($v), repr => "$v" } };
}

sub ba_dec {
    my ($v) = @_;
    if (ref($v) eq 'ARRAY') { return [ map { ba_dec($_) } @$v ]; }
    if (ref($v) eq 'HASH') {
        if (scalar(keys %$v) == 1) {
            my ($key) = keys %$v;
            my $inner = $v->{$key};
            return { map { $_ => ba_dec($inner->{$_}) } keys %$inner } if $key eq '$object';
            return undef if $key eq '$undefined';
            if ($key eq '$num') {
                return 'NaN' + 0 if $inner eq 'NaN';
                return 'Infinity' + 0 if $inner eq 'Infinity';
                return '-Infinity' + 0 if $inner eq '-Infinity';
                return -0.0 if $inner eq '-0';
            }
            return 0 + $inner if $key eq '$float' || $key eq '$int' || $key eq '$bigint';
            return [ map { ba_dec($_) } @$inner ] if $key eq '$tuple' || $key eq '$set';
            if ($key eq '$hash' || $key eq '$map') {
                my %h;
                for my $pair (@$inner) { $h{ba_dec($pair->[0])} = ba_dec($pair->[1]); }
                return \%h;
            }
        }
        return { map { $_ => ba_dec($v->{$_}) } keys %$v };
    }
    return $v;
}

sub ba_emit {
    my ($value) = @_;
    my $json = JSON::PP->new->utf8->canonical->allow_nonref->encode($value);
    binmode(STDOUT, ':raw');
    print STDOUT $json;
}

my $source = $ARGV[0];
if (!defined($source) || $source eq '') {
    ba_emit({ ok => JSON::PP::false, error => { type => 'ProtocolError', message => 'missing source file argument' }, stdout => '', stderr => '' });
    exit 0;
}
my $default_fn = defined($ARGV[1]) ? $ARGV[1] : '';
my $raw = do { local $/; <STDIN> };
my $request = eval { JSON::PP->new->utf8->decode($raw) };
if (!$request || ref($request) ne 'HASH') {
    ba_emit({ ok => JSON::PP::false, error => { type => 'ProtocolError', message => 'invalid JSON request' }, stdout => '', stderr => '' });
    exit 0;
}
my $name = (defined($request->{fn}) && $request->{fn} ne '') ? $request->{fn} : $default_fn;
if (!$name) {
    ba_emit({ ok => JSON::PP::false, error => { type => 'BadRequest', message => 'missing fn' }, stdout => '', stderr => '' });
    exit 0;
}
my $raw_args = exists($request->{args}) ? $request->{args} : [];
if (ref($raw_args) ne 'ARRAY') {
    ba_emit({ ok => JSON::PP::false, error => { type => 'BadRequest', message => 'args must be an array' }, stdout => '', stderr => '' });
    exit 0;
}
my @args = map { ba_dec($_) } @$raw_args;

my $out = '';
my $err = '';
my $ok = 1;
my $value;
my $error;
my @result;
my %BLOCKED_PL = map { $_ => 1 } qw(eval system exec open unlink rename symlink chmod chown rmdir kill fork require do use);
{
    open my $out_fh, '>', \$out or die $!;
    open my $err_fh, '>', \$err or die $!;
    local *STDOUT = $out_fh;
    local *STDERR = $err_fh;
    my $eval_ok = eval {
        if ($BLOCKED_PL{$name} || $name =~ /^(?:CORE|POSIX|File|IO)::/i) {
            die "Subroutine '$name' is not allowed\n";
        }
        my $return = do $source;
        if ($@) { die $@; }
        no strict 'refs';
        if (!defined &{$name}) { die "Call to undefined subroutine $name\n"; }
        @result = &{$name}(@args);
        return 1;
    };
    if ($eval_ok) {
        $value = ba_enc(\@result);
        $value = ba_enc($result[0]) if scalar(@result) == 1;
    } else {
        $ok = 0;
        my $msg = $@ || 'unknown error';
        $msg =~ s/\s+$//;
        my $at = $msg;
        $msg =~ s/ at \S+ line \d+.*$//s;
        $error = { type => 'Error', message => $msg };
    }
}
my $response = $ok
    ? { ok => JSON::PP::true, value => $value, stdout => $out, stderr => $err }
    : { ok => JSON::PP::false, error => $error, stdout => $out, stderr => $err };
ba_emit($response);
"###;

const DRIVER_LUA: &str = r###"local source = arg[1]
local default_fn = arg[2] or ""

local function json_escape(s)
  return '"' .. s:gsub('[%z\1-\31\\"]', function(c)
    local map = { ['"'] = '\\"', ['\\'] = '\\\\', ['\b'] = '\\b', ['\f'] = '\\f', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t' }
    return map[c] or string.format('\\u%04x', c:byte())
  end) .. '"'
end

local function is_array(t)
  local count = 0
  for k in pairs(t) do
    if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then return false end
    count = count + 1
  end
  for i = 1, count do if t[i] == nil then return false end end
  return true
end

local function json_encode(v)
  local tv = type(v)
  if v == nil then return "null" end
  if tv == "boolean" then return v and "true" or "false" end
  if tv == "number" then
    if v ~= v then return '{"$num":"NaN"}' end
    if v == math.huge then return '{"$num":"Infinity"}' end
    if v == -math.huge then return '{"$num":"-Infinity"}' end
    if v == 0 and 1 / v < 0 then return '{"$num":"-0"}' end
    return tostring(v)
  end
  if tv == "string" then return json_escape(v) end
  if tv == "table" then
    if is_array(v) then
      local items = {}
      for i = 1, #v do items[i] = json_encode(v[i]) end
      return "[" .. table.concat(items, ",") .. "]"
    end
    local keys = {}
    for k in pairs(v) do keys[#keys + 1] = tostring(k) end
    table.sort(keys)
    local parts = {}
    for _, k in ipairs(keys) do
      parts[#parts + 1] = json_escape(k) .. ":" .. json_encode(v[k])
    end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return json_escape(tostring(v))
end

local function json_decode(str)
  local pos = 1
  local len = #str
  local function skip()
    while pos <= len and str:sub(pos, pos):match("%s") do pos = pos + 1 end
  end
  local parse_val
  local function parse_str()
    pos = pos + 1
    local out = {}
    while pos <= len do
      local c = str:sub(pos, pos)
      if c == '"' then pos = pos + 1; return table.concat(out) end
      if c == '\\' then
        pos = pos + 1
        local e = str:sub(pos, pos)
        local map = { ['"'] = '"', ['\\'] = '\\', ['/'] = '/', b = '\b', f = '\f', n = '\n', r = '\r', t = '\t' }
        if map[e] then out[#out + 1] = map[e]; pos = pos + 1
        elseif e == 'u' then
          local hex = tonumber(str:sub(pos + 1, pos + 4), 16) or 63
          out[#out + 1] = hex < 128 and string.char(hex) or '?'
          pos = pos + 5
        else error("invalid escape") end
      else
        out[#out + 1] = c; pos = pos + 1
      end
    end
    error("unterminated string")
  end
  local function parse_arr()
    pos = pos + 1; local arr = {}; skip()
    if str:sub(pos, pos) == ']' then pos = pos + 1; return arr end
    while true do
      arr[#arr + 1] = parse_val(); skip()
      local c = str:sub(pos, pos)
      if c == ']' then pos = pos + 1; return arr end
      if c ~= ',' then error("expected , or ]") end
      pos = pos + 1
    end
  end
  local function parse_obj()
    pos = pos + 1; local obj = {}; skip()
    if str:sub(pos, pos) == '}' then pos = pos + 1; return obj end
    while true do
      skip(); if str:sub(pos, pos) ~= '"' then error("expected key") end
      local k = parse_str(); skip()
      if str:sub(pos, pos) ~= ':' then error("expected :") end
      pos = pos + 1; obj[k] = parse_val(); skip()
      local c = str:sub(pos, pos)
      if c == '}' then pos = pos + 1; return obj end
      if c ~= ',' then error("expected , or }") end
      pos = pos + 1
    end
  end
  parse_val = function()
    skip()
    local c = str:sub(pos, pos)
    if c == '"' then return parse_str() end
    if c == '[' then return parse_arr() end
    if c == '{' then return parse_obj() end
    if str:sub(pos, pos + 3) == "true" then pos = pos + 4; return true end
    if str:sub(pos, pos + 4) == "false" then pos = pos + 5; return false end
    if str:sub(pos, pos + 3) == "null" then pos = pos + 4; return nil end
    local num = str:match("^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
    if num and #num > 0 then pos = pos + #num; return tonumber(num) end
    error("unexpected token at " .. pos)
  end
  return parse_val()
end

local function emit_err(kind, msg, out)
  io.stdout:write(json_encode({ ok = false, error = { type = kind, message = tostring(msg) }, stdout = out or "", stderr = "" }))
end

if not source or source == "" then emit_err("ProtocolError", "missing source file argument"); os.exit(0) end
local raw = io.stdin:read("*a") or ""
local ok_req, req = pcall(json_decode, raw)
if not ok_req or type(req) ~= "table" then emit_err("ProtocolError", "invalid JSON request"); os.exit(0) end
local name = (type(req.fn) == "string" and #req.fn > 0) and req.fn or default_fn
if name == "" then emit_err("BadRequest", "missing fn"); os.exit(0) end
local blocked = { os = true, io = true, debug = true, package = true, dofile = true, loadfile = true, load = true, loadstring = true }
local first = name:match("^([^%.]+)")
if blocked[name] or blocked[first] then emit_err("SecurityError", "function '" .. name .. "' is not allowed"); os.exit(0) end

local captured = {}
local orig_print = print
print = function(...)
  local parts = {}
  for i = 1, select("#", ...) do parts[i] = tostring(select(i, ...)) end
  captured[#captured + 1] = table.concat(parts, "\t") .. "\n"
end

local chunk, load_err = loadfile(source)
if not chunk then print = orig_print; emit_err("SyntaxError", load_err); os.exit(0) end
local ok_load, mod = pcall(chunk)
if not ok_load then print = orig_print; emit_err("RuntimeError", mod, table.concat(captured)); os.exit(0) end

local target = (type(mod) == "table" and mod[name]) or _G[name]
if type(target) ~= "function" then
  print = orig_print
  emit_err("ReferenceError", "function '" .. name .. "' not found", table.concat(captured))
  os.exit(0)
end
local args = type(req.args) == "table" and req.args or {}
local unpack_fn = table.unpack or unpack
local ok_call, result = pcall(target, unpack_fn(args))
print = orig_print
if ok_call then
  io.stdout:write(json_encode({ ok = true, value = result, stdout = table.concat(captured), stderr = "" }))
else
  emit_err("Error", result, table.concat(captured))
end
"###;

const DRIVER_SH: &str = r###"#!/usr/bin/env bash
set -u
source_file="${1:-}"
default_fn="${2:-}"
json_escape() {
  awk 'BEGIN{RS="\0"; ORS=""; s=""} {s = s $0} END{
    gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\r/, "\\r", s); gsub(/\t/, "\\t", s); gsub(/\n/, "\\n", s);
    print "\"" s "\""
  }'
}
if [ -z "$source_file" ] || [ ! -f "$source_file" ]; then
  printf '{"ok":false,"error":{"type":"ProtocolError","message":"missing source file"},"stdout":"","stderr":""}'
  exit 0
fi
raw="$(cat)"
fn_name="$(printf '%s' "$raw" | awk '{
  if (match($0, /"fn"[ \t\r\n]*:[ \t\r\n]*"([^"\\]*)"/)) {
    s = substr($0, RSTART, RLENGTH)
    sub(/^"fn"[ \t\r\n]*:[ \t\r\n]*"/, "", s)
    sub(/"$/, "", s)
    print s
  }
}')"
[ -z "$fn_name" ] && fn_name="$default_fn"
if [ -z "$fn_name" ]; then
  printf '{"ok":false,"error":{"type":"BadRequest","message":"missing fn"},"stdout":"","stderr":""}'
  exit 0
fi
case "$fn_name" in
  *[!A-Za-z0-9_-]*|eval|exec|source|.|rm|sh|bash|zsh|kill)
    printf '{"ok":false,"error":{"type":"SecurityError","message":"function name not allowed"},"stdout":"","stderr":""}'
    exit 0
    ;;
esac
args=()
while IFS= read -r item; do
  [ -n "$item" ] && args+=("$item")
done < <(printf '%s' "$raw" | awk '
  {
    if (match($0, /"args"[ \t\r\n]*:[ \t\r\n]*\[[^\]]*\]/)) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^"args"[ \t\r\n]*:[ \t\r\n]*\[/, "", s)
      sub(/\]$/, "", s)
      n = split(s, parts, ",")
      for (i = 1; i <= n; i++) {
        p = parts[i]
        gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", p)
        if (p == "") continue
        if (substr(p, 1, 1) == "\"" && substr(p, length(p), 1) == "\"") {
          p = substr(p, 2, length(p) - 2)
        }
        print p
      }
    }
  }
')
# shellcheck source=/dev/null
. "$source_file"
if ! declare -F "$fn_name" >/dev/null 2>&1; then
  printf '{"ok":false,"error":{"type":"ReferenceError","message":"function not found"},"stdout":"","stderr":""}'
  exit 0
fi
tmp_err="$(mktemp)"
out="$("$fn_name" "${args[@]}" 2>"$tmp_err")"
status=$?
err="$(cat "$tmp_err")"
rm -f "$tmp_err"
if [ "$status" -eq 0 ]; then
  printf '{"ok":true,"value":%s,"stdout":"","stderr":%s}' "$(printf '%s' "$out" | json_escape)" "$(printf '%s' "$err" | json_escape)"
else
  printf '{"ok":false,"error":{"type":"ExitStatus","message":"exit %d"},"stdout":%s,"stderr":%s}' "$status" "$(printf '%s' "$out" | json_escape)" "$(printf '%s' "$err" | json_escape)"
fi
"###;

fn driver_source(language_id: &str) -> Option<(&'static str, &'static str)> {
    match language_id {
        "python" => Some(("driver.py", DRIVER_PY)),
        "javascript" | "typescript" => Some(("driver.mjs", DRIVER_JS)),
        "ruby" => Some(("driver.rb", DRIVER_RB)),
        "php" => Some(("driver.php", DRIVER_PHP)),
        "perl" => Some(("driver.pl", DRIVER_PL)),
        "lua" => Some(("driver.lua", DRIVER_LUA)),
        "shell" => Some(("driver.sh", DRIVER_SH)),
        _ => None,
    }
}

/// Write the native driver for `language_id` under the unit's ignored
/// `.blood-anything/harness` directory and return its path.
pub fn ensure_driver(
    cwd: &Path,
    manifest: &UnitManifest,
    language_id: &str,
) -> Result<PathBuf, String> {
    let Some((name, source)) = driver_source(language_id) else {
        return Err(format!(
            "no built-in JSON function driver for language '{language_id}'; pass a wrapper command with --cmd"
        ));
    };
    let paths = UnitPaths::new(cwd, &manifest.unit, manifest);
    let driver = paths.dir.join(HARNESS_DIR).join("harness").join(name);
    write_file_atomic(&driver, source)?;
    Ok(driver)
}

/// Resolve the original source file stored in the manifest relative to `cwd`.
pub fn resolve_original_file(
    manifest: &UnitManifest,
    cwd: &Path,
    explicit: Option<&Path>,
) -> Result<PathBuf, String> {
    let raw = explicit
        .map(PathBuf::from)
        .or_else(|| manifest.original_file.as_ref().map(PathBuf::from))
        .ok_or_else(|| {
            format!(
                "unit '{}' has no original source file; pass --file <path> with bridge/record",
                manifest.unit
            )
        })?;
    let candidate = if raw.is_absolute() {
        raw.clone()
    } else {
        cwd.join(&raw)
    };
    if candidate.is_file() {
        return std::path::absolute(&candidate).map_err(|err| err.to_string());
    }
    if !candidate.is_absolute() {
        let absolute = std::path::absolute(&candidate).unwrap_or(candidate);
        if absolute.is_file() {
            return Ok(absolute);
        }
        return Err(format!(
            "original source file {} not found (resolved from --file '{}')",
            absolute.display(),
            raw.display()
        ));
    }
    Err(format!(
        "original source file {} not found",
        candidate.display()
    ))
}

/// Build the shell command that runs the original oracle for `manifest`.
/// Priority: explicit `--cmd` wrapper, recorded `original_cmd` wrapper, then
/// the built-in native driver for the manifest's language/file.
pub fn resolve_oracle(
    manifest: &UnitManifest,
    cwd: &Path,
    explicit_cmd: Option<&str>,
) -> Result<String, String> {
    if let Some(cmd) = explicit_cmd
        && !cmd.trim().is_empty()
    {
        return Ok(cmd.trim().to_string());
    }
    if let Some(cmd) = &manifest.original_cmd
        && !cmd.trim().is_empty()
    {
        return Ok(cmd.clone());
    }
    let language_id = manifest.language.as_deref().ok_or_else(|| {
        format!(
            "no oracle for unit '{}': pass --cmd '<json-function wrapper>' or configure --language/--file/--function",
            manifest.unit
        )
    })?;
    let language = crate::lang::find(language_id)
        .ok_or_else(|| format!("manifest language '{language_id}' is not in the registry"))?;
    if language.harness != crate::lang::HarnessKind::Native {
        return Err(format!(
            "{} has no built-in JSON function driver; supply a wrapper command with --cmd reading {{\"fn\":...,\"args\":[...]}} on stdin and writing one canonical JSON response",
            language.name
        ));
    }
    let Some(runtime) = crate::lang::runtime_executable(language) else {
        return Err(format!(
            "{} runtime not found (looked for: {}); install one or pass a wrapper with --cmd",
            language.name,
            language.runtimes.join(", ")
        ));
    };
    let file = resolve_original_file(manifest, cwd, None)?;
    let driver = ensure_driver(cwd, manifest, language.id)?;
    let function = manifest.function.as_deref().unwrap_or("");
    let mut parts = vec![
        runtime.to_string_lossy().into_owned(),
        driver.to_string_lossy().into_owned(),
        file.to_string_lossy().into_owned(),
    ];
    if !function.is_empty() {
        parts.push(function.to_string());
    }
    Ok(parts
        .iter()
        .map(|part| shell_quote(part))
        .collect::<Vec<_>>()
        .join(" "))
}

fn split_top_level_params(params: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in params.chars() {
        if let Some(active) = quote {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' | '<' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' | '>' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

fn params_between(source: &str, open: usize) -> Option<String> {
    let bytes = source.as_bytes();
    let mut idx = open + 1;
    let mut depth = 1i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            idx += 1;
            continue;
        }
        match byte {
            b'"' | b'\'' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(source[open + 1..idx].to_string());
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn count_params(params: &str, language_id: &str) -> Option<usize> {
    let trimmed = params.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    for part in split_top_level_params(trimmed) {
        let clean = part.trim();
        if clean.is_empty() {
            continue;
        }
        if clean == "*" || clean == "/" {
            continue;
        }
        if (clean.starts_with("**")
            || clean.starts_with("...")
            || clean.starts_with('*')
            || clean.starts_with('&'))
            && language_id == "python"
            && (clean.starts_with("**") || clean.starts_with('*'))
        {
            // Variadic parameters do not add a fixed required argument,
            // but functions like `def f(*args)` are called with 0.
            continue;
        }
        if language_id == "python" && (clean == "self" || clean == "cls") {
            continue;
        }
        if clean.starts_with("self:") || clean.starts_with("cls:") {
            continue;
        }
        count += 1;
    }
    Some(count)
}

/// Best-effort argument count detection from the original source file, used
/// when the user did not pass `--arity`. Returns `None` when unknown.
pub fn probe_arity(manifest: &UnitManifest, cwd: &Path) -> Option<usize> {
    probe_arity_for(
        cwd,
        manifest.language.as_deref()?,
        manifest.original_file.as_deref()?,
        manifest.function.as_deref()?,
    )
}

pub fn probe_arity_for(
    cwd: &Path,
    language_id: &str,
    original_file: &str,
    function: &str,
) -> Option<usize> {
    let raw = Path::new(original_file);
    let path = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    let source = fs::read_to_string(path).ok()?;
    let short = function.rsplit('.').next().unwrap_or(function);
    match language_id {
        "python" => {
            for line in source.lines() {
                let trimmed = line.trim_start();
                let rest = if let Some(r) = trimmed.strip_prefix("async def ") {
                    r
                } else if let Some(r) = trimmed.strip_prefix("def ") {
                    r
                } else {
                    continue;
                };
                if let Some(after) = rest.strip_prefix(short)
                    && after.trim_start().starts_with('(')
                {
                    let offset = source.find(line.trim_start()).unwrap_or(0);
                    let open = source[offset..].find('(')? + offset;
                    let params = params_between(&source, open)?;
                    return count_params(&params, language_id);
                }
            }
            None
        }
        "javascript" | "typescript" => {
            let needles = [
                format!("function {short}("),
                format!("function {short} ("),
                format!("{short}("),
                format!("{short} = ("),
                format!("{short}=("),
                format!("{short} = function"),
                format!("{short}=function"),
            ];
            for needle in needles {
                let mut search_from = 0usize;
                while let Some(found) = source[search_from..].find(&needle) {
                    let idx = search_from + found;
                    let before_ok = idx == 0
                        || !source[..idx]
                            .chars()
                            .next_back()
                            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$');
                    if before_ok {
                        let open = source[idx..].find('(')? + idx;
                        if let Some(params) = params_between(&source, open) {
                            return count_params(&params, language_id);
                        }
                    }
                    search_from = idx + needle.len();
                }
            }
            None
        }
        "ruby" => {
            let needle = format!("def {short}");
            let idx = source.find(&needle)?;
            let after = &source[idx + needle.len()..];
            if let Some(rest) = after.strip_prefix('(') {
                let open = source.len() - rest.len() - 1;
                let params = params_between(&source, open)?;
                return count_params(&params, language_id);
            }
            let line_end = after.find('\n').unwrap_or(after.len());
            let head = after[..line_end].trim();
            if head.is_empty() {
                Some(0)
            } else {
                count_params(head, language_id)
            }
        }
        "php" => {
            let needles = [format!("function {short}("), format!("function {short} (")];
            for needle in needles {
                if let Some(idx) = source.find(&needle) {
                    let open = source[idx..].find('(')? + idx;
                    let params = params_between(&source, open)?;
                    return count_params(&params, language_id);
                }
            }
            None
        }
        "perl" => {
            let needle = format!("sub {short}");
            let idx = source.find(&needle)?;
            let after = &source[idx + needle.len()..];
            if let Some(open_rel) = after.find('(') {
                let between = after[..open_rel].trim();
                if between.is_empty() {
                    let open = idx + needle.len() + open_rel;
                    let params = params_between(&source, open)?;
                    return count_params(&params, language_id);
                }
            }
            Some(0)
        }
        _ => None,
    }
}

pub fn language_support_json() -> Json {
    let entries: Vec<Json> = ["python", "javascript", "typescript", "ruby", "php", "perl"]
        .iter()
        .filter_map(|id| crate::lang::find(id))
        .map(|language| {
            let runtime = crate::lang::runtime_for_command(language);
            Json::object(vec![
                ("id", Json::string(language.id)),
                ("name", Json::string(language.name)),
                (
                    "driver",
                    Json::opt_string(driver_source(language.id).map(|(name, _)| name)),
                ),
                (
                    "runtime",
                    match runtime {
                        Some((name, path)) => Json::object(vec![
                            ("name", Json::string(name)),
                            ("path", Json::string(path.display().to_string())),
                        ]),
                        None => Json::Null,
                    },
                ),
            ])
        })
        .collect();
    Json::Array(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("blood-anything-harness-{prefix}-{nanos}"))
    }

    #[test]
    fn probes_python_and_javascript_arity() {
        let dir = temp_dir("arity");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("m.py"),
            "def add(a, b=2, *rest):\n    return a + b\n\nclass C:\n    def method(self, x):\n        return x\n",
        )
        .unwrap();
        assert_eq!(probe_arity_for(&dir, "python", "m.py", "add"), Some(2));
        assert_eq!(probe_arity_for(&dir, "python", "m.py", "C.method"), Some(1));
        fs::write(
            dir.join("m.js"),
            "export function greet(name, times = 1) { return name.repeat(times) }\n",
        )
        .unwrap();
        assert_eq!(
            probe_arity_for(&dir, "javascript", "m.js", "greet"),
            Some(2)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn python_driver_runs_when_python_is_available() {
        if find_python().is_none() {
            return;
        }
        let dir = temp_dir("py");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("sample.py"),
            "def add(a, b):\n    print('sum')\n    return a + b\n\ndef fail(x):\n    raise ValueError('bad value')\n",
        )
        .unwrap();
        let mut manifest = UnitManifest::new("py-add", vec!["Console".to_string()], None).unwrap();
        manifest
            .configure_function(
                Some("python".to_string()),
                Some("sample.py".to_string()),
                Some("add".to_string()),
                Some("json-function".to_string()),
                Some(2),
            )
            .unwrap();
        let command = resolve_oracle(&manifest, &dir, None).unwrap();
        let captured =
            crate::process::run_shell(&command, &[], &dir, br#"{"fn":"add","args":[2,3]}"#)
                .unwrap();
        assert_eq!(
            crate::protocol::canonical_response(&captured.stdout_str()).unwrap(),
            r#"{"ok":true,"value":5,"stdout":"sum\n","stderr":""}"#
        );
        let failed =
            crate::process::run_shell(&command, &[], &dir, br#"{"fn":"fail","args":["x"]}"#)
                .unwrap();
        assert_eq!(
            crate::protocol::canonical_response(&failed.stdout_str()).unwrap(),
            r#"{"ok":false,"error":{"type":"ValueError","message":"bad value"},"stdout":"","stderr":""}"#
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_driver_runs_when_node_is_available() {
        if crate::fs_util::find_in_path("node").is_none() {
            return;
        }
        let dir = temp_dir("js");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("sample.mjs"),
            "export function add(a, b) { console.log('sum'); return a + b }\nexport function bad() { throw new RangeError('oops') }\n",
        )
        .unwrap();
        let mut manifest = UnitManifest::new("js-add", vec!["Console".to_string()], None).unwrap();
        manifest
            .configure_function(
                Some("javascript".to_string()),
                Some("sample.mjs".to_string()),
                Some("add".to_string()),
                Some("json-function".to_string()),
                Some(2),
            )
            .unwrap();
        let command = resolve_oracle(&manifest, &dir, None).unwrap();
        let captured =
            crate::process::run_shell(&command, &[], &dir, br#"{"fn":"add","args":[2,3]}"#)
                .unwrap();
        assert_eq!(
            crate::protocol::canonical_response(&captured.stdout_str()).unwrap(),
            r#"{"ok":true,"value":5,"stdout":"sum\n","stderr":""}"#
        );
        let failed =
            crate::process::run_shell(&command, &[], &dir, br#"{"fn":"bad","args":[]}"#).unwrap();
        assert_eq!(
            crate::protocol::canonical_response(&failed.stdout_str()).unwrap(),
            r#"{"ok":false,"error":{"type":"RangeError","message":"oops"},"stdout":"","stderr":""}"#
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn find_python() -> Option<PathBuf> {
        crate::lang::find("python").and_then(crate::lang::runtime_executable)
    }

    #[test]
    fn perl_and_bash_drivers_run_when_available() {
        if crate::fs_util::find_in_path("perl").is_some() {
            let dir = temp_dir("pl");
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("math.pl"),
                "sub add { my ($a, $b) = @_; return $a + $b; }\n1;\n",
            )
            .unwrap();
            let mut manifest =
                UnitManifest::new("pl-add", vec!["Console".to_string()], None).unwrap();
            manifest
                .configure_function(
                    Some("perl".to_string()),
                    Some("math.pl".to_string()),
                    Some("add".to_string()),
                    Some("json-function".to_string()),
                    Some(2),
                )
                .unwrap();
            let command = resolve_oracle(&manifest, &dir, None).unwrap();
            let captured =
                crate::process::run_shell(&command, &[], &dir, br#"{"fn":"add","args":[4,5]}"#)
                    .unwrap();
            assert_eq!(
                crate::protocol::canonical_response(&captured.stdout_str()).unwrap(),
                r#"{"ok":true,"value":9,"stdout":"","stderr":""}"#
            );
            let _ = fs::remove_dir_all(&dir);
        }
        if crate::fs_util::find_in_path("bash").is_some() {
            let dir = temp_dir("sh");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("greet.sh"), "greet() { printf 'hi %s' \"$1\"; }\n").unwrap();
            let mut manifest =
                UnitManifest::new("sh-greet", vec!["Console".to_string()], None).unwrap();
            manifest
                .configure_function(
                    Some("shell".to_string()),
                    Some("greet.sh".to_string()),
                    Some("greet".to_string()),
                    Some("json-function".to_string()),
                    Some(1),
                )
                .unwrap();
            let command = resolve_oracle(&manifest, &dir, None).unwrap();
            let captured = crate::process::run_shell(
                &command,
                &[],
                &dir,
                br#"{"fn":"greet","args":["blood"]}"#,
            )
            .unwrap();
            assert_eq!(
                crate::protocol::canonical_response(&captured.stdout_str()).unwrap(),
                r#"{"ok":true,"value":"hi blood","stdout":"","stderr":""}"#
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
