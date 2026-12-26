//! Language registry shared by `analyze`, `languages`, `bridge`, `record` and the
//! JSON function harness.
//!
//! The registry is intentionally data-only: adding a language here gives the
//! analyzer extension detection, comment syntax, effect/risk hints, runtime
//! discovery and its harness capability without changing command code. Languages
//! with a native JSON function driver mark [`HarnessKind::Native`]; compiled
//! languages can always use the language-neutral `json-function` protocol through
//! a small wrapper supplied with `--cmd` or pre-recorded cases.

use crate::fs_util::find_in_path;
use crate::json::Json;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessKind {
    /// Built-in JSON request/response driver ships in this tool.
    Native,
    /// Function can be called through the generic JSON protocol with a user wrapper.
    Wrapper,
}

impl HarnessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HarnessKind::Native => "native",
            HarnessKind::Wrapper => "wrapper",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Language {
    pub id: &'static str,
    pub name: &'static str,
    pub extensions: &'static [&'static str],
    pub aliases: &'static [&'static str],
    pub line_comments: &'static [&'static str],
    pub block_comments: &'static [(&'static str, &'static str)],
    pub runtimes: &'static [&'static str],
    pub package_registry: &'static str,
    pub harness: HarnessKind,
    pub notes: &'static str,
}

const C_BLOCK: &[(&str, &str)] = &[("/*", "*/")];
const HASH: &[&str] = &["#"];
const SLASH: &[&str] = &["//"];
const NONE_BLOCKS: &[(&str, &str)] = &[];

macro_rules! lang {
    (
        id: $id:expr, name: $name:expr, ext: $ext:expr, aliases: $aliases:expr,
        line: $line:expr, block: $block:expr, runtimes: $runtimes:expr,
        registry: $registry:expr, harness: $harness:expr, notes: $notes:expr
    ) => {
        Language {
            id: $id,
            name: $name,
            extensions: $ext,
            aliases: $aliases,
            line_comments: $line,
            block_comments: $block,
            runtimes: $runtimes,
            package_registry: $registry,
            harness: $harness,
            notes: $notes,
        }
    };
}

/// Broadly popular programming languages, ordered by rough popularity so ambiguous
/// extensions resolve to the more common language (`.h` -> C, `.m` -> Objective-C,
/// `.pl` -> Perl, `.v` -> Verilog).
pub const LANGUAGES: &[Language] = &[
    lang!(
        id: "typescript",
        name: "TypeScript",
        ext: &["ts", "tsx", "mts", "cts"],
        aliases: &["ts", "typescript"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["node", "tsx", "deno", "bun"],
        registry: "npm",
        harness: HarnessKind::Native,
        notes: "Node 24 can import .ts directly; export the target function."
    ),
    lang!(
        id: "javascript",
        name: "JavaScript",
        ext: &["js", "jsx", "mjs", "cjs"],
        aliases: &["js", "javascript", "node"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["node", "deno", "bun"],
        registry: "npm",
        harness: HarnessKind::Native,
        notes: "Export the target function from an ES module or CommonJS file."
    ),
    lang!(
        id: "python",
        name: "Python",
        ext: &["py", "pyw"],
        aliases: &["py", "python", "python3"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["python3", "python", "py"],
        registry: "PyPI",
        harness: HarnessKind::Native,
        notes: "Functions, methods and decorated callables are called with inspect.signature probes."
    ),
    lang!(
        id: "java",
        name: "Java",
        ext: &["java"],
        aliases: &["java"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["java"],
        registry: "Maven",
        harness: HarnessKind::Wrapper,
        notes: "Compile a tiny stdin/stdout JSON wrapper and pass it with --cmd."
    ),
    lang!(
        id: "c",
        name: "C",
        ext: &["c", "h"],
        aliases: &["c"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["cc", "gcc", "clang"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "A JSON dispatcher over the compiled ABI or a CLI wrapper is the bridge."
    ),
    lang!(
        id: "cpp",
        name: "C++",
        ext: &["cpp", "cc", "cxx", "c++", "hpp", "hh", "hxx", "ipp", "cu", "cuh"],
        aliases: &["cpp", "c++", "cxx"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["c++", "g++", "clang++"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Expose the target through a JSON dispatcher compiled with the original."
    ),
    lang!(
        id: "csharp",
        name: "C#",
        ext: &["cs"],
        aliases: &["cs", "csharp", "c#"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["dotnet"],
        registry: "NuGet",
        harness: HarnessKind::Wrapper,
        notes: "Use a .NET JSON wrapper command (or record precomputed function cases)."
    ),
    lang!(
        id: "go",
        name: "Go",
        ext: &["go"],
        aliases: &["go", "golang"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["go"],
        registry: "Go modules",
        harness: HarnessKind::Wrapper,
        notes: "Supply a tiny JSON dispatcher wrapper command with --cmd."
    ),
    lang!(
        id: "rust",
        name: "Rust",
        ext: &["rs"],
        aliases: &["rs", "rust"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["cargo", "rustc"],
        registry: "crates.io",
        harness: HarnessKind::Wrapper,
        notes: "Blood and Rust are siblings; expose a JSON dispatcher binary as the oracle."
    ),
    lang!(
        id: "kotlin",
        name: "Kotlin",
        ext: &["kt", "kts"],
        aliases: &["kt", "kotlin"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["kotlinc", "kotlin"],
        registry: "Maven",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Kotlin JSON wrapper command for the function oracle."
    ),
    lang!(
        id: "ruby",
        name: "Ruby",
        ext: &["rb"],
        aliases: &["rb", "ruby"],
        line: HASH,
        block: &[("=begin", "=end")],
        runtimes: &["ruby"],
        registry: "gems",
        harness: HarnessKind::Native,
        notes: "Top-level methods and dotted Class.method paths are supported."
    ),
    lang!(
        id: "php",
        name: "PHP",
        ext: &["php"],
        aliases: &["php"],
        line: &["//", "#"],
        block: C_BLOCK,
        runtimes: &["php"],
        registry: "Composer",
        harness: HarnessKind::Native,
        notes: "Global functions and Class::method calls are supported."
    ),
    lang!(
        id: "perl",
        name: "Perl",
        ext: &["pl", "pm"],
        aliases: &["pl", "perl"],
        line: HASH,
        block: &[("=pod", "=cut")],
        runtimes: &["perl"],
        registry: "CPAN",
        harness: HarnessKind::Native,
        notes: "Uses core JSON::PP; call main::fn or Package::fn."
    ),
    lang!(
        id: "swift",
        name: "Swift",
        ext: &["swift"],
        aliases: &["swift"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["swift"],
        registry: "Swift packages",
        harness: HarnessKind::Wrapper,
        notes: "Compile a small JSON wrapper that decodes args and calls the function."
    ),
    lang!(
        id: "powershell",
        name: "PowerShell",
        ext: &["ps1", "psm1", "psd1"],
        aliases: &["ps1", "powershell", "pwsh"],
        line: HASH,
        block: &[("<#", "#>")],
        runtimes: &["pwsh", "powershell"],
        registry: "the PowerShell Gallery",
        harness: HarnessKind::Wrapper,
        notes: "Dot-source the script in a JSON wrapper command."
    ),
    lang!(
        id: "lua",
        name: "Lua",
        ext: &["lua"],
        aliases: &["lua"],
        line: &["--"],
        block: &[("--[[", "]]")],
        runtimes: &["lua", "luajit"],
        registry: "LuaRocks",
        harness: HarnessKind::Wrapper,
        notes: "Use a Lua JSON wrapper (or supply function cases that already have expected values)."
    ),
    lang!(
        id: "r",
        name: "R",
        ext: &["r"],
        aliases: &["r", "rscript"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["Rscript", "R"],
        registry: "CRAN",
        harness: HarnessKind::Wrapper,
        notes: "Source the file and call the function from an R JSON wrapper."
    ),
    lang!(
        id: "julia",
        name: "Julia",
        ext: &["jl"],
        aliases: &["jl", "julia"],
        line: HASH,
        block: &[("#=", "=#")],
        runtimes: &["julia"],
        registry: "General registry",
        harness: HarnessKind::Wrapper,
        notes: "Use a Julia JSON wrapper command."
    ),
    lang!(
        id: "dart",
        name: "Dart",
        ext: &["dart"],
        aliases: &["dart"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["dart"],
        registry: "pub.dev",
        harness: HarnessKind::Wrapper,
        notes: "Run a Dart JSON dispatcher with `dart run` as the oracle command."
    ),
    lang!(
        id: "scala",
        name: "Scala",
        ext: &["scala", "sc"],
        aliases: &["scala"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["scala", "scala-cli"],
        registry: "Maven",
        harness: HarnessKind::Wrapper,
        notes: "Expose the function through a Scala JSON dispatcher."
    ),
    lang!(
        id: "elixir",
        name: "Elixir",
        ext: &["ex", "exs"],
        aliases: &["ex", "elixir"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["elixir"],
        registry: "Hex",
        harness: HarnessKind::Wrapper,
        notes: "Compile/project the module and call it from an Elixir JSON wrapper."
    ),
    lang!(
        id: "erlang",
        name: "Erlang",
        ext: &["erl", "hrl"],
        aliases: &["erl", "erlang"],
        line: &["%"],
        block: NONE_BLOCKS,
        runtimes: &["erl", "escript"],
        registry: "Hex",
        harness: HarnessKind::Wrapper,
        notes: "Expose an escript JSON wrapper around module:function/arity."
    ),
    lang!(
        id: "haskell",
        name: "Haskell",
        ext: &["hs", "lhs"],
        aliases: &["hs", "haskell"],
        line: &["--"],
        block: &[("{-", "-}")],
        runtimes: &["runghc", "ghc"],
        registry: "Hackage",
        harness: HarnessKind::Wrapper,
        notes: "Compile a JSON wrapper with aeson or use plain-text cases."
    ),
    lang!(
        id: "clojure",
        name: "Clojure",
        ext: &["clj", "cljs", "cljc", "edn"],
        aliases: &["clj", "clojure"],
        line: &[";"],
        block: NONE_BLOCKS,
        runtimes: &["clojure", "clj"],
        registry: "Clojars",
        harness: HarnessKind::Wrapper,
        notes: "Use a Clojure JSON wrapper command."
    ),
    lang!(
        id: "ocaml",
        name: "OCaml",
        ext: &["ml", "mli"],
        aliases: &["ml", "ocaml"],
        line: SLASH,
        block: &[("(*", "*)")],
        runtimes: &["ocaml", "dune"],
        registry: "opam",
        harness: HarnessKind::Wrapper,
        notes: "Compile a small JSON wrapper (yojson) around the function."
    ),
    lang!(
        id: "fsharp",
        name: "F#",
        ext: &["fs", "fsx", "fsi"],
        aliases: &["fs", "fsharp", "f#"],
        line: SLASH,
        block: &[("(*", "*)")],
        runtimes: &["dotnet"],
        registry: "NuGet",
        harness: HarnessKind::Wrapper,
        notes: "Run an F# JSON wrapper through dotnet."
    ),
    lang!(
        id: "zig",
        name: "Zig",
        ext: &["zig"],
        aliases: &["zig"],
        line: SLASH,
        block: NONE_BLOCKS,
        runtimes: &["zig"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Zig JSON wrapper around the function."
    ),
    lang!(
        id: "nim",
        name: "Nim",
        ext: &["nim", "nims"],
        aliases: &["nim"],
        line: HASH,
        block: &[("#[", "]#")],
        runtimes: &["nim"],
        registry: "Nimble",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Nim JSON dispatcher (std/json)."
    ),
    lang!(
        id: "groovy",
        name: "Groovy",
        ext: &["groovy", "gradle"],
        aliases: &["groovy"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["groovy"],
        registry: "Maven",
        harness: HarnessKind::Wrapper,
        notes: "Expose the function through a Groovy JsonSlurper wrapper."
    ),
    lang!(
        id: "objective-c",
        name: "Objective-C",
        ext: &["m", "mm"],
        aliases: &["objc", "objective-c", "m"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["clang"],
        registry: "CocoaPods",
        harness: HarnessKind::Wrapper,
        notes: "Compile an Objective-C JSON dispatcher against the original."
    ),
    lang!(
        id: "shell",
        name: "Shell",
        ext: &["sh", "bash", "zsh", "ksh"],
        aliases: &["sh", "bash", "shell"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["bash", "sh"],
        registry: "system tools",
        harness: HarnessKind::Wrapper,
        notes: "Shell functions can still be tested through the stdio protocol with --cmd."
    ),
    lang!(
        id: "sql",
        name: "SQL",
        ext: &["sql", "psql", "mysql"],
        aliases: &["sql", "postgres", "mysql"],
        line: &["--"],
        block: C_BLOCK,
        runtimes: &["psql", "sqlite3", "mysql"],
        registry: "database",
        harness: HarnessKind::Wrapper,
        notes: "Run queries in a deterministic database snapshot and record outputs."
    ),
    lang!(
        id: "fortran",
        name: "Fortran",
        ext: &["f", "for", "f77", "f90", "f95", "f03", "f08"],
        aliases: &["fortran", "f90"],
        line: &["!"],
        block: NONE_BLOCKS,
        runtimes: &["gfortran"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Fortran JSON/stdio wrapper."
    ),
    lang!(
        id: "cobol",
        name: "COBOL",
        ext: &["cob", "cbl", "cobol", "cpy"],
        aliases: &["cobol", "cob"],
        line: &["*"],
        block: NONE_BLOCKS,
        runtimes: &["cobc"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Compile a GnuCOBOL stdio wrapper."
    ),
    lang!(
        id: "crystal",
        name: "Crystal",
        ext: &["cr"],
        aliases: &["cr", "crystal"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["crystal"],
        registry: "shards",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Crystal JSON wrapper."
    ),
    lang!(
        id: "d",
        name: "D",
        ext: &["d", "di"],
        aliases: &["dlang"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["dmd", "ldc2", "gdc"],
        registry: "Dub",
        harness: HarnessKind::Wrapper,
        notes: "Compile a D JSON dispatcher."
    ),
    lang!(
        id: "pascal",
        name: "Pascal",
        ext: &["pas", "pp", "dpr"],
        aliases: &["pascal", "delphi", "freepascal"],
        line: SLASH,
        block: &[("{", "}"), ("(*", "*)")],
        runtimes: &["fpc"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Free Pascal JSON/stdio wrapper."
    ),
    lang!(
        id: "matlab",
        name: "MATLAB",
        ext: &["m"],
        aliases: &["matlab", "octave"],
        line: &["%"],
        block: &[("%{", "%}")],
        runtimes: &["octave"],
        registry: "MATLAB toolbox",
        harness: HarnessKind::Wrapper,
        notes: "Use an Octave/MATLAB JSON wrapper."
    ),
    lang!(
        id: "scheme",
        name: "Scheme",
        ext: &["scm", "ss", "sld"],
        aliases: &["scheme", "racket"],
        line: &[";"],
        block: &[("#|", "|#")],
        runtimes: &["scheme", "guile", "racket"],
        registry: "packages",
        harness: HarnessKind::Wrapper,
        notes: "Run a Scheme JSON wrapper and record responses."
    ),
    lang!(
        id: "common-lisp",
        name: "Common Lisp",
        ext: &["lisp", "lsp", "cl"],
        aliases: &["lisp", "commonlisp"],
        line: &[";"],
        block: &[("#|", "|#")],
        runtimes: &["sbcl", "clisp"],
        registry: "Quicklisp",
        harness: HarnessKind::Wrapper,
        notes: "Run an SBCL JSON wrapper (e.g. with jonathan/yason)."
    ),
    lang!(
        id: "prolog",
        name: "Prolog",
        ext: &["pro", "prolog"],
        aliases: &["prolog"],
        line: &["%"],
        block: &[("/*", "*/")],
        runtimes: &["swipl"],
        registry: "pack libraries",
        harness: HarnessKind::Wrapper,
        notes: "Query predicates through a JSON wrapper."
    ),
    lang!(
        id: "ada",
        name: "Ada",
        ext: &["adb", "ads", "ada"],
        aliases: &["ada"],
        line: &["--"],
        block: NONE_BLOCKS,
        runtimes: &["gnatmake"],
        registry: "Alire",
        harness: HarnessKind::Wrapper,
        notes: "Compile an Ada stdio/JSON wrapper."
    ),
    lang!(
        id: "assembly",
        name: "Assembly",
        ext: &["asm", "s", "nasm"],
        aliases: &["assembly", "asm"],
        line: &[";", "//"],
        block: C_BLOCK,
        runtimes: &["nasm", "as"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Use a native stdio wrapper around the ABI entry point."
    ),
    lang!(
        id: "tcl",
        name: "Tcl",
        ext: &["tcl"],
        aliases: &["tcl"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["tclsh"],
        registry: "Teapot",
        harness: HarnessKind::Wrapper,
        notes: "Use a Tcl JSON wrapper with the tcllib json package."
    ),
    lang!(
        id: "awk",
        name: "AWK",
        ext: &["awk"],
        aliases: &["awk"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["gawk", "awk"],
        registry: "system tools",
        harness: HarnessKind::Wrapper,
        notes: "Feed stdin cases through gawk as the original command."
    ),
    lang!(
        id: "solidity",
        name: "Solidity",
        ext: &["sol"],
        aliases: &["solidity", "sol"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["solc", "forge"],
        registry: "npm / Foundry",
        harness: HarnessKind::Wrapper,
        notes: "Call contract functions through a Foundry/Hardhat script wrapper."
    ),
    lang!(
        id: "gleam",
        name: "Gleam",
        ext: &["gleam"],
        aliases: &["gleam"],
        line: SLASH,
        block: NONE_BLOCKS,
        runtimes: &["gleam"],
        registry: "Hex",
        harness: HarnessKind::Wrapper,
        notes: "Run a Gleam JSON wrapper (gleam_json)."
    ),
    lang!(
        id: "elm",
        name: "Elm",
        ext: &["elm"],
        aliases: &["elm"],
        line: &["--"],
        block: &[("{-", "-}")],
        runtimes: &["elm"],
        registry: "elm packages",
        harness: HarnessKind::Wrapper,
        notes: "Port pure Elma functions via a compiled JSON wrapper or precomputed cases."
    ),
    lang!(
        id: "visual-basic",
        name: "Visual Basic",
        ext: &["vb", "vbs"],
        aliases: &["vb", "vbnet", "visualbasic"],
        line: &["'"],
        block: NONE_BLOCKS,
        runtimes: &["dotnet"],
        registry: "NuGet",
        harness: HarnessKind::Wrapper,
        notes: "Use a .NET JSON wrapper command."
    ),
    lang!(
        id: "verilog",
        name: "Verilog",
        ext: &["v", "sv", "svh", "vh"],
        aliases: &["verilog", "systemverilog"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["iverilog", "verilator"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Simulate with a deterministic testbench wrapper."
    ),
    lang!(
        id: "vhdl",
        name: "VHDL",
        ext: &["vhd", "vhdl"],
        aliases: &["vhdl"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["ghdl"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Simulate with a deterministic GHDL testbench wrapper."
    ),
    lang!(
        id: "haxe",
        name: "Haxe",
        ext: &["hx"],
        aliases: &["haxe"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["haxe"],
        registry: "Haxelib",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Haxe JSON wrapper."
    ),
    lang!(
        id: "vala",
        name: "Vala",
        ext: &["vala", "vapi"],
        aliases: &["vala"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["valac"],
        registry: "system libraries",
        harness: HarnessKind::Wrapper,
        notes: "Compile a Vala JSON/stdio wrapper."
    ),
    lang!(
        id: "cython",
        name: "Cython",
        ext: &["pyx", "pxd", "pxi"],
        aliases: &["cython"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["cython", "python3"],
        registry: "PyPI",
        harness: HarnessKind::Wrapper,
        notes: "Build/import the Cython module from a Python JSON wrapper."
    ),
    lang!(
        id: "gdscript",
        name: "GDScript",
        ext: &["gd"],
        aliases: &["gdscript"],
        line: HASH,
        block: NONE_BLOCKS,
        runtimes: &["godot"],
        registry: "Godot Asset Library",
        harness: HarnessKind::Wrapper,
        notes: "Call functions from a headless Godot script wrapper."
    ),
    lang!(
        id: "clarion",
        name: "Clarion",
        ext: &["clw"],
        aliases: &["clarion"],
        line: &["!"],
        block: NONE_BLOCKS,
        runtimes: &[],
        registry: "Clarion",
        harness: HarnessKind::Wrapper,
        notes: "Use a Clarion stdio wrapper or precomputed cases."
    ),
    lang!(
        id: "blood",
        name: "Blood",
        ext: &["blood"],
        aliases: &["blood"],
        line: SLASH,
        block: C_BLOCK,
        runtimes: &["blood"],
        registry: "Blood package store",
        harness: HarnessKind::Wrapper,
        notes: "Already Blood; analyze/audit applies directly."
    ),
];

pub fn all() -> &'static [Language] {
    LANGUAGES
}

fn normalize(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
        .replace([' ', '_'], "-")
}

/// Resolve a language by id, display name, alias or extension.
pub fn find(query: &str) -> Option<&'static Language> {
    let wanted = normalize(query);
    LANGUAGES.iter().find(|language| {
        language.id == wanted
            || language.name.eq_ignore_ascii_case(query.trim())
            || language.aliases.iter().any(|alias| *alias == wanted)
            || language.extensions.iter().any(|ext| *ext == wanted)
    })
}

pub fn from_path(path: &Path) -> Option<&'static Language> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    LANGUAGES.iter().find(|language| {
        language
            .extensions
            .iter()
            .any(|candidate| *candidate == ext)
    })
}

pub fn runtime_executable(language: &Language) -> Option<PathBuf> {
    language
        .runtimes
        .iter()
        .find_map(|runtime| find_in_path(runtime))
}

pub fn runtime_for_command(language: &Language) -> Option<(String, PathBuf)> {
    for runtime in language.runtimes {
        if let Some(path) = find_in_path(runtime) {
            return Some(((*runtime).to_string(), path));
        }
    }
    None
}

fn string_list(items: &[&str]) -> Json {
    Json::Array(items.iter().map(|item| Json::string(*item)).collect())
}

pub fn list_json() -> String {
    let entries = LANGUAGES.iter().map(|language| {
        let runtime = runtime_for_command(language);
        let block_pairs = language
            .block_comments
            .iter()
            .map(|(start, end)| {
                Json::object(vec![
                    ("start", Json::string(*start)),
                    ("end", Json::string(*end)),
                ])
            })
            .collect();
        Json::object(vec![
            ("id", Json::string(language.id)),
            ("name", Json::string(language.name)),
            ("extensions", string_list(language.extensions)),
            ("aliases", string_list(language.aliases)),
            ("line_comments", string_list(language.line_comments)),
            ("block_comments", Json::Array(block_pairs)),
            ("runtimes", string_list(language.runtimes)),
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
            ("package_registry", Json::string(language.package_registry)),
            ("harness", Json::string(language.harness.as_str())),
            ("notes", Json::string(language.notes)),
        ])
    });
    Json::object(vec![
        ("schema", Json::Int(1)),
        (
            "count",
            Json::Int(i64::try_from(LANGUAGES.len()).unwrap_or(i64::MAX)),
        ),
        (
            "native_function_harnesses",
            Json::Int(
                i64::try_from(
                    LANGUAGES
                        .iter()
                        .filter(|language| language.harness == HarnessKind::Native)
                        .count(),
                )
                .unwrap_or(i64::MAX),
            ),
        ),
        ("languages", Json::Array(entries.collect())),
    ])
    .to_compact_string()
}

pub fn list_human() -> String {
    let mut out = format!(
        "Supported languages ({}):\n\n{:<18} {:<12} {:<36} {}\n",
        LANGUAGES.len(),
        "Language",
        "Harness",
        "Extensions",
        "Runtime / notes"
    );
    for language in LANGUAGES {
        let runtime = runtime_for_command(language)
            .map(|(name, _)| name)
            .unwrap_or_else(|| "(runtime not installed)".to_string());
        let extensions = language
            .extensions
            .iter()
            .map(|ext| format!(".{ext}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "{:<18} {:<12} {:<36} {}\n",
            language.name,
            language.harness.as_str(),
            extensions,
            runtime
        ));
    }
    out.push_str(
        "\nNative harnesses speak the `json-function` protocol directly: `{\"fn\":\"name\",\"args\":[...]}` on stdin and a canonical `{ok,value|error,stdout,stderr}` response on stdout.\n\
         Other languages can use the same protocol by supplying a wrapper command with `--cmd` (or by recording expected function responses in a cases file).\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_detects_common_and_long_tail_languages() {
        assert_eq!(from_path(Path::new("a.py")).map(|l| l.id), Some("python"));
        assert_eq!(
            from_path(Path::new("a.tsx")).map(|l| l.id),
            Some("typescript")
        );
        assert_eq!(from_path(Path::new("a.go")).map(|l| l.id), Some("go"));
        assert_eq!(from_path(Path::new("a.ex")).map(|l| l.id), Some("elixir"));
        assert_eq!(from_path(Path::new("a.f90")).map(|l| l.id), Some("fortran"));
        assert_eq!(from_path(Path::new("a.cbl")).map(|l| l.id), Some("cobol"));
        assert_eq!(from_path(Path::new("a.zig")).map(|l| l.id), Some("zig"));
        assert!(from_path(Path::new("a.unknown")).is_none());
        assert!(LANGUAGES.len() >= 45);
    }

    #[test]
    fn lookup_accepts_id_alias_and_extension() {
        assert_eq!(find("py").map(|l| l.id), Some("python"));
        assert_eq!(find("C++").map(|l| l.id), Some("cpp"));
        assert_eq!(find("csharp").map(|l| l.id), Some("csharp"));
        assert_eq!(find("bash").map(|l| l.id), Some("shell"));
        assert!(find("not-a-language").is_none());
    }

    #[test]
    fn json_listing_includes_harness_capabilities() {
        let parsed = crate::json::parse(&list_json()).unwrap();
        assert!(parsed.get_i64("count").unwrap_or(0) >= 45);
        assert!(parsed.get_i64("native_function_harnesses").unwrap_or(0) >= 6);
    }
}
