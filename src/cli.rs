use std::path::PathBuf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HELP_TEXT: &str = "\
blood-anything — Rewrite apps in 57 languages (Python, JS/TS, Ruby, PHP, Perl,
Go, Java, C/C++, Rust, C#, Swift, Kotlin, Lua, R, Elixir, Haskell and more) into
Blood lang, one verified piece at a time.

Two verification modes are supported:
  * stdio         legacy shell command (stdin -> stdout), compared byte-for-byte
  * json-function exact function calls: {\"fn\":\"name\",\"args\":[...]} on stdin and
                  canonical {ok,value|error,stdout,stderr} JSON on stdout, with
                  type-preserving markers for NaN/-0/float/int/tuple/set/etc.

Uses the real Blood compiler (`blood` 0.0.19+) for build, check and test, and
replays recorded inputs against the compiled Blood port.

Usage: blood-anything <COMMAND> [OPTIONS]

Commands:
  languages    List supported languages, extensions, runtimes and harness support
  analyze      1. Map a repository and write a ranked, dependency-aware Blood plan
  worth-it     Profile a workload and estimate whether porting to Blood is worth it
  profile      Profile a Node.js or Python workload and show the hottest functions
  bridge       2. Scaffold a Blood unit package with effect signatures (`needs`/`fails`)
  record       3a. Record baseline cases into cases/cases.jsonl (stability-checked oracle, adds edge cases with --cmd)
  cases        Inspect recorded cases (--stats, --minimize [--write])
  build        3b. Compile the Blood unit with `blood build`
  diff         3c. Replay recorded cases against the compiled Blood port
  canary       Calibrate replay: real answers accepted, altered expectations rejected
  mutate       Mutation-test the port: compile operator mutants and replay cases
  challenge    Compare extra --cases against the original and port (no rebasing)
  shrink       Minimize a failing --input to a smaller counterexample
  drift        Re-run the original command on recorded cases to detect oracle drift
  bench        3d. Benchmark the port after a parity check (interleaved with --cmd or recorded oracle; median/p95)
  fuzz         3e. Differential fuzz the port against the original command (--keep saves failures)
  shadow       4. Compare the original command and the port side by side
  confidence   Report verification evidence and what recorded cases missed (alias: coverage)
  obligations  List units and remaining cutover blockers (--check exits non-zero)
  gate         5. Run the definition-of-done checks for a Blood port unit
  selftest     Plant broken ports in a scratch dir and prove checks catch them
  log          Show the append-only audit trail in blood/audit.jsonl
  package      6. Build a distributable folder with checksum metadata (never publishes)
  enable       6b. Generate drop-in shadow/fallback bridge and switch callers to the Blood port
  disable      6c. Revert `enable` and restore the original source file verbatim
  next         Show the exact next command to advance a unit (or workspace) to cutover
  report       Write a unit's REPORT.md and card.svg scorecard (--junit <file>)
  map          Show every scaffolded unit under blood/ with provenance, gate, and cutover state
  doctor       Check Blood compiler, Clang and local runtime status
  verifier     Show tool, executable, compiler, and runtime fingerprints
  rules        Show built-in + project rules (`rules add '<rule>'` persists to blood/RULES.md)
  setup        Print or write MCP config (.mcp.json) and optionally install the agent skill (--skill)
  clean        Remove build caches and target artifacts under blood/
  demo         Run the full end-to-end loop in ./blood-demo (or --cwd <dir>)
  mcp          Serve core steps as MCP tools over stdio
  help         Print this message

Options:
  --json              Emit machine-readable JSON
  --cwd <dir>         Target workspace directory (default: .)
  --force             Overwrite existing scaffolded files
  --cmd <command>     Original program command (stdio) or JSON-function wrapper
  --language <lang>   Source language id/alias/extension (e.g. python, ts, rust)
  --file <path>       Original source file for a function port
  --function <name>   Exported function to port and verify (enables json-function)
  --protocol <mode>   auto, stdio (default) or json-function
  --arity <n>         Argument count for generated function cases (auto-detected when omitted)
  --cases <file>      JSONL case file for record or challenge
  --effects <list>    Comma-separated suggested effects for bridge
  --iterations <n>    Iterations for bench (default 20), fuzz (default 50), or worth-it (default 5)
  --runs <n>          Oracle runs per case in record to reject unstable outputs (default 2; 1 skips)
  --seed <n>          Deterministic seed for fuzz and gate differential inputs
  --target <x>        Minimum speedup target for worth-it (default 1.30)
  --stats             Show input/output distribution stats for cases
  --minimize          Deduplicate (input, args) cases for cases (combine with --write)
  --all               Show every failing case in diff instead of a summary
  --no-edge-cases     Do not add the built-in deterministic edge-case suite in record
  --keep              Append failing fuzz/challenge inputs to cases.jsonl as regression cases
  --shrink            Minimize failing inputs in fuzz or challenge
  --input <text>      Failing input to minimize with shrink
  --budget <n>        Shrink trial budget (shrink default 64, fuzz/challenge 32 per input)
  --limit <n>         Operator mutations to try for mutate (default 8)
  --strict            Make mutate exit non-zero on survivors/inconclusive/no detections
  --junit <file>      Write JUnit XML test results from report
  --check             Exit non-zero if obligations remain open
  --write             Write deduplicated cases (cases --minimize) or .mcp.json (setup)
  --skill             Also install the bundled coding-agent skill (setup --write --skill)
  -h, --help          Print help
  -V, --version       Print version

Loop per unit: analyze -> bridge -> record -> port src/port.blood -> build -> diff -> shadow -> gate -> report
";

#[derive(Debug, Clone)]
pub struct Options {
    pub json: bool,
    pub force: bool,
    pub cwd: PathBuf,
    pub cases_file: Option<PathBuf>,
    pub cmd: Option<String>,
    pub iterations: Option<usize>,
    pub seed: Option<u64>,
    pub write: bool,
    pub stats: bool,
    pub minimize: bool,
    pub check: bool,
    pub target_speedup: Option<f64>,
    pub effects: Option<Vec<String>>,
    pub all: bool,
    pub no_edge_cases: bool,
    pub keep: bool,
    pub junit: Option<PathBuf>,
    pub limit: Option<usize>,
    pub strict: bool,
    pub shrink: bool,
    pub input: Option<String>,
    pub budget: Option<usize>,
    pub language: Option<String>,
    pub source_file: Option<PathBuf>,
    pub function: Option<String>,
    pub protocol: Option<String>,
    pub arity: Option<usize>,
    pub runs: Option<usize>,
    pub skill: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            json: false,
            force: false,
            cwd: PathBuf::from("."),
            cases_file: None,
            cmd: None,
            iterations: None,
            seed: None,
            write: false,
            stats: false,
            minimize: false,
            check: false,
            target_speedup: None,
            effects: None,
            all: false,
            no_edge_cases: false,
            keep: false,
            junit: None,
            limit: None,
            strict: false,
            shrink: false,
            input: None,
            budget: None,
            language: None,
            source_file: None,
            function: None,
            protocol: None,
            arity: None,
            runs: None,
            skill: false,
        }
    }
}

impl Options {
    #[cfg(test)]
    pub fn for_cwd(cwd: &str) -> Self {
        Self {
            cwd: PathBuf::from(cwd),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedArgs {
    pub command: String,
    pub positionals: Vec<String>,
    pub options: Options,
}

pub fn parse_args(args: Vec<String>) -> Result<ParsedArgs, String> {
    let mut iter = args.into_iter().skip(1);
    let mut command: Option<String> = None;
    let mut positionals = Vec::new();
    let mut options = Options::default();

    while let Some(arg) = iter.next() {
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, inline_value) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (rest, None),
            };
            let mut take_value = |flag: &str| -> Result<String, String> {
                if let Some(value) = inline_value.clone() {
                    Ok(value)
                } else {
                    iter.next()
                        .ok_or_else(|| format!("missing value after --{flag}"))
                }
            };
            let reject_value = |flag: &str| -> Result<(), String> {
                if inline_value.is_some() {
                    Err(format!("flag --{flag} does not take a value"))
                } else {
                    Ok(())
                }
            };
            match name {
                "json" => {
                    reject_value(name)?;
                    options.json = true;
                }
                "force" => {
                    reject_value(name)?;
                    options.force = true;
                }
                "write" => {
                    reject_value(name)?;
                    options.write = true;
                }
                "skill" => {
                    reject_value(name)?;
                    options.skill = true;
                }
                "stats" => {
                    reject_value(name)?;
                    options.stats = true;
                }
                "minimize" => {
                    reject_value(name)?;
                    options.minimize = true;
                }
                "check" => {
                    reject_value(name)?;
                    options.check = true;
                }
                "all" => {
                    reject_value(name)?;
                    options.all = true;
                }
                "no-edge-cases" => {
                    reject_value(name)?;
                    options.no_edge_cases = true;
                }
                "keep" => {
                    reject_value(name)?;
                    options.keep = true;
                }
                "strict" => {
                    reject_value(name)?;
                    options.strict = true;
                }
                "shrink" => {
                    reject_value(name)?;
                    options.shrink = true;
                }
                "junit" => {
                    options.junit = Some(PathBuf::from(take_value(name)?));
                }
                "input" => {
                    options.input = Some(take_value(name)?);
                }
                "limit" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid value for --limit: '{raw}'"))?;
                    if parsed == 0 {
                        return Err("--limit must be greater than zero".to_string());
                    }
                    options.limit = Some(parsed);
                }
                "budget" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid value for --budget: '{raw}'"))?;
                    if parsed == 0 {
                        return Err("--budget must be greater than zero".to_string());
                    }
                    options.budget = Some(parsed);
                }
                "target" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<f64>()
                        .map_err(|_| format!("invalid value for --target: '{raw}'"))?;
                    if !parsed.is_finite() || parsed <= 0.0 {
                        return Err("--target must be a positive number".to_string());
                    }
                    options.target_speedup = Some(parsed);
                }
                "help" => {
                    reject_value(name)?;
                    return Ok(help_args());
                }
                "version" => {
                    reject_value(name)?;
                    return Ok(version_args());
                }
                "cwd" => {
                    options.cwd = PathBuf::from(take_value(name)?);
                }
                "language" => {
                    options.language = Some(take_value(name)?);
                }
                "file" => {
                    options.source_file = Some(PathBuf::from(take_value(name)?));
                }
                "function" => {
                    options.function = Some(take_value(name)?);
                }
                "protocol" => {
                    let raw = take_value(name)?;
                    let normalized = raw.trim().to_ascii_lowercase();
                    if !matches!(normalized.as_str(), "auto" | "stdio" | "json-function") {
                        return Err(format!(
                            "invalid --protocol '{raw}' (expected auto, stdio or json-function)"
                        ));
                    }
                    options.protocol = Some(normalized);
                }
                "arity" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid value for --arity: '{raw}'"))?;
                    if parsed > 64 {
                        return Err("--arity must be 64 or less".to_string());
                    }
                    options.arity = Some(parsed);
                }
                "cases" => {
                    options.cases_file = Some(PathBuf::from(take_value(name)?));
                }
                "cmd" => {
                    options.cmd = Some(take_value(name)?);
                }
                "effects" => {
                    let raw = take_value(name)?;
                    let effects: Vec<String> = raw
                        .split(',')
                        .map(str::trim)
                        .filter(|effect| !effect.is_empty())
                        .map(str::to_string)
                        .collect();
                    if effects.is_empty() {
                        return Err("--effects requires at least one effect name".to_string());
                    }
                    for effect in &effects {
                        let valid = effect
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.')
                            && effect
                                .chars()
                                .next()
                                .is_some_and(|ch| ch.is_ascii_alphabetic());
                        if !valid {
                            return Err(format!("invalid effect name '{effect}'"));
                        }
                    }
                    options.effects = Some(effects);
                }
                "iterations" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid value for --iterations: '{raw}'"))?;
                    if parsed == 0 {
                        return Err("--iterations must be greater than zero".to_string());
                    }
                    options.iterations = Some(parsed);
                }
                "runs" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid value for --runs: '{raw}'"))?;
                    if parsed == 0 || parsed > 32 {
                        return Err("--runs must be between 1 and 32".to_string());
                    }
                    options.runs = Some(parsed);
                }
                "seed" => {
                    let raw = take_value(name)?;
                    let parsed = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid value for --seed: '{raw}'"))?;
                    options.seed = Some(parsed);
                }
                other => return Err(format!("unknown flag: --{other}")),
            }
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            match arg.as_str() {
                "-h" => return Ok(help_args()),
                "-V" => return Ok(version_args()),
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        if command.is_none() {
            command = Some(arg);
        } else {
            positionals.push(arg);
        }
    }

    let command = command.unwrap_or_else(|| "help".to_string());
    let parsed = ParsedArgs {
        command,
        positionals,
        options,
    };
    validate_options(&parsed)?;
    Ok(parsed)
}

fn help_args() -> ParsedArgs {
    ParsedArgs {
        command: "help".to_string(),
        positionals: Vec::new(),
        options: Options::default(),
    }
}

fn version_args() -> ParsedArgs {
    ParsedArgs {
        command: "version".to_string(),
        positionals: Vec::new(),
        options: Options::default(),
    }
}

fn validate_options(parsed: &ParsedArgs) -> Result<(), String> {
    let opts = &parsed.options;
    let cmd = parsed.command.as_str();
    let allowed = |flag: &str, commands: &[&str]| -> Result<(), String> {
        if commands.contains(&cmd) {
            Ok(())
        } else {
            Err(format!(
                "flag --{flag} is not valid for `{cmd}` (valid for: {})",
                commands.join(", ")
            ))
        }
    };
    if opts.cases_file.is_some() {
        allowed("cases", &["record", "challenge"])?;
    }
    if opts.cmd.is_some() {
        allowed(
            "cmd",
            &[
                "bridge",
                "record",
                "shadow",
                "fuzz",
                "bench",
                "gate",
                "drift",
                "worth-it",
                "profile",
                "challenge",
                "shrink",
            ],
        )?;
    }
    let unit_commands = [
        "bridge",
        "record",
        "build",
        "diff",
        "canary",
        "mutate",
        "challenge",
        "shrink",
        "drift",
        "shadow",
        "fuzz",
        "bench",
        "confidence",
        "coverage",
        "obligations",
        "gate",
        "report",
        "package",
        "demo",
    ];
    if opts.language.is_some() {
        allowed("language", &unit_commands)?;
    }
    if opts.source_file.is_some() {
        allowed("file", &["bridge", "record", "demo"])?;
    }
    if opts.function.is_some() {
        allowed("function", &["bridge", "record", "demo"])?;
    }
    if opts.protocol.is_some() {
        allowed("protocol", &["bridge", "record", "demo"])?;
    }
    if opts.arity.is_some() {
        allowed("arity", &["bridge", "record", "demo"])?;
    }
    if opts.iterations.is_some() {
        allowed("iterations", &["bench", "fuzz", "gate", "worth-it"])?;
    }
    if opts.seed.is_some() {
        allowed("seed", &["fuzz", "gate"])?;
    }
    if opts.effects.is_some() {
        allowed("effects", &["bridge"])?;
    }
    if opts.write {
        allowed("write", &["setup", "cases"])?;
        if cmd == "cases" && !opts.minimize {
            return Err("`cases --write` requires --minimize".to_string());
        }
    }
    if opts.all {
        allowed("all", &["diff"])?;
    }
    if opts.no_edge_cases {
        allowed("no-edge-cases", &["record"])?;
    }
    if opts.keep {
        allowed("keep", &["fuzz", "challenge"])?;
    }
    if opts.shrink {
        allowed("shrink", &["fuzz", "challenge"])?;
    }
    if opts.junit.is_some() {
        allowed("junit", &["report"])?;
    }
    if opts.limit.is_some() {
        allowed("limit", &["mutate"])?;
    }
    if opts.strict {
        allowed("strict", &["mutate"])?;
    }
    if opts.budget.is_some() {
        allowed("budget", &["shrink", "fuzz", "challenge"])?;
    }
    if opts.input.is_some() {
        allowed("input", &["shrink"])?;
    }
    if cmd == "shrink" && opts.input.is_none() {
        return Err("`shrink` requires --input <text>".to_string());
    }
    if opts.stats || opts.minimize {
        allowed("stats/minimize", &["cases"])?;
    }
    if opts.check {
        allowed("check", &["obligations"])?;
    }
    if opts.target_speedup.is_some() {
        allowed("target", &["worth-it"])?;
    }
    if opts.force {
        allowed("force", &["bridge", "enable"])?;
    }
    if opts.skill {
        allowed("skill", &["setup"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bridge_flags() {
        let args = vec![
            "blood-anything".to_string(),
            "bridge".to_string(),
            "parser".to_string(),
            "--cwd".to_string(),
            "/tmp/demo".to_string(),
            "--json".to_string(),
            "--force".to_string(),
        ];
        let parsed = parse_args(args).unwrap();
        assert_eq!(parsed.command, "bridge");
        assert_eq!(parsed.positionals, vec!["parser"]);
        assert_eq!(parsed.options.cwd, PathBuf::from("/tmp/demo"));
        assert!(parsed.options.json);
        assert!(parsed.options.force);
    }

    #[test]
    fn parses_inline_values_and_lists() {
        let args = vec![
            "blood-anything".to_string(),
            "record".to_string(),
            "greet".to_string(),
            "--cmd=node original.mjs".to_string(),
            "--cases=/tmp/in.jsonl".to_string(),
        ];
        let parsed = parse_args(args).unwrap();
        assert_eq!(parsed.options.cmd.as_deref(), Some("node original.mjs"));
        assert_eq!(
            parsed.options.cases_file,
            Some(PathBuf::from("/tmp/in.jsonl"))
        );

        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "bridge".to_string(),
            "g".to_string(),
            "--effects".to_string(),
            "Fs, Console".to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed.options.effects,
            Some(vec!["Fs".to_string(), "Console".to_string()])
        );
    }

    #[test]
    fn rejects_unknown_flags_and_invalid_usage() {
        let args = vec![
            "blood-anything".to_string(),
            "doctor".to_string(),
            "--bogus".to_string(),
        ];
        assert!(parse_args(args).is_err());
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "doctor".to_string(),
                "--cases".to_string(),
                "x".to_string(),
            ])
            .is_err()
        );
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "bench".to_string(),
                "g".to_string(),
                "--iterations".to_string(),
                "0".to_string(),
            ])
            .is_err()
        );
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "record".to_string(),
                "g".to_string(),
                "--runs".to_string(),
                "0".to_string(),
            ])
            .is_err()
        );
    }

    #[test]
    fn parses_oracle_runs_flag() {
        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "record".to_string(),
            "greet".to_string(),
            "--runs".to_string(),
            "3".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.options.runs, Some(3));
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "record".to_string(),
                "greet".to_string(),
                "--runs".to_string(),
                "33".to_string(),
            ])
            .is_err()
        );
    }

    #[test]
    fn parses_new_verifier_strength_flags() {
        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "mutate".to_string(),
            "greet".to_string(),
            "--limit".to_string(),
            "4".to_string(),
            "--strict".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.options.limit, Some(4));
        assert!(parsed.options.strict);

        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "report".to_string(),
            "greet".to_string(),
            "--junit=out.xml".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.options.junit, Some(PathBuf::from("out.xml")));

        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "shrink".to_string(),
            "greet".to_string(),
            "--input".to_string(),
            "bad input".to_string(),
            "--budget".to_string(),
            "12".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.options.input.as_deref(), Some("bad input"));
        assert_eq!(parsed.options.budget, Some(12));

        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "shrink".to_string(),
                "greet".to_string(),
            ])
            .is_err()
        );
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "fuzz".to_string(),
                "greet".to_string(),
                "--limit".to_string(),
                "2".to_string(),
            ])
            .is_err()
        );
    }

    #[test]
    fn parses_function_port_flags() {
        let parsed = parse_args(vec![
            "blood-anything".to_string(),
            "bridge".to_string(),
            "adder".to_string(),
            "--language".to_string(),
            "python".to_string(),
            "--file".to_string(),
            "sample.py".to_string(),
            "--function".to_string(),
            "add".to_string(),
            "--arity".to_string(),
            "2".to_string(),
            "--protocol".to_string(),
            "json-function".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.options.language.as_deref(), Some("python"));
        assert_eq!(parsed.options.source_file, Some(PathBuf::from("sample.py")));
        assert_eq!(parsed.options.function.as_deref(), Some("add"));
        assert_eq!(parsed.options.arity, Some(2));
        assert_eq!(parsed.options.protocol.as_deref(), Some("json-function"));
        assert!(
            parse_args(vec![
                "blood-anything".to_string(),
                "bridge".to_string(),
                "x".to_string(),
                "--protocol".to_string(),
                "bogus".to_string(),
            ])
            .is_err()
        );
    }
}
