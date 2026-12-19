use std::path::PathBuf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HELP_TEXT: &str = "\
blood-anything [DEMO] — Rewrite TS/JS, Python, C, Go, Ruby, Java, Kotlin, PHP, C#,
Rust or PowerShell apps in Blood lang, one verified piece at a time.

NOTE: Blood lang is not generally released yet. Until a stable `blood`/`bloodc`
compiler ships, commands run in honest DEMO mode with real repo analysis,
Blood algebraic-effect scaffolding, and simulated replay/gate checks.

Usage: blood-anything <COMMAND> [OPTIONS]

Commands:
  analyze  1. Map a repository and write a ranked, ordered Blood migration plan
  bridge   2. Scaffold a Blood unit with effect signatures (`needs`/`fails`)
  record   3a. Record baseline cases into cases/cases.jsonl
  build    3b. Build the Blood unit (demo syntax check + simulated artifact)
  diff     3c. Replay recorded cases against the Blood unit (demo replay)
  bench    3d. Benchmark summary (demo placeholder until bloodc ships)
  fuzz     3e. Extra-seed fuzz summary (demo placeholder until bloodc ships)
  shadow   4. Generate a side-by-side shadow wrapper template
  gate     5. Check the definition of done for a Blood port unit
  package  6. Lay out installable package metadata (never publishes)
  report   Write a unit's demo REPORT.md
  map      Show every scaffolded unit under blood/
  doctor   Check Blood compiler status and local runtimes
  rules    Show Blood port rules (algebraic effects, zero unsafe, linear types)
  setup    Print MCP / coding-agent setup snippet
  clean    Remove simulated target artifacts under blood/
  demo     Run the full end-to-end demo loop in ./blood-demo (or --cwd <dir>)
  mcp      Serve core steps as MCP tools over stdio
  help     Print this message

Options:
  --json         Emit machine-readable JSON
  --cwd <dir>    Target workspace directory (default: .)
  --force        Overwrite existing scaffolded files
  -h, --help     Print help
  -V, --version  Print version

Loop per unit: analyze -> bridge -> record -> port src/port.blood -> build -> diff -> shadow -> gate
";

#[derive(Debug, Clone)]
pub struct ParsedArgs {
    pub command: String,
    pub positionals: Vec<String>,
    pub json: bool,
    pub force: bool,
    pub cwd: PathBuf,
    pub cases_file: Option<PathBuf>,
}

pub fn parse_args(args: Vec<String>) -> Result<ParsedArgs, String> {
    let mut iter = args.into_iter().skip(1);
    let Some(first) = iter.next() else {
        return Ok(ParsedArgs {
            command: "help".to_string(),
            positionals: Vec::new(),
            json: false,
            force: false,
            cwd: PathBuf::from("."),
            cases_file: None,
        });
    };

    if first == "-h" || first == "--help" {
        return Ok(ParsedArgs {
            command: "help".to_string(),
            positionals: Vec::new(),
            json: false,
            force: false,
            cwd: PathBuf::from("."),
            cases_file: None,
        });
    }
    if first == "-V" || first == "--version" {
        return Ok(ParsedArgs {
            command: "version".to_string(),
            positionals: Vec::new(),
            json: false,
            force: false,
            cwd: PathBuf::from("."),
            cases_file: None,
        });
    }

    let mut positionals = Vec::new();
    let mut json = false;
    let mut force = false;
    let mut cwd = PathBuf::from(".");
    let mut cases_file = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--force" => force = true,
            "-h" | "--help" => {
                return Ok(ParsedArgs {
                    command: "help".to_string(),
                    positionals: Vec::new(),
                    json: false,
                    force: false,
                    cwd: PathBuf::from("."),
                    cases_file: None,
                });
            }
            "-V" | "--version" => {
                return Ok(ParsedArgs {
                    command: "version".to_string(),
                    positionals: Vec::new(),
                    json: false,
                    force: false,
                    cwd: PathBuf::from("."),
                    cases_file: None,
                });
            }
            "--cwd" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --cwd".to_string())?;
                cwd = PathBuf::from(value);
            }
            "--cases" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --cases".to_string())?;
                cases_file = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            other => positionals.push(other.to_string()),
        }
    }

    Ok(ParsedArgs {
        command: first,
        positionals,
        json,
        force,
        cwd,
        cases_file,
    })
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
        assert_eq!(parsed.cwd, PathBuf::from("/tmp/demo"));
        assert!(parsed.json);
        assert!(parsed.force);
    }

    #[test]
    fn rejects_unknown_flag() {
        let args = vec![
            "blood-anything".to_string(),
            "doctor".to_string(),
            "--bogus".to_string(),
        ];
        assert!(parse_args(args).is_err());
    }
}
