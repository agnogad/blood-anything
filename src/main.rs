mod analyze;
mod audit;
mod blood;
mod cases;
mod cli;
mod cutover;
mod diagnostics;
mod extras;
mod fs_util;
mod harness;
mod json;
mod lang;
mod mcp;
mod mutate;
mod process;
mod profile;
mod protocol;
mod provenance;
mod scorecard;
mod sha256;
mod shrink;
mod workflow;

use analyze::{analyze_repo, format_analysis_human, format_analysis_json};
use cli::{HELP_TEXT, VERSION, parse_args};
use extras::{
    cmd_cases, cmd_confidence, cmd_drift, cmd_log, cmd_obligations, cmd_profile, cmd_selftest,
    cmd_verifier, cmd_worth_it,
};
use std::env;
use std::path::Path;
use std::process::ExitCode;
use workflow::{
    cmd_bench, cmd_bridge, cmd_build, cmd_canary, cmd_challenge, cmd_clean, cmd_demo, cmd_diff,
    cmd_doctor, cmd_fuzz, cmd_gate, cmd_map, cmd_mutate, cmd_package, cmd_record, cmd_report,
    cmd_setup, cmd_shadow, cmd_shrink,
};

fn require_unit<'a>(positionals: &'a [String], cmd: &str) -> Result<&'a str, String> {
    positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| format!("usage: blood-anything {cmd} <unit>"))
}

fn run() -> Result<bool, String> {
    let args = parse_args(env::args().collect())?;
    let opts = &args.options;
    match args.command.as_str() {
        "help" => {
            print!("{HELP_TEXT}");
            Ok(true)
        }
        "version" => {
            println!("blood-anything {VERSION}");
            Ok(true)
        }
        "languages" => {
            if opts.json {
                println!("{}", lang::list_json());
            } else {
                print!("{}", lang::list_human());
            }
            Ok(true)
        }
        "doctor" => {
            println!("{}", cmd_doctor(opts));
            Ok(true)
        }
        "verifier" => {
            println!("{}", cmd_verifier(opts));
            Ok(true)
        }
        "analyze" => {
            let target = args.positionals.first().map_or(".", String::as_str);
            let report = analyze_repo(Path::new(target))?;
            if opts.json {
                println!("{}", format_analysis_json(&report));
            } else {
                print!("{}", format_analysis_human(&report));
            }
            Ok(true)
        }
        "worth-it" => {
            let target = args.positionals.first().map_or(".", String::as_str);
            print!("{}", cmd_worth_it(opts, target)?);
            Ok(true)
        }
        "profile" => {
            let target = args.positionals.first().map_or(".", String::as_str);
            print!("{}", cmd_profile(opts, target)?);
            Ok(true)
        }
        "cases" => {
            let unit = require_unit(&args.positionals, "cases")?;
            print!("{}", cmd_cases(opts, unit)?);
            Ok(true)
        }
        "drift" => {
            let unit = require_unit(&args.positionals, "drift")?;
            let (passed, text) = cmd_drift(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "confidence" | "coverage" => {
            let unit = require_unit(&args.positionals, "confidence")?;
            print!("{}", cmd_confidence(opts, unit)?);
            Ok(true)
        }
        "obligations" => {
            let (passed, text) = cmd_obligations(opts)?;
            println!("{text}");
            Ok(passed)
        }
        "log" => {
            println!("{}", cmd_log(opts)?);
            Ok(true)
        }
        "selftest" => {
            let (passed, text) = cmd_selftest(opts)?;
            print!("{text}");
            Ok(passed)
        }
        "bridge" => {
            let unit = require_unit(&args.positionals, "bridge")?;
            println!("{}", cmd_bridge(opts, unit)?);
            Ok(true)
        }
        "record" => {
            let unit = require_unit(&args.positionals, "record")?;
            println!("{}", cmd_record(opts, unit)?);
            Ok(true)
        }
        "build" => {
            let unit = require_unit(&args.positionals, "build")?;
            println!("{}", cmd_build(opts, unit)?);
            Ok(true)
        }
        "diff" => {
            let unit = require_unit(&args.positionals, "diff")?;
            let (passed, text) = cmd_diff(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "canary" => {
            let unit = require_unit(&args.positionals, "canary")?;
            let (passed, text) = cmd_canary(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "mutate" => {
            let unit = require_unit(&args.positionals, "mutate")?;
            let (passed, text) = cmd_mutate(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "challenge" => {
            let unit = require_unit(&args.positionals, "challenge")?;
            let mut local = opts.clone();
            if local.cases_file.is_none() {
                local.cases_file = args.positionals.get(1).map(std::path::PathBuf::from);
            }
            let (passed, text) = cmd_challenge(&local, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "shrink" => {
            let unit = require_unit(&args.positionals, "shrink")?;
            let (passed, text) = cmd_shrink(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "bench" => {
            let unit = require_unit(&args.positionals, "bench")?;
            println!("{}", cmd_bench(opts, unit)?);
            Ok(true)
        }
        "fuzz" => {
            let unit = require_unit(&args.positionals, "fuzz")?;
            let (passed, text) = cmd_fuzz(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "shadow" => {
            let unit = require_unit(&args.positionals, "shadow")?;
            let (passed, text) = cmd_shadow(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "gate" => {
            let unit = require_unit(&args.positionals, "gate")?;
            let (passed, text) = cmd_gate(opts, unit)?;
            println!("{text}");
            Ok(passed)
        }
        "package" => {
            let unit = require_unit(&args.positionals, "package")?;
            println!("{}", cmd_package(opts, unit)?);
            Ok(true)
        }
        "report" => {
            let unit = require_unit(&args.positionals, "report")?;
            println!("{}", cmd_report(opts, unit)?);
            Ok(true)
        }
        "map" => {
            println!("{}", cmd_map(opts)?);
            Ok(true)
        }
        "next" => {
            print!(
                "{}",
                scorecard::cmd_next(opts, args.positionals.first().map(String::as_str))?
            );
            Ok(true)
        }
        "enable" => {
            let unit = require_unit(&args.positionals, "enable")?;
            print!("{}", cutover::cmd_enable(opts, unit)?);
            Ok(true)
        }
        "disable" => {
            let unit = require_unit(&args.positionals, "disable")?;
            println!("{}", cutover::cmd_disable(opts, unit)?);
            Ok(true)
        }
        "rules" => {
            print!("{}", scorecard::cmd_rules(opts, &args.positionals)?);
            Ok(true)
        }
        "setup" => {
            println!("{}", cmd_setup(opts)?);
            Ok(true)
        }
        "clean" => {
            println!("{}", cmd_clean(opts)?);
            Ok(true)
        }
        "demo" => {
            println!("{}", cmd_demo(opts)?);
            Ok(true)
        }
        "mcp" => {
            mcp::run_mcp_stdio()?;
            Ok(true)
        }
        other => Err(format!(
            "unknown command '{other}'. Run `blood-anything help` for usage."
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
