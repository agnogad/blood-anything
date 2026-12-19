mod analyze;
mod cli;
mod fs_util;
mod mcp;
mod workflow;

use analyze::{analyze_repo, format_analysis_human, format_analysis_json};
use cli::{HELP_TEXT, VERSION, parse_args};
use std::env;
use std::path::Path;
use std::process::ExitCode;
use workflow::{
    RULES_TEXT, cmd_bridge, cmd_build, cmd_clean, cmd_demo, cmd_diff, cmd_doctor, cmd_gate,
    cmd_map, cmd_package, cmd_record, cmd_report, cmd_setup, cmd_shadow,
};

fn require_unit<'a>(positionals: &'a [String], cmd: &str) -> Result<&'a str, String> {
    positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| format!("usage: blood-anything {cmd} <unit>"))
}

fn run() -> Result<bool, String> {
    let args = parse_args(env::args().collect())?;
    match args.command.as_str() {
        "help" => {
            print!("{HELP_TEXT}");
            Ok(true)
        }
        "version" => {
            println!("blood-anything {VERSION} (demo)");
            Ok(true)
        }
        "doctor" => {
            println!("{}", cmd_doctor(args.json));
            Ok(true)
        }
        "analyze" => {
            let target = args.positionals.first().map_or(".", String::as_str);
            let report = analyze_repo(Path::new(target))?;
            if args.json {
                println!("{}", format_analysis_json(&report));
            } else {
                print!("{}", format_analysis_human(&report));
            }
            Ok(true)
        }
        "bridge" => {
            let unit = require_unit(&args.positionals, "bridge")?;
            println!("{}", cmd_bridge(&args.cwd, unit, args.force, args.json)?);
            Ok(true)
        }
        "record" => {
            let unit = require_unit(&args.positionals, "record")?;
            println!(
                "{}",
                cmd_record(&args.cwd, unit, args.cases_file.as_deref(), args.json)?
            );
            Ok(true)
        }
        "build" => {
            let unit = require_unit(&args.positionals, "build")?;
            println!("{}", cmd_build(&args.cwd, unit, args.json)?);
            Ok(true)
        }
        "diff" => {
            let unit = require_unit(&args.positionals, "diff")?;
            println!("{}", cmd_diff(&args.cwd, unit, args.json)?);
            Ok(true)
        }
        "bench" => {
            let unit = require_unit(&args.positionals, "bench")?;
            println!("[DEMO] bench '{unit}': skipped — Blood compiler/runtime not released yet.");
            Ok(true)
        }
        "fuzz" => {
            let unit = require_unit(&args.positionals, "fuzz")?;
            println!("[DEMO] fuzz '{unit}': skipped — Blood compiler/runtime not released yet.");
            Ok(true)
        }
        "shadow" => {
            let unit = require_unit(&args.positionals, "shadow")?;
            println!("{}", cmd_shadow(&args.cwd, unit)?);
            Ok(true)
        }
        "gate" => {
            let unit = require_unit(&args.positionals, "gate")?;
            let (passed, text) = cmd_gate(&args.cwd, unit, args.json)?;
            println!("{text}");
            Ok(passed)
        }
        "package" => {
            let unit = require_unit(&args.positionals, "package")?;
            println!("{}", cmd_package(&args.cwd, unit)?);
            Ok(true)
        }
        "report" => {
            let unit = require_unit(&args.positionals, "report")?;
            println!("{}", cmd_report(&args.cwd, unit)?);
            Ok(true)
        }
        "map" => {
            println!("{}", cmd_map(&args.cwd, args.json)?);
            Ok(true)
        }
        "rules" => {
            print!("{RULES_TEXT}");
            Ok(true)
        }
        "setup" => {
            println!("{}", cmd_setup());
            Ok(true)
        }
        "clean" => {
            println!("{}", cmd_clean(&args.cwd)?);
            Ok(true)
        }
        "demo" => {
            println!("{}", cmd_demo(&args.cwd)?);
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
