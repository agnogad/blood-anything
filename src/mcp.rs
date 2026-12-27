use crate::analyze::{analyze_repo, format_analysis_json};
use crate::cli::{Options, VERSION};
use crate::extras::{
    cmd_cases, cmd_confidence, cmd_drift, cmd_log, cmd_obligations, cmd_profile, cmd_selftest,
    cmd_verifier, cmd_worth_it,
};
use crate::json::{self, Json};
use crate::workflow::{
    cmd_bench, cmd_bridge, cmd_build, cmd_canary, cmd_challenge, cmd_diff, cmd_doctor, cmd_fuzz,
    cmd_gate, cmd_map, cmd_mutate, cmd_record, cmd_report, cmd_shadow, cmd_shrink,
};
use std::io::{self, BufRead, Write};
use std::path::Path;

fn id_for_response(value: &Json) -> Option<Json> {
    value.get("id").cloned()
}

fn error_response(id: Json, code: i64, message: &str) -> String {
    Json::object(vec![
        ("jsonrpc", Json::string("2.0")),
        ("id", id),
        (
            "error",
            Json::object(vec![
                ("code", Json::Int(code)),
                ("message", Json::string(message)),
            ]),
        ),
    ])
    .to_compact_string()
}

fn result_response(id: Json, result: Json) -> String {
    Json::object(vec![
        ("jsonrpc", Json::string("2.0")),
        ("id", id),
        ("result", result),
    ])
    .to_compact_string()
}

fn text_result(text: &str, is_error: bool) -> Json {
    let mut entries = vec![(
        "content",
        Json::Array(vec![Json::object(vec![
            ("type", Json::string("text")),
            ("text", Json::string(text)),
        ])]),
    )];
    if is_error {
        entries.push(("isError", Json::Bool(true)));
    }
    Json::object(entries)
}

fn schema(properties: Vec<(&str, &str)>, required: Vec<&str>) -> Json {
    let props = Json::Object(
        properties
            .into_iter()
            .map(|(name, kind)| {
                (
                    name.to_string(),
                    Json::object(vec![("type", Json::string(kind))]),
                )
            })
            .collect(),
    );
    let mut entries = vec![("type", Json::string("object")), ("properties", props)];
    if !required.is_empty() {
        entries.push((
            "required",
            Json::Array(required.into_iter().map(Json::string).collect()),
        ));
    }
    Json::object(entries)
}

fn string_prop(properties: Vec<(&str, &str)>, required: Vec<&str>) -> Json {
    schema(properties, required)
}

fn tools_list() -> Json {
    let tools = vec![
        Json::object(vec![
            ("name", Json::string("blood_languages")),
            (
                "description",
                Json::string(
                    "List supported source languages, extensions, primary runtimes, native json-function harness status and bridging notes.",
                ),
            ),
            ("inputSchema", schema(Vec::new(), Vec::new())),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_doctor")),
            (
                "description",
                Json::string("Check Blood compiler, Clang and local runtime status."),
            ),
            ("inputSchema", schema(Vec::new(), Vec::new())),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_analyze")),
            (
                "description",
                Json::string("Analyze a repository and return a ranked Blood migration plan."),
            ),
            (
                "inputSchema",
                string_prop(vec![("path", "string")], Vec::new()),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_bridge")),
            (
                "description",
                Json::string(
                    "Scaffold a Blood unit package under blood/<unit> (package.blood, src/port.blood, cases/, manifest).",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("effects", "array"),
                        ("language", "string"),
                        ("file", "string"),
                        ("function", "string"),
                        ("protocol", "string"),
                        ("arity", "integer"),
                        ("force", "boolean"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_record")),
            (
                "description",
                Json::string(
                    "Record baseline cases for a unit: with --cmd it captures outputs and adds deterministic edge cases even without a cases file. The oracle is re-run (default 2 times) and unstable outputs are rejected.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cases", "string"),
                        ("cmd", "string"),
                        ("cwd", "string"),
                        ("language", "string"),
                        ("file", "string"),
                        ("function", "string"),
                        ("protocol", "string"),
                        ("arity", "integer"),
                        ("no_edge_cases", "boolean"),
                        ("runs", "integer"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_build")),
            (
                "description",
                Json::string("Compile a Blood unit with the real blood compiler."),
            ),
            (
                "inputSchema",
                string_prop(vec![("unit", "string"), ("cwd", "string")], vec!["unit"]),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_diff")),
            (
                "description",
                Json::string("Replay recorded cases against the compiled Blood port."),
            ),
            (
                "inputSchema",
                schema(
                    vec![("unit", "string"), ("cwd", "string"), ("all", "boolean")],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_gate")),
            (
                "description",
                Json::string(
                    "Run definition-of-done checks: manifest, safe source, recording integrity, anti-hardcoding literals, blood check/build/test, replay and held-out differential checks.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("iterations", "integer"),
                        ("seed", "integer"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_report")),
            (
                "description",
                Json::string("Run the gate and write REPORT.md for a unit."),
            ),
            (
                "inputSchema",
                schema(
                    vec![("unit", "string"), ("cwd", "string"), ("junit", "string")],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_map")),
            (
                "description",
                Json::string("List scaffolded units under blood/ with their status."),
            ),
            (
                "inputSchema",
                string_prop(vec![("cwd", "string")], Vec::new()),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_shadow")),
            (
                "description",
                Json::string(
                    "Compare the original command and the port side by side on recorded cases.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![("unit", "string"), ("cwd", "string"), ("cmd", "string")],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_fuzz")),
            (
                "description",
                Json::string(
                    "Differential-fuzz the port against the original command with deterministic fresh inputs.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("iterations", "integer"),
                        ("seed", "integer"),
                        ("keep", "boolean"),
                        ("shrink", "boolean"),
                        ("budget", "integer"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_bench")),
            (
                "description",
                Json::string(
                    "Benchmark recorded cases against the compiled port after checking parity, interleaved with the original command when available (median/p95).",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("iterations", "integer"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_worth_it")),
            (
                "description",
                Json::string(
                    "Profile a workload and estimate whether porting to Blood is worth a closer look.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("path", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("iterations", "integer"),
                    ],
                    vec!["cmd"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_cases")),
            (
                "description",
                Json::string("Inspect recorded cases for a unit (stats and duplicate detection)."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("stats", "boolean"),
                        ("minimize", "boolean"),
                        ("write", "boolean"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_drift")),
            (
                "description",
                Json::string(
                    "Re-run the original command on every recorded case and flag any output drift.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![("unit", "string"), ("cwd", "string"), ("cmd", "string")],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_confidence")),
            (
                "description",
                Json::string(
                    "Report verification evidence and explicitly list what the recording did not cover.",
                ),
            ),
            (
                "inputSchema",
                schema(vec![("unit", "string"), ("cwd", "string")], vec!["unit"]),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_obligations")),
            (
                "description",
                Json::string("List every scaffolded unit and remaining blockers before cutover."),
            ),
            (
                "inputSchema",
                schema(vec![("cwd", "string"), ("check", "boolean")], Vec::new()),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_log")),
            (
                "description",
                Json::string("Read the append-only audit trail in blood/audit.jsonl."),
            ),
            ("inputSchema", schema(vec![("cwd", "string")], Vec::new())),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_profile")),
            (
                "description",
                Json::string(
                    "Profile a Node.js or Python workload with the runtime's profiler and show hot functions and the Amdahl ceiling.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![("path", "string"), ("cwd", "string"), ("cmd", "string")],
                    vec!["cmd"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_canary")),
            (
                "description",
                Json::string(
                    "Calibrate replay: real recorded answers must be accepted and altered expectations rejected.",
                ),
            ),
            (
                "inputSchema",
                schema(vec![("unit", "string"), ("cwd", "string")], vec!["unit"]),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_mutate")),
            (
                "description",
                Json::string(
                    "Mutation-test the port: compile operator mutants with the real Blood compiler and replay recorded cases.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("limit", "integer"),
                        ("strict", "boolean"),
                    ],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_challenge")),
            (
                "description",
                Json::string(
                    "Run an extra cases file against the original and port without rebasing the recording; --keep appends mismatches as regressions.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cases", "string"),
                        ("cmd", "string"),
                        ("keep", "boolean"),
                        ("shrink", "boolean"),
                        ("budget", "integer"),
                    ],
                    vec!["unit", "cases"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_shrink")),
            (
                "description",
                Json::string(
                    "Minimize a failing stdin input into a smaller counterexample using bounded delta debugging.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("unit", "string"),
                        ("cwd", "string"),
                        ("cmd", "string"),
                        ("input", "string"),
                        ("budget", "integer"),
                    ],
                    vec!["unit", "input"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_verifier")),
            (
                "description",
                Json::string(
                    "Show tool, executable, Blood compiler, and local runtime fingerprints used in gate receipts.",
                ),
            ),
            ("inputSchema", schema(vec![("cwd", "string")], Vec::new())),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_selftest")),
            (
                "description",
                Json::string(
                    "Plant broken ports and recordings in a scratch directory and prove the checks catch them.",
                ),
            ),
            ("inputSchema", schema(vec![("cwd", "string")], Vec::new())),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_next")),
            (
                "description",
                Json::string(
                    "Return the single exact next command to advance a unit (or workspace) toward verified cutover.",
                ),
            ),
            (
                "inputSchema",
                schema(vec![("unit", "string"), ("cwd", "string")], Vec::new()),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_enable")),
            (
                "description",
                Json::string(
                    "Generate a drop-in shadow/fallback bridge and switch callers over to the gate-certified Blood port.",
                ),
            ),
            (
                "inputSchema",
                schema(
                    vec![("unit", "string"), ("cwd", "string"), ("force", "boolean")],
                    vec!["unit"],
                ),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_disable")),
            (
                "description",
                Json::string(
                    "Disable a Blood port cutover and restore the original source file verbatim.",
                ),
            ),
            (
                "inputSchema",
                schema(vec![("unit", "string"), ("cwd", "string")], vec!["unit"]),
            ),
        ]),
        Json::object(vec![
            ("name", Json::string("blood_rules")),
            (
                "description",
                Json::string(
                    "Read built-in and project migration rules (blood/RULES.md), or persist a new learned rule with `add`.",
                ),
            ),
            (
                "inputSchema",
                schema(vec![("cwd", "string"), ("add", "string")], Vec::new()),
            ),
        ]),
    ];
    Json::object(vec![("tools", Json::Array(tools))])
}

struct ToolArgs<'a> {
    value: &'a Json,
}

impl<'a> ToolArgs<'a> {
    fn new(value: &'a Json) -> Self {
        Self { value }
    }

    fn str(&self, key: &str) -> Option<&'a str> {
        self.value.get_str(key)
    }

    fn usize(&self, key: &str) -> Option<usize> {
        let raw = self.value.get_i64(key)?;
        usize::try_from(raw).ok()
    }

    fn u64(&self, key: &str) -> Option<u64> {
        let raw = self.value.get_i64(key)?;
        u64::try_from(raw).ok()
    }

    fn bool(&self, key: &str) -> Option<bool> {
        self.value.get_bool(key)
    }

    fn strings(&self, key: &str) -> Option<Vec<String>> {
        let items = self.value.get(key)?.as_array()?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(item.as_str()?.to_string());
        }
        Some(out)
    }

    fn options(&self) -> Options {
        Options {
            json: true,
            cwd: std::path::PathBuf::from(self.str("cwd").unwrap_or(".")),
            ..Options::default()
        }
    }

    fn apply_source_options(&self, opts: &mut Options) {
        opts.language = self.str("language").map(str::to_string);
        opts.source_file = self.str("file").map(std::path::PathBuf::from);
        opts.function = self.str("function").map(str::to_string);
        opts.protocol = self.str("protocol").map(str::to_string);
        opts.arity = self.usize("arity");
    }
}

fn require_unit<'a>(args: &'a ToolArgs<'a>) -> Result<&'a str, Json> {
    args.str("unit")
        .filter(|unit| !unit.trim().is_empty())
        .ok_or_else(|| text_result("missing required argument \"unit\"", true))
}

fn run_tool(name: &str, args: &ToolArgs<'_>) -> Result<Json, Json> {
    match name {
        "blood_languages" => Ok(text_result(&crate::lang::list_json(), false)),
        "blood_doctor" => {
            let opts = Options {
                json: true,
                ..Options::default()
            };
            Ok(text_result(&cmd_doctor(&opts), false))
        }
        "blood_verifier" => {
            let opts = args.options();
            Ok(text_result(&cmd_verifier(&opts), false))
        }
        "blood_analyze" => {
            let path = args.str("path").unwrap_or(".");
            match analyze_repo(Path::new(path)) {
                Ok(report) => Ok(text_result(&format_analysis_json(&report), false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_bridge" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.force = args.bool("force").unwrap_or(false);
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.effects = args.strings("effects");
            args.apply_source_options(&mut opts);
            match cmd_bridge(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_record" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cases_file = args.str("cases").map(std::path::PathBuf::from);
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.no_edge_cases = args.bool("no_edge_cases").unwrap_or(false);
            opts.runs = args.usize("runs");
            args.apply_source_options(&mut opts);
            match cmd_record(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_build" => {
            let unit = require_unit(args)?;
            let opts = args.options();
            match cmd_build(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_diff" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.all = args.bool("all").unwrap_or(false);
            match cmd_diff(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_gate" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.iterations = args.usize("iterations");
            opts.seed = args.u64("seed");
            match cmd_gate(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_report" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.junit = args.str("junit").map(std::path::PathBuf::from);
            match cmd_report(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_map" => {
            let opts = args.options();
            match cmd_map(&opts) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_shadow" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            match cmd_shadow(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_fuzz" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.iterations = args.usize("iterations");
            opts.seed = args.u64("seed");
            opts.keep = args.bool("keep").unwrap_or(false);
            opts.shrink = args.bool("shrink").unwrap_or(false);
            opts.budget = args.usize("budget");
            match cmd_fuzz(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_bench" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.iterations = args.usize("iterations");
            match cmd_bench(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_worth_it" => {
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.iterations = args.usize("iterations");
            let path = args.str("path").unwrap_or(".");
            match cmd_worth_it(&opts, path) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_cases" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.stats = args.bool("stats").unwrap_or(false);
            opts.minimize = args.bool("minimize").unwrap_or(false);
            opts.write = args.bool("write").unwrap_or(false);
            match cmd_cases(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_drift" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            match cmd_drift(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_confidence" => {
            let unit = require_unit(args)?;
            let opts = args.options();
            match cmd_confidence(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_obligations" => {
            let mut opts = args.options();
            opts.check = args.bool("check").unwrap_or(false);
            match cmd_obligations(&opts) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_log" => {
            let opts = args.options();
            match cmd_log(&opts) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_profile" => {
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            let path = args.str("path").unwrap_or(".");
            match cmd_profile(&opts, path) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_canary" => {
            let unit = require_unit(args)?;
            let opts = args.options();
            match cmd_canary(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_mutate" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.limit = args.usize("limit");
            opts.strict = args.bool("strict").unwrap_or(false);
            match cmd_mutate(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_challenge" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.cases_file = args.str("cases").map(std::path::PathBuf::from);
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.keep = args.bool("keep").unwrap_or(false);
            opts.shrink = args.bool("shrink").unwrap_or(false);
            opts.budget = args.usize("budget");
            match cmd_challenge(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_shrink" => {
            let unit = require_unit(args)?;
            let Some(input) = args.str("input") else {
                return Ok(text_result("missing required argument \"input\"", true));
            };
            let mut opts = args.options();
            opts.cmd = args.str("cmd").map(str::to_string);
            opts.input = Some(input.to_string());
            opts.budget = args.usize("budget");
            match cmd_shrink(&opts, unit) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_selftest" => {
            let opts = args.options();
            match cmd_selftest(&opts) {
                Ok((passed, out)) => Ok(text_result(&out, !passed)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_next" => {
            let opts = args.options();
            match crate::scorecard::cmd_next(&opts, args.str("unit")) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_enable" => {
            let unit = require_unit(args)?;
            let mut opts = args.options();
            opts.force = args.bool("force").unwrap_or(false);
            match crate::cutover::cmd_enable(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_disable" => {
            let unit = require_unit(args)?;
            let opts = args.options();
            match crate::cutover::cmd_disable(&opts, unit) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        "blood_rules" => {
            let opts = args.options();
            let pos = match args.str("add") {
                Some(rule) => vec!["add".to_string(), rule.to_string()],
                None => Vec::new(),
            };
            match crate::scorecard::cmd_rules(&opts, &pos) {
                Ok(out) => Ok(text_result(&out, false)),
                Err(err) => Ok(text_result(
                    &Json::object(vec![("error", Json::string(err))]).to_compact_string(),
                    true,
                )),
            }
        }
        other => Err(text_result(&format!("unknown tool: {other}"), true)),
    }
}

pub fn handle_request(line: &str) -> String {
    let value = match json::parse(line) {
        Ok(value) => value,
        Err(err) => return error_response(Json::Null, -32700, &format!("Parse error: {err}")),
    };
    if value.as_object().is_none() {
        return error_response(Json::Null, -32600, "Invalid Request");
    }
    let Some(method) = value.get_str("method") else {
        return error_response(Json::Null, -32600, "Invalid Request: missing method");
    };
    let id = id_for_response(&value);
    let params = value.get("params").cloned().unwrap_or(Json::Null);

    // Notifications have no id and must not produce a response.
    if method.starts_with("notifications/") && id.is_none() {
        return String::new();
    }
    let response_id = id.unwrap_or(Json::Null);

    match method {
        "initialize" => {
            let protocol = params.get_str("protocolVersion").unwrap_or("2024-11-05");
            result_response(
                response_id,
                Json::object(vec![
                    ("protocolVersion", Json::string(protocol)),
                    (
                        "capabilities",
                        Json::object(vec![("tools", Json::object(Vec::new()))]),
                    ),
                    (
                        "serverInfo",
                        Json::object(vec![
                            ("name", Json::string("blood-anything")),
                            ("version", Json::string(VERSION)),
                        ]),
                    ),
                ]),
            )
        }
        "notifications/initialized" | "initialized" => String::new(),
        "ping" => result_response(response_id, Json::object(Vec::new())),
        "tools/list" => result_response(response_id, tools_list()),
        "tools/call" => {
            let Some(name) = params.get_str("name") else {
                return error_response(response_id, -32602, "tools/call requires params.name");
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Json::Object(Vec::new()));
            if arguments.as_object().is_none() {
                return error_response(
                    response_id,
                    -32602,
                    "tools/call params.arguments must be an object",
                );
            }
            match run_tool(name, &ToolArgs::new(&arguments)) {
                Ok(result) => result_response(response_id, result),
                Err(tool_error) => {
                    // Unknown tools are protocol errors; runtime tool failures
                    // are returned as text_result(..., true).
                    let message = tool_error
                        .get("content")
                        .and_then(Json::as_array)
                        .and_then(|items| items.first())
                        .and_then(|item| item.get_str("text"))
                        .unwrap_or("tool failed");
                    if let Some(rest) = message.strip_prefix("unknown tool:") {
                        error_response(response_id, -32602, &format!("Unknown tool:{}", rest))
                    } else {
                        result_response(response_id, tool_error)
                    }
                }
            }
        }
        other => error_response(response_id, -32601, &format!("Method not found: {other}")),
    }
}

const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;

enum LineRead {
    Line(String),
    Eof,
    TooLarge(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> Result<LineRead, String> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| format!("stdin read error: {err}"))?;
        if available.is_empty() {
            if buf.is_empty() && !exceeded {
                return Ok(LineRead::Eof);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !exceeded && buf.len() + pos <= limit {
                buf.extend_from_slice(&available[..pos]);
            } else {
                exceeded = true;
            }
            reader.consume(pos + 1);
            break;
        }
        if !exceeded && buf.len() + available.len() <= limit {
            buf.extend_from_slice(available);
        } else {
            exceeded = true;
        }
        let len = available.len();
        reader.consume(len);
    }
    if exceeded {
        return Ok(LineRead::TooLarge(format!(
            "request exceeds {limit} byte limit"
        )));
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(LineRead::Line)
        .map_err(|err| format!("stdin UTF-8 error: {err}"))
}

pub fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    loop {
        let line = match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES)? {
            LineRead::Line(line) => line,
            LineRead::Eof => break,
            LineRead::TooLarge(msg) => {
                let reply = error_response(Json::Null, -32600, &msg);
                writeln!(stdout, "{reply}").map_err(|e| format!("stdout write error: {e}"))?;
                stdout
                    .flush()
                    .map_err(|e| format!("stdout flush error: {e}"))?;
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = handle_request(&line);
        if reply.is_empty() {
            continue;
        }
        writeln!(stdout, "{reply}").map_err(|err| format!("stdout write error: {err}"))?;
        stdout
            .flush()
            .map_err(|err| format!("stdout flush error: {err}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_util::write_file_atomic;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn responds_to_initialize_and_tools_list() {
        let init = handle_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
        let parsed = json::parse(&init).unwrap();
        assert_eq!(
            parsed
                .get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get_str("name")),
            Some("blood-anything")
        );
        assert_eq!(parsed.get("id"), Some(&Json::Int(1)));

        let list = handle_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let parsed = json::parse(&list).unwrap();
        let tools = parsed
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Json::as_array)
            .unwrap();
        assert!(
            tools
                .iter()
                .any(|tool| tool.get_str("name") == Some("blood_doctor"))
        );
        assert!(
            tools
                .iter()
                .any(|tool| tool.get_str("name") == Some("blood_gate"))
        );
        assert!(
            tools
                .iter()
                .any(|tool| tool.get_str("name") == Some("blood_profile"))
        );
        for expected in [
            "blood_selftest",
            "blood_canary",
            "blood_mutate",
            "blood_challenge",
            "blood_shrink",
            "blood_verifier",
            "blood_next",
            "blood_enable",
            "blood_disable",
            "blood_rules",
        ] {
            assert!(
                tools
                    .iter()
                    .any(|tool| tool.get_str("name") == Some(expected)),
                "missing MCP tool {expected}"
            );
        }
    }

    #[test]
    fn handles_notifications_without_response_and_reports_errors() {
        assert!(
            handle_request(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_empty()
        );
        let parse_err = handle_request("{not json");
        let parsed = json::parse(&parse_err).unwrap();
        assert_eq!(
            parsed.get("error").and_then(|e| e.get_i64("code")),
            Some(-32700)
        );
        let unknown = handle_request(r#"{"jsonrpc":"2.0","id":"x","method":"bogus"}"#);
        let parsed = json::parse(&unknown).unwrap();
        assert_eq!(
            parsed.get("error").and_then(|e| e.get_i64("code")),
            Some(-32601)
        );
        assert_eq!(parsed.get("id"), Some(&Json::string("x")));
    }

    #[test]
    fn calls_doctor_and_analyze_tools() {
        let doctor = handle_request(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"blood_doctor","arguments":{}}}"#,
        );
        let parsed = json::parse(&doctor).unwrap();
        assert!(
            parsed
                .get("result")
                .and_then(|r| r.get("content"))
                .is_some()
        );

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-mcp-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        write_file_atomic(&dir.join("a.py"), "print('hi')\n").unwrap();
        let request = Json::object(vec![
            ("jsonrpc", Json::string("2.0")),
            ("id", Json::Int(4)),
            ("method", Json::string("tools/call")),
            (
                "params",
                Json::object(vec![
                    ("name", Json::string("blood_analyze")),
                    (
                        "arguments",
                        Json::object(vec![("path", Json::string(dir.display().to_string()))]),
                    ),
                ]),
            ),
        ])
        .to_compact_string();
        let analyzed = handle_request(&request);
        let parsed = json::parse(&analyzed).unwrap();
        let text = parsed
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get_str("text"))
            .unwrap();
        assert!(text.contains("Console"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_bounded_line_rejects_oversized_requests() {
        let mut cursor = io::Cursor::new(b"123456\nshort\n".as_slice());
        assert!(matches!(
            read_bounded_line(&mut cursor, 4).unwrap(),
            LineRead::TooLarge(_)
        ));
        assert!(matches!(
            read_bounded_line(&mut cursor, 8).unwrap(),
            LineRead::Line(ref line) if line == "short"
        ));
    }
}
