use crate::analyze::{analyze_repo, format_analysis_json};
use crate::fs_util::json_str;
use crate::workflow::{cmd_doctor, cmd_gate};
use std::io::{self, BufRead, Write};
use std::path::Path;

fn extract_json_string(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_id(line: &str) -> String {
    let needle = "\"id\"";
    let Some(pos) = line.find(needle) else {
        return "null".to_string();
    };
    let rest = line[pos + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return "null".to_string();
    };
    let rest = rest.trim_start();
    if let Some(after_quote) = rest.strip_prefix('"')
        && let Some(end) = after_quote.find('"')
    {
        return json_str(&after_quote[..end]);
    }
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.is_empty() {
        "null".to_string()
    } else {
        digits
    }
}

fn handle_request(line: &str) -> Option<String> {
    let method = extract_json_string(line, "method")?;
    let id = extract_json_id(line);

    let result = match method.as_str() {
        "initialize" => {
            "{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"blood-anything\",\"version\":\"0.1.0\"}}".to_string()
        }
        "notifications/initialized" => return None,
        "tools/list" => {
            "{\"tools\":[{\"name\":\"blood_doctor\",\"description\":\"Check Blood compiler and runtime status (demo mode).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},{\"name\":\"blood_analyze\",\"description\":\"Analyze a repo and propose a Blood migration plan.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},{\"name\":\"blood_gate\",\"description\":\"Run demo gate checks on a Blood unit.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"unit\":{\"type\":\"string\"},\"cwd\":{\"type\":\"string\"}},\"required\":[\"unit\"]}}]}".to_string()
        }
        "tools/call" => {
            let name = extract_json_string(line, "name").unwrap_or_default();
            let text = match name.as_str() {
                "blood_doctor" => cmd_doctor(true),
                "blood_analyze" => {
                    let path = extract_json_string(line, "path").unwrap_or_else(|| ".".to_string());
                    match analyze_repo(Path::new(&path)) {
                        Ok(report) => format_analysis_json(&report),
                        Err(err) => format!("{{\"error\": {}}}", json_str(&err)),
                    }
                }
                "blood_gate" => {
                    let unit = extract_json_string(line, "unit").unwrap_or_default();
                    let cwd = extract_json_string(line, "cwd").unwrap_or_else(|| ".".to_string());
                    match cmd_gate(Path::new(&cwd), &unit, true) {
                        Ok((_, out)) => out,
                        Err(err) => format!("{{\"error\": {}}}", json_str(&err)),
                    }
                }
                other => format!("{{\"error\": {}}}", json_str(&format!("unknown tool: {other}"))),
            };
            format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}",
                json_str(&text)
            )
        }
        _ => {
            return Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
            ));
        }
    };

    Some(format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}"
    ))
}

pub fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|err| format!("stdin read error: {err}"))?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle_request(&line) {
            writeln!(stdout, "{reply}").map_err(|err| format!("stdout write error: {err}"))?;
            stdout
                .flush()
                .map_err(|err| format!("stdout flush error: {err}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responds_to_initialize_and_tools_list() {
        let init = handle_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#).unwrap();
        assert!(init.contains("\"blood-anything\""));
        let list = handle_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        assert!(list.contains("blood_doctor"));
    }
}
