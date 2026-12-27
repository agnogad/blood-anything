//! Subprocess helpers shared by the Blood compiler wrapper, replay, and oracle runs.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Captured {
    pub code: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// True when the process was killed because it exceeded its timeout.
    pub timed_out: bool,
}

impl Captured {
    pub fn exit_code(&self) -> i32 {
        self.code.unwrap_or(-1)
    }

    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn combined_trimmed(&self) -> String {
        let mut out = String::new();
        let stdout = self.stdout_str();
        let stderr = self.stderr_str();
        if !stdout.trim().is_empty() {
            out.push_str(stdout.trim_end());
        }
        if !stderr.trim().is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(stderr.trim_end());
        }
        out
    }

    pub fn diagnostic(&self) -> String {
        let combined = self.combined_trimmed();
        if combined.is_empty() {
            format!("process exited with status {}", self.exit_code())
        } else {
            combined
        }
    }
}

fn spawn_capture(program: &Path, args: &[String], cwd: &Path) -> Result<Child, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
        .spawn()
        .map_err(|err| format!("failed to start {}: {err}", program.display()))
}

fn collect_child(
    mut child: Child,
    program: &Path,
    stdin_data: &[u8],
    timeout: Option<Duration>,
) -> Result<Captured, String> {
    let mut child_stdin = child.stdin.take();
    let payload = stdin_data.to_vec();
    let writer = thread::spawn(move || {
        if let Some(mut pipe) = child_stdin.take() {
            // A program may exit before reading all of stdin; a broken pipe is
            // not an error here, the exit status and output decide the result.
            let _ = pipe.write_all(&payload);
            let _ = pipe.flush();
        }
    });
    let mut child_stdout = child.stdout.take();
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = child_stdout.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let mut child_stderr = child.stderr.take();
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = child_stderr.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });

    let (status, timed_out) = match timeout {
        None => {
            let status = child
                .wait()
                .map_err(|err| format!("failed to wait for {}: {err}", program.display()))?;
            (Some(status), false)
        }
        Some(limit) => {
            let start = Instant::now();
            loop {
                match child
                    .try_wait()
                    .map_err(|err| format!("failed to wait for {}: {err}", program.display()))?
                {
                    Some(status) => break (Some(status), false),
                    None => {
                        if start.elapsed() >= limit {
                            let _ = child.kill();
                            let status = child.wait().ok();
                            break (status, true);
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }
    };
    let _ = writer.join();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();

    Ok(Captured {
        code: status.and_then(|status| status.code()),
        success: !timed_out && status.is_some_and(|status| status.success()),
        stdout,
        stderr,
        timed_out,
    })
}

pub fn run_program(
    program: &Path,
    args: &[String],
    cwd: &Path,
    stdin_data: &[u8],
) -> Result<Captured, String> {
    let child = spawn_capture(program, args, cwd)?;
    collect_child(child, program, stdin_data, None)
}

/// Run a program with a wall-clock limit; a process that exceeds the limit is
/// killed and returned with `timed_out = true`.
pub fn run_program_with_timeout(
    program: &Path,
    args: &[String],
    cwd: &Path,
    stdin_data: &[u8],
    timeout: Duration,
) -> Result<Captured, String> {
    let child = spawn_capture(program, args, cwd)?;
    collect_child(child, program, stdin_data, Some(timeout))
}

/// Run a user-supplied oracle command through the platform shell, appending
/// case arguments after shell-quoting them.
pub fn run_shell(
    command: &str,
    args: &[String],
    cwd: &Path,
    stdin_data: &[u8],
) -> Result<Captured, String> {
    let mut script = String::from(command);
    for arg in args {
        #[cfg(windows)]
        if arg.contains(['\r', '\n', '\0']) {
            return Err(
                "shell argument contains control characters not supported by cmd.exe".to_string(),
            );
        }
        script.push(' ');
        script.push_str(&shell_quote(arg));
    }

    #[cfg(windows)]
    let (shell, flag) = ("cmd", "/C");
    #[cfg(not(windows))]
    let (shell, flag) = ("sh", "-c");

    let shell_path = Path::new(shell);
    run_program(shell_path, &[flag.to_string(), script], cwd, stdin_data)
}

/// Quote an argument for Windows `cmd.exe /C` so neither `cmd.exe` metacharacters
/// nor `%VAR%`/`!VAR!` expansions nor quote-escaping quirks can inject commands.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "unit-tested on all platforms")
)]
fn shell_quote_windows(arg: &str) -> String {
    // First apply standard CommandLineToArgvW quoting.
    let needs_quotes = arg.is_empty()
        || arg.chars().any(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '"' | '\\'
                        | '^'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '%'
                        | '!'
                        | ';'
                        | ','
                        | '='
                )
        });
    let argv_quoted = if !needs_quotes {
        arg.to_string()
    } else {
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..backslashes * 2 + 1 {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..backslashes * 2 {
            out.push('\\');
        }
        out.push('"');
        out
    };
    // Then escape cmd.exe metacharacters with `^` so cmd passes the exact
    // argv-quoted token verbatim without quote breakouts or variable expansion.
    let mut out = String::with_capacity(argv_quoted.len());
    for ch in argv_quoted.chars() {
        if matches!(
            ch,
            '(' | ')' | '%' | '!' | '^' | '"' | '<' | '>' | '&' | '|' | ';' | ',' | '='
        ) {
            out.push('^');
        }
        out.push(ch);
    }
    out
}

pub fn shell_quote(arg: &str) -> String {
    #[cfg(windows)]
    {
        shell_quote_windows(arg)
    }
    #[cfg(not(windows))]
    {
        let mut out = String::from("'");
        for ch in arg.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn captures_stdout_stderr_and_exit_code() {
        let cwd = PathBuf::from(".");
        #[cfg(windows)]
        let out = run_shell("echo hi & exit /b 3", &[], &cwd, b"").unwrap();
        #[cfg(not(windows))]
        let out = run_shell("printf hi; printf err >&2; exit 3", &[], &cwd, b"").unwrap();
        assert_eq!(out.stdout_str(), "hi");
        assert_eq!(out.stderr_str(), "err");
        assert_eq!(out.exit_code(), 3);
        assert!(!out.success);
    }

    #[test]
    fn terminates_program_that_exceeds_timeout() {
        #[cfg(not(windows))]
        {
            let cwd = PathBuf::from(".");
            let started = Instant::now();
            let out = run_program_with_timeout(
                Path::new("sh"),
                &["-c".to_string(), "while true; do :; done".to_string()],
                &cwd,
                b"",
                Duration::from_millis(100),
            )
            .unwrap();
            assert!(out.timed_out);
            assert!(!out.success);
            assert!(started.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn feeds_stdin_and_appends_quoted_arguments() {
        #[cfg(not(windows))]
        {
            let cwd = PathBuf::from(".");
            let args = vec!["hello world".to_string(), "it's".to_string()];
            let out = run_shell("cat; printf '|'; printf '%s' \"$@\"", &args, &cwd, b"in").unwrap();
            assert!(out.stdout_str().starts_with("in|"));
            assert!(out.stdout_str().contains("it's"));
        }
    }

    #[test]
    fn windows_shell_quote_escapes_cmd_metacharacters() {
        let quoted = shell_quote_windows(r#"a" & calc & "%PATH%!"#);
        assert!(quoted.contains("^&"));
        assert!(quoted.contains("^%"));
        assert!(quoted.contains("^!"));
        assert!(quoted.contains("^\""));
        assert_eq!(shell_quote_windows("simple"), "simple");
        assert_eq!(shell_quote_windows(""), "^\"^\"");
        assert!(shell_quote_windows(r"trail\").ends_with(r#"\\^""#));
    }
}
