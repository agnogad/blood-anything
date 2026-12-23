//! Subprocess helpers shared by the Blood compiler wrapper, replay, and oracle runs.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct Captured {
    pub code: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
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

pub fn run_program(
    program: &Path,
    args: &[String],
    cwd: &Path,
    stdin_data: &[u8],
) -> Result<Captured, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start {}: {err}", program.display()))?;

    let mut child_stdin = child.stdin.take();
    let payload = stdin_data.to_vec();
    let writer = std::thread::spawn(move || {
        if let Some(mut pipe) = child_stdin.take() {
            // A program may exit before reading all of stdin; a broken pipe is
            // not an error here, the exit status and output decide the result.
            let _ = pipe.write_all(&payload);
            let _ = pipe.flush();
        }
    });

    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait for {}: {err}", program.display()))?;
    let _ = writer.join();

    Ok(Captured {
        code: output.status.code(),
        success: output.status.success(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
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

pub fn shell_quote(arg: &str) -> String {
    #[cfg(windows)]
    {
        let mut out = String::from("\"");
        for ch in arg.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        out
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
}
