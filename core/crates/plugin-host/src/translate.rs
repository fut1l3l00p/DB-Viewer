//! Optional offline translation adapter (Argos Translate local CLI via stdin).
//!
//! Note: Full desktop translation UI, caching, and OpenAI/Strata-compatible
//! provider integration are scheduled for a future version. This module provides
//! the hardened local CLI backend with strict language-code validation, stdin
//! input delivery (no CLI option injection), byte caps, and timeout kill.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_TRANSLATE_BYTES: usize = 64 * 1024;
const TRANSLATE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum TranslateProvider {
    ArgosLocalCli,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TranslateRequest {
    pub text: String,
    pub from_lang: String,
    pub to_lang: String,
    pub provider: TranslateProvider,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TranslateResponse {
    pub translated_text: String,
    pub provider: String,
}

fn validate_lang_code(code: &str, label: &str) -> Result<(), String> {
    if code.is_empty()
        || code.len() > 16
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || code.starts_with('-')
    {
        return Err(format!("invalid {label} language code: '{code}'"));
    }
    Ok(())
}

fn run_command_stdin_with_timeout(
    program: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn '{program}': {e}"))?;

    let mut stdin_handle = None;
    if let Some(mut stdin) = child.stdin.take() {
        let payload = stdin_bytes.to_vec();
        stdin_handle = Some(thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        }));
    }

    let stdout_handle = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "{program} 翻译超时（>{}ms），已终止子进程",
                        timeout.as_millis()
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait '{program}' failed: {e}"));
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Execute offline translation via local `argos-translate` CLI if installed.
pub fn translate_offline(req: &TranslateRequest) -> Result<TranslateResponse, String> {
    if req.text.trim().is_empty() {
        return Ok(TranslateResponse {
            translated_text: String::new(),
            provider: "argos-local".to_string(),
        });
    }
    if req.text.len() > MAX_TRANSLATE_BYTES {
        return Err(format!(
            "待翻译文本长度 ({} B) 超过单次上限 ({MAX_TRANSLATE_BYTES} B)",
            req.text.len()
        ));
    }
    validate_lang_code(&req.from_lang, "from_lang")?;
    validate_lang_code(&req.to_lang, "to_lang")?;

    match req.provider {
        TranslateProvider::ArgosLocalCli => {
            let output = run_command_stdin_with_timeout(
                "argos-translate",
                &["--from-lang", &req.from_lang, "--to-lang", &req.to_lang],
                req.text.as_bytes(),
                TRANSLATE_TIMEOUT,
            )
            .map_err(|e| {
                if e.contains("failed to spawn") {
                    format!(
                        "本地离线翻译工具 argos-translate 未安装或不可用（请先安装 argostranslate 并下载离线语言包）: {e}"
                    )
                } else {
                    e
                }
            })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("argos-translate 执行失败: {stderr}"));
            }
            Ok(TranslateResponse {
                translated_text: String::from_utf8_lossy(&output.stdout).trim().to_string(),
                provider: "argos-local".to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_lang_code_option_injection() {
        let req = TranslateRequest {
            text: "-hello".to_string(),
            from_lang: "--help".to_string(),
            to_lang: "zh".to_string(),
            provider: TranslateProvider::ArgosLocalCli,
        };
        let err = translate_offline(&req).unwrap_err();
        assert!(err.contains("invalid from_lang"), "got: {err}");
    }

    #[test]
    fn rejects_oversized_text_payload() {
        let req = TranslateRequest {
            text: "a".repeat(MAX_TRANSLATE_BYTES + 1),
            from_lang: "en".to_string(),
            to_lang: "zh".to_string(),
            provider: TranslateProvider::ArgosLocalCli,
        };
        let err = translate_offline(&req).unwrap_err();
        assert!(err.contains("超过单次上限"), "got: {err}");
    }

    #[test]
    fn timeout_kills_child_process_and_returns_error() {
        let err = run_command_stdin_with_timeout(
            "python",
            &["-c", "import time; time.sleep(30)"],
            b"hello",
            Duration::from_millis(200),
        );
        if let Err(msg) = err {
            if msg.contains("failed to spawn") {
                return; // python not on PATH
            }
            assert!(msg.contains("超时"), "expected timeout error, got: {msg}");
        } else {
            panic!("expected timeout error for sleeping child process");
        }
    }
}
