//! Optional offline translation adapter (Argos Translate local CLI via stdin).
//!
//! Passes input text strictly over stdin (never as CLI arguments) to prevent
//! option injection (`-`-prefixed text) and OS command-line length limits,
//! and enforces a wall-clock timeout and byte size cap.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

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
            let mut child = Command::new("argos-translate")
                .args(["--from-lang", &req.from_lang, "--to-lang", &req.to_lang])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    format!(
                        "本地离线翻译工具 argos-translate 未安装或不可用（请先安装 argostranslate 并下载离线语言包）: {e}"
                    )
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                let text = req.text.clone();
                thread::spawn(move || {
                    let _ = stdin.write_all(text.as_bytes());
                });
            }

            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = tx.send(child.wait_with_output());
            });

            let output = match rx.recv_timeout(TRANSLATE_TIMEOUT) {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => return Err(format!("argos-translate 执行异常: {e}")),
                Err(_) => {
                    return Err(format!(
                        "argos-translate 翻译超时（>{}s）",
                        TRANSLATE_TIMEOUT.as_secs()
                    ))
                }
            };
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
}
