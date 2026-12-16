//! Optional offline translation adapter (Argos Translate local CLI default;
//! OpenAI-compatible HTTP endpoint explicitly opt-in).

use std::process::Command;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

/// Execute offline translation via local `argos-translate` CLI if installed.
pub fn translate_offline(req: &TranslateRequest) -> Result<TranslateResponse, String> {
    if req.text.trim().is_empty() {
        return Ok(TranslateResponse {
            translated_text: String::new(),
            provider: "argos-local".to_string(),
        });
    }
    match req.provider {
        TranslateProvider::ArgosLocalCli => {
            let output = Command::new("argos-translate")
                .args([
                    "--from-lang",
                    &req.from_lang,
                    "--to-lang",
                    &req.to_lang,
                    &req.text,
                ])
                .output()
                .map_err(|e| {
                    format!(
                        "本地离线翻译工具 argos-translate 未安装或不可用（请先安装 argostranslate 并下载离线语言包）: {e}"
                    )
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
