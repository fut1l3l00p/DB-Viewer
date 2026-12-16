//! Declarative App Semantic Profiles for mainstream forensic applications.
//!
//! Each profile declares table-matching fingerprints, read-only SQL views,
//! and timestamp column/epoch mappings so single-DB core can project
//! App-semantic timelines without hardcoding app logic into the viewer.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProfileQuery {
    pub id: String,
    pub title_zh: String,
    pub sql: String,
    pub timestamp_column: Option<String>,
    pub timestamp_epoch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct AppProfile {
    pub id: String,
    pub name_zh: String,
    pub app: String,
    pub platform: String,
    pub required_tables: Vec<String>,
    pub queries: Vec<ProfileQuery>,
}

/// Built-in starter profiles verified against real Apple Safari, iOS SMS,
/// iOS CallHistory, and Chromium History databases.
pub fn builtin_profiles() -> Vec<AppProfile> {
    vec![
        AppProfile {
            id: "apple_safari_history".to_string(),
            name_zh: "Safari 浏览历史与时间线".to_string(),
            app: "Safari".to_string(),
            platform: "iOS / macOS".to_string(),
            required_tables: vec!["history_visits".into(), "history_items".into()],
            queries: vec![ProfileQuery {
                id: "visits".to_string(),
                title_zh: "访问记录时间线".to_string(),
                sql: "SELECT v.id, v.visit_time, i.url, v.title, i.visit_count \
                      FROM history_visits v LEFT JOIN history_items i ON v.history_item = i.id \
                      ORDER BY v.visit_time DESC"
                    .to_string(),
                timestamp_column: Some("visit_time".to_string()),
                timestamp_epoch: Some("cocoa_s".to_string()),
            }],
        },
        AppProfile {
            id: "apple_ios_sms".to_string(),
            name_zh: "iOS 短信 / iMessage 记录".to_string(),
            app: "Messages".to_string(),
            platform: "iOS".to_string(),
            required_tables: vec!["message".into(), "handle".into()],
            queries: vec![ProfileQuery {
                id: "messages".to_string(),
                title_zh: "短信消息时间线".to_string(),
                sql: "SELECT m.ROWID, m.date, h.id AS contact, m.is_from_me, m.text, m.service \
                      FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID \
                      ORDER BY m.date DESC"
                    .to_string(),
                timestamp_column: Some("date".to_string()),
                timestamp_epoch: Some("cocoa_s".to_string()),
            }],
        },
        AppProfile {
            id: "apple_ios_call_history".to_string(),
            name_zh: "iOS 通话记录 (CallHistory)".to_string(),
            app: "Phone".to_string(),
            platform: "iOS".to_string(),
            required_tables: vec!["ZCALLRECORD".into()],
            queries: vec![ProfileQuery {
                id: "calls".to_string(),
                title_zh: "通话时间线".to_string(),
                sql: "SELECT Z_PK, ZDATE, ZADDRESS, ZDURATION, ZORIGINATED, ZANSWERED, ZSERVICE_PROVIDER \
                      FROM ZCALLRECORD ORDER BY ZDATE DESC"
                    .to_string(),
                timestamp_column: Some("ZDATE".to_string()),
                timestamp_epoch: Some("cocoa_s".to_string()),
            }],
        },
        AppProfile {
            id: "chromium_history".to_string(),
            name_zh: "Chromium / Chrome / Edge 浏览历史".to_string(),
            app: "Chromium".to_string(),
            platform: "Windows / macOS / Linux / Android".to_string(),
            required_tables: vec!["urls".into(), "visits".into()],
            queries: vec![ProfileQuery {
                id: "urls".to_string(),
                title_zh: "历史访问 URL 时间线".to_string(),
                sql: "SELECT id, last_visit_time, url, title, visit_count \
                      FROM urls ORDER BY last_visit_time DESC"
                    .to_string(),
                timestamp_column: Some("last_visit_time".to_string()),
                timestamp_epoch: Some("webkit_us".to_string()),
            }],
        },
    ]
}

/// Load additional user-defined JSON profiles from a directory.
pub fn load_profiles_from_dir(dir: &Path) -> Vec<AppProfile> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(profile) = serde_json::from_str::<AppProfile>(&raw) {
                    out.push(profile);
                }
            }
        }
    }
    out
}

/// Match profiles whose `required_tables` are all present in `table_names`.
pub fn match_profiles(profiles: &[AppProfile], table_names: &[String]) -> Vec<AppProfile> {
    profiles
        .iter()
        .filter(|p| {
            !p.required_tables.is_empty()
                && p.required_tables
                    .iter()
                    .all(|req| table_names.iter().any(|t| t.eq_ignore_ascii_case(req)))
        })
        .cloned()
        .collect()
}
