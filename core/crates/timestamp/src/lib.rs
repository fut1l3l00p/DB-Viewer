//! Shared multi-epoch forensic timestamp interpreter.
//!
//! Independent of any format parser so SQLite integers/floats, plist dates,
//! LevelDB/MMKV payloads, and Protobuf varints all share one canonical engine.
//! Supports both automatic candidate interpretation (with confidence scores)
//! and explicit manual epoch decoding.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat, Utc};
use futileviewer_model::TimestampCandidate as ModelTimestampCandidate;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Default display timezone offset (UTC+8 in seconds).
pub const DEFAULT_TZ_OFFSET_SECS: i32 = 28_800;

const NANOS_PER_SEC: i128 = 1_000_000_000;
const NANOS_PER_MILLI: i128 = 1_000_000;
const NANOS_PER_MICRO: i128 = 1_000;
const NANOS_PER_DAY: i128 = 86_400 * NANOS_PER_SEC;

const COCOA_OFFSET_NS: i128 = 978_307_200 * NANOS_PER_SEC;
const EPOCH_1601_OFFSET_NS: i128 = -11_644_473_600 * NANOS_PER_SEC;
const DOTNET_EPOCH_TICKS: i128 = 621_355_968_000_000_000;
const DOTNET_OFFSET_NS: i128 = -DOTNET_EPOCH_TICKS * 100;
const HFS_OFFSET_NS: i128 = -2_082_844_800 * NANOS_PER_SEC;
/// Unix epoch (1970-01-01T00:00:00Z) in SQLite Julian Day Number.
const UNIX_EPOCH_JULIAN_DAY: f64 = 2_440_587.5;
/// Days between 1899-12-30 (OLE Automation Date 0) and 1970-01-01 (Unix epoch).
const OLE_TO_UNIX_DAYS: f64 = 25_569.0;
/// 100-ns intervals between UUIDv1 epoch (1582-10-15) and Unix epoch (1970-01-01).
const UUIDV1_EPOCH_DIFF_100NS: i128 = 122_192_928_000_000_000;

/// Supported forensic timestamp epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
pub enum TimestampEpoch {
    UnixSec,
    UnixMs,
    UnixUs,
    UnixNs,
    CocoaSec,
    WebKitUs,
    WindowsFiletime,
    DotNetTicks,
    HfsPlusSec,
    SqliteJulianDay,
    OleAutomationDate,
}

/// Descriptive metadata for UI epoch dropdown selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct EpochInfo {
    pub id: String,
    pub label_zh: String,
    pub description_zh: String,
}

impl TimestampEpoch {
    /// All numeric epochs in canonical order.
    pub const ALL: [TimestampEpoch; 11] = [
        TimestampEpoch::UnixSec,
        TimestampEpoch::UnixMs,
        TimestampEpoch::UnixUs,
        TimestampEpoch::UnixNs,
        TimestampEpoch::CocoaSec,
        TimestampEpoch::WebKitUs,
        TimestampEpoch::WindowsFiletime,
        TimestampEpoch::DotNetTicks,
        TimestampEpoch::HfsPlusSec,
        TimestampEpoch::SqliteJulianDay,
        TimestampEpoch::OleAutomationDate,
    ];

    /// Canonical machine-readable name.
    pub const fn canonical_name(self) -> &'static str {
        match self {
            TimestampEpoch::UnixSec => "unix_s",
            TimestampEpoch::UnixMs => "unix_ms",
            TimestampEpoch::UnixUs => "unix_us",
            TimestampEpoch::UnixNs => "unix_ns",
            TimestampEpoch::CocoaSec => "cocoa_s",
            TimestampEpoch::WebKitUs => "webkit_us",
            TimestampEpoch::WindowsFiletime => "windows_filetime",
            TimestampEpoch::DotNetTicks => "dotnet_ticks",
            TimestampEpoch::HfsPlusSec => "hfs_plus_s",
            TimestampEpoch::SqliteJulianDay => "sqlite_julian_day",
            TimestampEpoch::OleAutomationDate => "ole_automation_date",
        }
    }

    /// Human-readable Chinese label for manual selection menus.
    pub const fn label_zh(self) -> &'static str {
        match self {
            TimestampEpoch::UnixSec => "Unix 秒 (1970)",
            TimestampEpoch::UnixMs => "Unix 毫秒 (1970)",
            TimestampEpoch::UnixUs => "Unix 微秒 (1970)",
            TimestampEpoch::UnixNs => "Unix 纳秒 (1970)",
            TimestampEpoch::CocoaSec => "Apple Cocoa 秒 (2001)",
            TimestampEpoch::WebKitUs => "Chrome/WebKit 微秒 (1601)",
            TimestampEpoch::WindowsFiletime => "Windows FILETIME (1601, 100ns)",
            TimestampEpoch::DotNetTicks => ".NET Ticks (0001, 100ns)",
            TimestampEpoch::HfsPlusSec => "Apple HFS+ 秒 (1904)",
            TimestampEpoch::SqliteJulianDay => "SQLite 儒略日 (Julian Day)",
            TimestampEpoch::OleAutomationDate => "OLE 自动化日期 (1899-12-30)",
        }
    }

    pub const fn description_zh(self) -> &'static str {
        match self {
            TimestampEpoch::UnixSec => {
                "自 1970-01-01 UTC 起的秒数，常见于 Linux/Android/通用数据库"
            }
            TimestampEpoch::UnixMs => {
                "自 1970-01-01 UTC 起的毫秒数，常见于 Android/JS/微信/WhatsApp"
            }
            TimestampEpoch::UnixUs => "自 1970-01-01 UTC 起的微秒数，常见于部分浏览器与日志",
            TimestampEpoch::UnixNs => "自 1970-01-01 UTC 起的纳秒数，常见于 Go/系统日志",
            TimestampEpoch::CocoaSec => {
                "自 2001-01-01 UTC 起的秒数（可含小数），常见于 iOS/macOS/Safari/CoreData"
            }
            TimestampEpoch::WebKitUs => {
                "自 1601-01-01 UTC 起的微秒数，常见于 Chrome/Edge/Electron History"
            }
            TimestampEpoch::WindowsFiletime => {
                "自 1601-01-01 UTC 起的 100 纳秒间隔，常见于 Windows 系统与 NTFS"
            }
            TimestampEpoch::DotNetTicks => {
                "自 0001-01-01 UTC 起的 100 纳秒间隔，常见于 C#/.NET 应用"
            }
            TimestampEpoch::HfsPlusSec => "自 1904-01-01 UTC 起的秒数，常见于旧版 macOS/HFS+",
            TimestampEpoch::SqliteJulianDay => "SQLite julianday() 返回的浮点儒略日数",
            TimestampEpoch::OleAutomationDate => {
                "自 1899-12-30 起的浮点天数，常见于 Office/Windows OLE"
            }
        }
    }

    /// Return the full catalog of selectable epochs for UI dropdowns.
    pub fn catalog() -> Vec<EpochInfo> {
        Self::ALL
            .iter()
            .map(|e| EpochInfo {
                id: e.canonical_name().to_string(),
                label_zh: e.label_zh().to_string(),
                description_zh: e.description_zh().to_string(),
            })
            .collect()
    }

    /// Parse an epoch name or common alias (ASCII case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        let normalized = name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "unix_s" | "unix" | "unix_sec" | "unix_seconds" | "unixsec" => {
                Some(TimestampEpoch::UnixSec)
            }
            "unix_ms" | "unix_millis" | "unixmillis" => Some(TimestampEpoch::UnixMs),
            "unix_us" | "unix_micros" | "unixmicros" => Some(TimestampEpoch::UnixUs),
            "unix_ns" | "unix_nanos" | "unixnanos" => Some(TimestampEpoch::UnixNs),
            "cocoa_s" | "cocoa" | "cocoa_sec" | "cocoa_seconds" | "mac_absolute" => {
                Some(TimestampEpoch::CocoaSec)
            }
            "webkit_us" | "webkit" | "chrome_us" | "chrome" => Some(TimestampEpoch::WebKitUs),
            "windows_filetime" | "filetime" | "windows_ft" => Some(TimestampEpoch::WindowsFiletime),
            "dotnet_ticks" | "dotnet" | "net_ticks" | "ticks" => Some(TimestampEpoch::DotNetTicks),
            "hfs_plus_s" | "hfs_plus" | "hfsplus" | "hfs" | "mac_hfs_s" => {
                Some(TimestampEpoch::HfsPlusSec)
            }
            "sqlite_julian_day" | "julian_day" | "julianday" | "julian" => {
                Some(TimestampEpoch::SqliteJulianDay)
            }
            "ole_automation_date" | "ole" | "oadate" | "ole_date" => {
                Some(TimestampEpoch::OleAutomationDate)
            }
            _ => None,
        }
    }

    /// Integer-unit nanoseconds for linear integer epochs. Returns `None` for float-day epochs.
    pub fn unit_ns(self) -> Option<i128> {
        match self {
            TimestampEpoch::UnixSec | TimestampEpoch::CocoaSec | TimestampEpoch::HfsPlusSec => {
                Some(NANOS_PER_SEC)
            }
            TimestampEpoch::UnixMs => Some(NANOS_PER_MILLI),
            TimestampEpoch::UnixUs | TimestampEpoch::WebKitUs => Some(NANOS_PER_MICRO),
            TimestampEpoch::UnixNs => Some(1),
            TimestampEpoch::WindowsFiletime | TimestampEpoch::DotNetTicks => Some(100),
            TimestampEpoch::SqliteJulianDay | TimestampEpoch::OleAutomationDate => None,
        }
    }

    /// Offset in nanoseconds from this epoch's zero to Unix epoch.
    pub fn offset_to_unix_ns(self) -> Option<i128> {
        match self {
            TimestampEpoch::UnixSec
            | TimestampEpoch::UnixMs
            | TimestampEpoch::UnixUs
            | TimestampEpoch::UnixNs => Some(0),
            TimestampEpoch::CocoaSec => Some(COCOA_OFFSET_NS),
            TimestampEpoch::WebKitUs | TimestampEpoch::WindowsFiletime => {
                Some(EPOCH_1601_OFFSET_NS)
            }
            TimestampEpoch::DotNetTicks => Some(DOTNET_OFFSET_NS),
            TimestampEpoch::HfsPlusSec => Some(HFS_OFFSET_NS),
            TimestampEpoch::SqliteJulianDay | TimestampEpoch::OleAutomationDate => None,
        }
    }
}

impl fmt::Display for TimestampEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for TimestampEpoch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or_else(|| format!("unknown timestamp epoch '{s}'"))
    }
}

/// Parsed timestamp literal before timezone resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimestampLiteral {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanosecond: u32,
    pub offset_secs: Option<i32>,
}

impl TimestampLiteral {
    pub fn parse(input: &str) -> Result<Self, String> {
        if !input.is_ascii() {
            return Err("timestamp literal must be ASCII".to_string());
        }
        let bytes = input.as_bytes();
        if bytes.len() < 10 {
            return Err("timestamp literal is too short".to_string());
        }
        if bytes[4] != b'-' || bytes[7] != b'-' {
            return Err("timestamp date must use YYYY-MM-DD".to_string());
        }
        let year = parse_digits(&bytes[0..4])? as i32;
        let month = parse_digits(&bytes[5..7])?;
        let day = parse_digits(&bytes[8..10])?;

        let (hour, minute, second, nanosecond, offset_secs) = if bytes.len() == 10 {
            (0, 0, 0, 0, None)
        } else {
            if bytes[10] != b'T' {
                return Err("date and time must be separated by 'T'".to_string());
            }
            if bytes.len() < 19 || bytes[13] != b':' || bytes[16] != b':' {
                return Err("time must use HH:MM:SS".to_string());
            }
            let hour = parse_digits(&bytes[11..13])?;
            let minute = parse_digits(&bytes[14..16])?;
            let second = parse_digits(&bytes[17..19])?;
            let mut pos = 19;

            let mut nanosecond = 0u32;
            if pos < bytes.len() && bytes[pos] == b'.' {
                pos += 1;
                let frac_start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if pos == frac_start {
                    return Err("fraction must contain at least one digit".to_string());
                }
                let frac = &input[frac_start..pos];
                let take = frac.len().min(9);
                let mut value = 0u32;
                for ch in frac[..take].bytes() {
                    value = value * 10 + u32::from(ch - b'0');
                }
                for _ in take..9 {
                    value *= 10;
                }
                nanosecond = value;
            }

            let offset_secs = if pos == bytes.len() {
                None
            } else if bytes[pos] == b'Z' {
                pos += 1;
                Some(0)
            } else if bytes[pos] == b'+' || bytes[pos] == b'-' {
                if pos + 6 > bytes.len() || bytes[pos + 3] != b':' {
                    return Err("offset must use ±HH:MM or Z".to_string());
                }
                let sign = if bytes[pos] == b'-' { -1 } else { 1 };
                let off_hour = parse_digits(&bytes[pos + 1..pos + 3])?;
                let off_minute = parse_digits(&bytes[pos + 4..pos + 6])?;
                if off_hour > 23 || off_minute > 59 {
                    return Err("timestamp offset is out of range".to_string());
                }
                pos += 6;
                Some(sign * (off_hour as i32 * 3600 + off_minute as i32 * 60))
            } else {
                return Err("invalid timestamp suffix".to_string());
            };

            if pos != bytes.len() {
                return Err("trailing characters after timestamp".to_string());
            }
            (hour, minute, second, nanosecond, offset_secs)
        };

        let date = NaiveDate::from_ymd_opt(year, month, day)
            .ok_or_else(|| "invalid calendar date".to_string())?;
        let time = NaiveTime::from_hms_nano_opt(hour, minute, second, nanosecond)
            .ok_or_else(|| "invalid clock time".to_string())?;
        let _ = NaiveDateTime::new(date, time);
        if let Some(offset) = offset_secs {
            if FixedOffset::east_opt(offset).is_none() {
                return Err("timestamp offset is out of range".to_string());
            }
        }

        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond,
            offset_secs,
        })
    }

    pub fn resolve_utc_nanos(&self, default_tz_offset_secs: i32) -> Option<i128> {
        let date = NaiveDate::from_ymd_opt(self.year, self.month, self.day)?;
        let _ = NaiveTime::from_hms_nano_opt(self.hour, self.minute, self.second, self.nanosecond)?;
        let naive = NaiveDateTime::new(
            date,
            NaiveTime::from_hms_opt(self.hour, self.minute, self.second)?,
        );
        let local_secs = i128::from(naive.and_utc().timestamp());
        let offset = i128::from(self.offset_secs.unwrap_or(default_tz_offset_secs));
        local_secs
            .checked_sub(offset)?
            .checked_mul(NANOS_PER_SEC)?
            .checked_add(i128::from(self.nanosecond))
    }
}

fn parse_digits(bytes: &[u8]) -> Result<u32, String> {
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err("expected decimal digits".to_string());
    }
    let mut value = 0u32;
    for &b in bytes {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or_else(|| "timestamp component overflow".to_string())?;
    }
    Ok(value)
}

pub fn parse_time_literal(input: &str, default_tz_offset_secs: i32) -> Result<i64, String> {
    let literal = TimestampLiteral::parse(input)?;
    let nanos = literal
        .resolve_utc_nanos(default_tz_offset_secs)
        .ok_or_else(|| "timestamp is out of range".to_string())?;
    i64::try_from(nanos).map_err(|_| "timestamp is out of i64 nanosecond range".to_string())
}

/// Decoded timestamp in UTC milliseconds and requested display timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DecodedTimestamp {
    #[ts(type = "string")]
    pub utc_nanos: i128,
    pub utc_ms: i64,
    pub iso8601: String,
    pub iso8601_utc: String,
    pub timezone_offset_secs: i32,
}

/// Convert an `i64` native epoch value to UTC nanoseconds.
pub fn decode_i64_to_utc_nanos(value: i64, epoch: TimestampEpoch) -> Option<i128> {
    if let (Some(unit), Some(offset)) = (epoch.unit_ns(), epoch.offset_to_unix_ns()) {
        i128::from(value).checked_mul(unit)?.checked_add(offset)
    } else {
        decode_f64_to_utc_nanos(value as f64, epoch)
    }
}

/// Convert an `f64` native epoch value to UTC nanoseconds.
pub fn decode_f64_to_utc_nanos(value: f64, epoch: TimestampEpoch) -> Option<i128> {
    if !value.is_finite() {
        return None;
    }
    match epoch {
        TimestampEpoch::SqliteJulianDay => {
            let days_since_unix = value - UNIX_EPOCH_JULIAN_DAY;
            let scaled = days_since_unix * (NANOS_PER_DAY as f64);
            if !scaled.is_finite() || scaled >= i128::MAX as f64 || scaled <= i128::MIN as f64 {
                return None;
            }
            Some(scaled.round() as i128)
        }
        TimestampEpoch::OleAutomationDate => {
            let days_since_unix = value - OLE_TO_UNIX_DAYS;
            let scaled = days_since_unix * (NANOS_PER_DAY as f64);
            if !scaled.is_finite() || scaled >= i128::MAX as f64 || scaled <= i128::MIN as f64 {
                return None;
            }
            Some(scaled.round() as i128)
        }
        _ => {
            let unit = epoch.unit_ns()?;
            let offset = epoch.offset_to_unix_ns()?;
            let scaled = value * unit as f64;
            if !scaled.is_finite() || scaled >= i128::MAX as f64 || scaled <= i128::MIN as f64 {
                return None;
            }
            (scaled.round() as i128).checked_add(offset)
        }
    }
}

/// Convert a UTC nanosecond instant to an exact native epoch integer (when representable).
pub fn utc_nanos_to_native(utc_nanos: i128, epoch: TimestampEpoch) -> Option<i64> {
    let unit = epoch.unit_ns()?;
    let native_ns = utc_nanos.checked_sub(epoch.offset_to_unix_ns()?)?;
    if native_ns % unit != 0 {
        return None;
    }
    let native = native_ns / unit;
    i64::try_from(native).ok()
}

pub fn format_utc_nanos(utc_nanos: i128, tz_offset_secs: i32) -> Option<DecodedTimestamp> {
    let utc_ms_i128 = utc_nanos.div_euclid(NANOS_PER_MILLI);
    let utc_ms = i64::try_from(utc_ms_i128).ok()?;

    let offset = FixedOffset::east_opt(tz_offset_secs)?;
    let secs_i128 = utc_nanos.div_euclid(NANOS_PER_SEC);
    let sub_ns = utc_nanos.rem_euclid(NANOS_PER_SEC) as u32;
    let secs = i64::try_from(secs_i128).ok()?;
    let utc_dt = DateTime::<Utc>::from_timestamp(secs, sub_ns)?;
    let local_dt = utc_dt.with_timezone(&offset);
    let iso8601 = local_dt.to_rfc3339_opts(SecondsFormat::AutoSi, false);
    let iso8601_utc = utc_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true);

    Some(DecodedTimestamp {
        utc_nanos,
        utc_ms,
        iso8601,
        iso8601_utc,
        timezone_offset_secs: tz_offset_secs,
    })
}

/// Decode an `i64` using an explicit epoch (manual selection).
pub fn decode_i64(
    value: i64,
    epoch: TimestampEpoch,
    tz_offset_secs: i32,
) -> Option<DecodedTimestamp> {
    let utc_nanos = decode_i64_to_utc_nanos(value, epoch)?;
    format_utc_nanos(utc_nanos, tz_offset_secs)
}

/// Decode an `f64` using an explicit epoch (manual selection).
pub fn decode_f64(
    value: f64,
    epoch: TimestampEpoch,
    tz_offset_secs: i32,
) -> Option<DecodedTimestamp> {
    let utc_nanos = decode_f64_to_utc_nanos(value, epoch)?;
    format_utc_nanos(utc_nanos, tz_offset_secs)
}

/// Extract timestamp from a UUIDv1 or UUIDv7 string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn decode_uuid_timestamp(
    uuid_str: &str,
    tz_offset_secs: i32,
) -> Option<ModelTimestampCandidate> {
    let hex: String = uuid_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let raw = u128::from_str_radix(&hex, 16).ok()?;
    let version = ((raw >> 76) & 0x0f) as u8;
    let (epoch_name, label_zh, utc_nanos) = match version {
        7 => {
            let unix_ms = (raw >> 80) as i128;
            (
                "uuid_v7",
                "UUIDv7 时间戳",
                unix_ms.checked_mul(NANOS_PER_MILLI)?,
            )
        }
        1 => {
            let time_low = (raw >> 96) & 0xffff_ffff;
            let time_mid = (raw >> 80) & 0xffff;
            let time_hi = (raw >> 64) & 0x0fff;
            let ticks_100ns = ((time_hi << 48) | (time_mid << 32) | time_low) as i128;
            let unix_100ns = ticks_100ns.checked_sub(UUIDV1_EPOCH_DIFF_100NS)?;
            ("uuid_v1", "UUIDv1 时间戳", unix_100ns.checked_mul(100)?)
        }
        _ => return None,
    };
    let decoded = format_utc_nanos(utc_nanos, tz_offset_secs)?;
    Some(ModelTimestampCandidate {
        epoch: epoch_name.to_string(),
        label_zh: label_zh.to_string(),
        display_utc: decoded.iso8601_utc,
        display_local: decoded.iso8601,
        unix_ns: decoded.utc_nanos,
        confidence: 0.92,
    })
}

fn score_candidate(
    utc_ms: i64,
    epoch: TimestampEpoch,
    field_hint: Option<&str>,
    format_hint: Option<&str>,
) -> Option<f32> {
    // Plausible window: 1995-01-01 to 2040-01-01
    const MIN_MS: i64 = 788_918_400_000;
    const MAX_MS: i64 = 2_208_988_800_000;
    if !(MIN_MS..=MAX_MS).contains(&utc_ms) {
        return None;
    }

    // Sweet spot: 2010-01-01 to 2035-01-01
    const SWEET_MIN_MS: i64 = 1_262_304_000_000;
    const SWEET_MAX_MS: i64 = 2_051_222_400_000;
    let mut score: f32 = if (SWEET_MIN_MS..=SWEET_MAX_MS).contains(&utc_ms) {
        0.70
    } else {
        0.45
    };

    // Slight preference for common forensic epochs
    match epoch {
        TimestampEpoch::UnixSec | TimestampEpoch::UnixMs | TimestampEpoch::CocoaSec => {
            score += 0.08;
        }
        TimestampEpoch::WebKitUs | TimestampEpoch::WindowsFiletime => {
            score += 0.05;
        }
        TimestampEpoch::SqliteJulianDay | TimestampEpoch::OleAutomationDate => {
            score -= 0.08;
        }
        _ => {}
    }

    if let Some(field) = field_hint {
        let lower = field.to_ascii_lowercase();
        if lower.contains("time")
            || lower.contains("date")
            || lower.contains("ts")
            || lower.contains("created")
            || lower.contains("updated")
            || lower.contains("modified")
            || lower.contains("visit")
            || lower.contains("sent")
        {
            score += 0.12;
        }
    }

    if let Some(fmt) = format_hint {
        let lower = fmt.to_ascii_lowercase();
        if (lower.contains("plist") || lower.contains("apple") || lower.contains("safari"))
            && epoch == TimestampEpoch::CocoaSec
        {
            score += 0.15;
        }
    }

    Some(score.clamp(0.05, 0.99))
}

/// Interpret any 64-bit integer across all supported epochs and return candidates
/// sorted by descending confidence.
pub fn interpret_i64(
    raw: i64,
    field_hint: Option<&str>,
    format_hint: Option<&str>,
    tz_offset_secs: i32,
) -> Vec<ModelTimestampCandidate> {
    if raw == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for epoch in TimestampEpoch::ALL {
        // Float-day epochs are rarely stored as bare integers
        if matches!(
            epoch,
            TimestampEpoch::SqliteJulianDay | TimestampEpoch::OleAutomationDate
        ) {
            continue;
        }
        if let Some(decoded) = decode_i64(raw, epoch, tz_offset_secs) {
            if let Some(confidence) =
                score_candidate(decoded.utc_ms, epoch, field_hint, format_hint)
            {
                out.push(ModelTimestampCandidate {
                    epoch: epoch.canonical_name().to_string(),
                    label_zh: epoch.label_zh().to_string(),
                    display_utc: decoded.iso8601_utc,
                    display_local: decoded.iso8601,
                    unix_ns: decoded.utc_nanos,
                    confidence,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// Interpret any 64-bit float across float-capable epochs (UnixSec, CocoaSec,
/// SqliteJulianDay, OleAutomationDate) and return candidates sorted by confidence.
pub fn interpret_f64(
    raw: f64,
    field_hint: Option<&str>,
    format_hint: Option<&str>,
    tz_offset_secs: i32,
) -> Vec<ModelTimestampCandidate> {
    if !raw.is_finite() || raw == 0.0 {
        return Vec::new();
    }
    let float_epochs = [
        TimestampEpoch::CocoaSec,
        TimestampEpoch::UnixSec,
        TimestampEpoch::SqliteJulianDay,
        TimestampEpoch::OleAutomationDate,
    ];
    let mut out = Vec::new();
    for epoch in float_epochs {
        if let Some(decoded) = decode_f64(raw, epoch, tz_offset_secs) {
            if let Some(confidence) =
                score_candidate(decoded.utc_ms, epoch, field_hint, format_hint)
            {
                out.push(ModelTimestampCandidate {
                    epoch: epoch.canonical_name().to_string(),
                    label_zh: epoch.label_zh().to_string(),
                    display_utc: decoded.iso8601_utc,
                    display_local: decoded.iso8601,
                    unix_ns: decoded.utc_nanos,
                    confidence,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpret_unix_and_cocoa() {
        let cands = interpret_i64(
            1_700_000_000,
            Some("created_at"),
            None,
            DEFAULT_TZ_OFFSET_SECS,
        );
        assert!(!cands.is_empty());
        assert_eq!(cands[0].epoch, "unix_s");
        assert!(cands[0].display_utc.starts_with("2023-11-14T22:13:20"));

        let cocoa = interpret_f64(721_692_800.0, Some("visit_time"), Some("bplist00"), 0);
        assert!(!cocoa.is_empty());
        assert_eq!(cocoa[0].epoch, "cocoa_s");
    }

    #[test]
    fn decode_julian_and_ole() {
        // 2024-01-01T00:00:00Z = Julian Day 2460310.5
        let jd = decode_f64(2_460_310.5, TimestampEpoch::SqliteJulianDay, 0).unwrap();
        assert!(jd.iso8601_utc.starts_with("2024-01-01T00:00:00"));

        // 2024-01-01T00:00:00Z = OLE 45292.0
        let ole = decode_f64(45_292.0, TimestampEpoch::OleAutomationDate, 0).unwrap();
        assert!(ole.iso8601_utc.starts_with("2024-01-01T00:00:00"));
    }

    #[test]
    fn decode_uuid_v7() {
        // 018f0000-0000-7000-8000-000000000000 -> ms = 0x018f00000000 = 1713691951104 (2024-04-21)
        let cand = decode_uuid_timestamp("018f0000-0000-7000-8000-000000000000", 0).unwrap();
        assert_eq!(cand.epoch, "uuid_v7");
        assert!(cand.display_utc.starts_with("2024-04-21"));
    }
}
