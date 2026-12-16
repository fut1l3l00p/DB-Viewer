//! Timestamp epochs, decoding, formatting and literal parsing.
//!
//! All timestamp arithmetic is performed on a single UTC nanosecond timeline
//! (`i128` nanoseconds since 1970-01-01T00:00:00Z) so comparisons keep
//! sub-millisecond precision across epochs.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat, Utc};
use forensic_db_service::CellValue;
use serde::{Deserialize, Serialize};

/// Default display timezone offset (UTC+8 in seconds).
pub const DEFAULT_TZ_OFFSET_SECS: i32 = 28_800;

const NANOS_PER_SEC: i128 = 1_000_000_000;
const NANOS_PER_MILLI: i128 = 1_000_000;
const NANOS_PER_MICRO: i128 = 1_000;

const COCOA_OFFSET_NS: i128 = 978_307_200 * NANOS_PER_SEC;
const EPOCH_1601_OFFSET_NS: i128 = -11_644_473_600 * NANOS_PER_SEC;
const DOTNET_EPOCH_TICKS: i128 = 621_355_968_000_000_000;
const DOTNET_OFFSET_NS: i128 = -DOTNET_EPOCH_TICKS * 100;
const HFS_OFFSET_NS: i128 = -2_082_844_800 * NANOS_PER_SEC;

/// Supported v0.1 timestamp epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
}

impl TimestampEpoch {
    /// All epochs in canonical order.
    pub const ALL: [TimestampEpoch; 9] = [
        TimestampEpoch::UnixSec,
        TimestampEpoch::UnixMs,
        TimestampEpoch::UnixUs,
        TimestampEpoch::UnixNs,
        TimestampEpoch::CocoaSec,
        TimestampEpoch::WebKitUs,
        TimestampEpoch::WindowsFiletime,
        TimestampEpoch::DotNetTicks,
        TimestampEpoch::HfsPlusSec,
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
        }
    }

    /// Parse an epoch name or common alias. Matching is ASCII case-insensitive.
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
            "windows_filetime" | "filetime" | "windows_ft" => {
                Some(TimestampEpoch::WindowsFiletime)
            }
            "dotnet_ticks" | "dotnet" | "net_ticks" | "ticks" => {
                Some(TimestampEpoch::DotNetTicks)
            }
            "hfs_plus_s" | "hfs_plus" | "hfsplus" | "hfs" | "mac_hfs_s" => {
                Some(TimestampEpoch::HfsPlusSec)
            }
            _ => None,
        }
    }

    fn unit_ns(self) -> i128 {
        match self {
            TimestampEpoch::UnixSec | TimestampEpoch::CocoaSec | TimestampEpoch::HfsPlusSec => {
                NANOS_PER_SEC
            }
            TimestampEpoch::UnixMs => NANOS_PER_MILLI,
            TimestampEpoch::UnixUs | TimestampEpoch::WebKitUs => NANOS_PER_MICRO,
            TimestampEpoch::UnixNs => 1,
            TimestampEpoch::WindowsFiletime | TimestampEpoch::DotNetTicks => 100,
        }
    }

    fn offset_to_unix_ns(self) -> i128 {
        match self {
            TimestampEpoch::UnixSec
            | TimestampEpoch::UnixMs
            | TimestampEpoch::UnixUs
            | TimestampEpoch::UnixNs => 0,
            TimestampEpoch::CocoaSec => COCOA_OFFSET_NS,
            TimestampEpoch::WebKitUs | TimestampEpoch::WindowsFiletime => EPOCH_1601_OFFSET_NS,
            TimestampEpoch::DotNetTicks => DOTNET_OFFSET_NS,
            TimestampEpoch::HfsPlusSec => HFS_OFFSET_NS,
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
///
/// When `offset_secs` is `None`, the literal is interpreted in the active
/// display timezone; an explicit offset (`Z` or `±HH:MM`) overrides it.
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
    /// Parse a DSL timestamp literal: `YYYY-MM-DD` or
    /// `YYYY-MM-DDTHH:MM:SS[.fraction][Z|±HH:MM]`.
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

    /// Resolve to UTC nanoseconds since the Unix epoch.
    pub fn resolve_utc_nanos(&self, default_tz_offset_secs: i32) -> Option<i128> {
        let date = NaiveDate::from_ymd_opt(self.year, self.month, self.day)?;
        let _ =
            NaiveTime::from_hms_nano_opt(self.hour, self.minute, self.second, self.nanosecond)?;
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

/// Parse a timestamp literal to UTC nanoseconds since 1970-01-01T00:00:00Z.
///
/// Values without an explicit offset are interpreted in the timezone given by
/// `default_tz_offset_secs`. The returned `i64` is checked for range.
pub fn parse_time_literal(input: &str, default_tz_offset_secs: i32) -> Result<i64, String> {
    let literal = TimestampLiteral::parse(input)?;
    let nanos = literal
        .resolve_utc_nanos(default_tz_offset_secs)
        .ok_or_else(|| "timestamp is out of range".to_string())?;
    i64::try_from(nanos).map_err(|_| "timestamp is out of i64 nanosecond range".to_string())
}

/// Decoded timestamp in UTC milliseconds and requested display timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedTimestamp {
    pub utc_nanos: i128,
    pub utc_ms: i64,
    pub iso8601: String,
    pub timezone_offset_secs: i32,
}

/// Best-effort timestamp candidate from epoch guessing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampCandidate {
    pub epoch: TimestampEpoch,
    pub utc_ms: i64,
    pub iso8601: String,
}

/// Convert a native epoch value to UTC nanoseconds.
pub(crate) fn decode_to_utc_nanos(val: &CellValue, epoch: TimestampEpoch) -> Option<i128> {
    let unit = epoch.unit_ns();
    let offset = epoch.offset_to_unix_ns();
    let native_ns = match val {
        CellValue::Int(v) => i128::from(*v).checked_mul(unit)?,
        CellValue::Float(v) => {
            if !v.is_finite() {
                return None;
            }
            let scaled = *v * unit as f64;
            if !scaled.is_finite() {
                return None;
            }
            if scaled >= i128::MAX as f64 || scaled <= i128::MIN as f64 {
                return None;
            }
            scaled.round() as i128
        }
        CellValue::Null | CellValue::Text(_) | CellValue::BlobRef { .. } => return None,
    };
    native_ns.checked_add(offset)
}

/// Convert a UTC nanosecond instant to an exact native epoch integer.
pub(crate) fn utc_nanos_to_native(utc_nanos: i128, epoch: TimestampEpoch) -> Option<i64> {
    let unit = epoch.unit_ns();
    let native_ns = utc_nanos.checked_sub(epoch.offset_to_unix_ns())?;
    if native_ns % unit != 0 {
        return None;
    }
    let native = native_ns / unit;
    i64::try_from(native).ok()
}

/// Decode a cell value using `epoch`, returning UTC milliseconds and an
/// ISO-8601 string rendered in `tz_offset_secs`.
pub fn decode_timestamp(
    val: &CellValue,
    epoch: TimestampEpoch,
    tz_offset_secs: i32,
) -> Option<DecodedTimestamp> {
    let utc_nanos = decode_to_utc_nanos(val, epoch)?;
    let utc_ms_i128 = utc_nanos.div_euclid(NANOS_PER_MILLI);
    let utc_ms = i64::try_from(utc_ms_i128).ok()?;

    let offset = FixedOffset::east_opt(tz_offset_secs)?;
    let secs_i128 = utc_nanos.div_euclid(NANOS_PER_SEC);
    let sub_ns = utc_nanos.rem_euclid(NANOS_PER_SEC) as u32;
    let secs = i64::try_from(secs_i128).ok()?;
    let utc_dt = DateTime::<Utc>::from_timestamp(secs, sub_ns)?;
    let local_dt = utc_dt.with_timezone(&offset);
    let iso8601 = local_dt.to_rfc3339_opts(SecondsFormat::AutoSi, false);

    Some(DecodedTimestamp {
        utc_nanos,
        utc_ms,
        iso8601,
        timezone_offset_secs: tz_offset_secs,
    })
}

fn plausible_window_ms() -> (i64, i64) {
    let start = NaiveDate::from_ymd_opt(1995, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|dt| dt.and_utc().timestamp_millis())
        .unwrap_or(788_918_400_000);
    let end = NaiveDate::from_ymd_opt(2041, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|dt| dt.and_utc().timestamp_millis())
        .unwrap_or(2_240_611_200_000);
    (start, end)
}

/// Guess all epochs under which `val` falls inside the plausible window
/// 1995-01-01 through 2040-12-31 (UTC).
pub fn guess_candidate_epochs(val: &CellValue, tz_offset_secs: i32) -> Vec<TimestampCandidate> {
    let (start_ms, end_ms) = plausible_window_ms();
    let mut out = Vec::new();
    for epoch in TimestampEpoch::ALL {
        if let Some(decoded) = decode_timestamp(val, epoch, tz_offset_secs) {
            if decoded.utc_ms >= start_ms && decoded.utc_ms < end_ms {
                out.push(TimestampCandidate {
                    epoch,
                    utc_ms: decoded.utc_ms,
                    iso8601: decoded.iso8601,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_db_service::BlobRefId;

    const REF_UNIX_SEC: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

    fn assert_ref(val: CellValue, epoch: TimestampEpoch) {
        let decoded = decode_timestamp(&val, epoch, 0).expect("decode");
        assert_eq!(decoded.utc_ms, REF_UNIX_SEC * 1000, "epoch {epoch}");
        assert_eq!(decoded.iso8601, "2025-01-01T00:00:00+00:00");
    }

    #[test]
    fn decodes_all_nine_epochs() {
        assert_ref(CellValue::Int(REF_UNIX_SEC), TimestampEpoch::UnixSec);
        assert_ref(CellValue::Int(REF_UNIX_SEC * 1_000), TimestampEpoch::UnixMs);
        assert_ref(
            CellValue::Int(REF_UNIX_SEC * 1_000_000),
            TimestampEpoch::UnixUs,
        );
        assert_ref(
            CellValue::Int(REF_UNIX_SEC * 1_000_000_000),
            TimestampEpoch::UnixNs,
        );
        assert_ref(
            CellValue::Int(REF_UNIX_SEC - 978_307_200),
            TimestampEpoch::CocoaSec,
        );
        let since_1601_secs = REF_UNIX_SEC + 11_644_473_600;
        assert_ref(
            CellValue::Int(since_1601_secs * 1_000_000),
            TimestampEpoch::WebKitUs,
        );
        assert_ref(
            CellValue::Int(since_1601_secs * 10_000_000),
            TimestampEpoch::WindowsFiletime,
        );
        let dotnet_ticks = 621_355_968_000_000_000i64 + REF_UNIX_SEC * 10_000_000;
        assert_ref(CellValue::Int(dotnet_ticks), TimestampEpoch::DotNetTicks);
        assert_ref(
            CellValue::Int(REF_UNIX_SEC + 2_082_844_800),
            TimestampEpoch::HfsPlusSec,
        );
    }

    #[test]
    fn decodes_cocoa_float_seconds_and_rejects_invalid_cells() {
        let cocoa = CellValue::Float(757_382_400.5);
        let decoded = decode_timestamp(&cocoa, TimestampEpoch::CocoaSec, 28_800).unwrap();
        assert_eq!(decoded.utc_ms, REF_UNIX_SEC * 1000 + 500);
        assert!(decoded.iso8601.starts_with("2025-01-01T08:00:00.5"));
        assert!(decoded.iso8601.ends_with("+08:00"));

        assert!(decode_timestamp(&CellValue::Null, TimestampEpoch::UnixSec, 0).is_none());
        assert!(decode_timestamp(
            &CellValue::Text("oops".to_string()),
            TimestampEpoch::UnixSec,
            0
        )
        .is_none());
        assert!(decode_timestamp(
            &CellValue::BlobRef {
                id: BlobRefId::new("b"),
                len: 1,
                preview_hex: "00".to_string(),
            },
            TimestampEpoch::UnixSec,
            0
        )
        .is_none());
        assert!(decode_timestamp(&CellValue::Float(f64::NAN), TimestampEpoch::UnixSec, 0).is_none());
    }

    #[test]
    fn timezone_switching_changes_iso_but_not_utc_ms() {
        let val = CellValue::Int(REF_UNIX_SEC);
        let plus8 = decode_timestamp(&val, TimestampEpoch::UnixSec, DEFAULT_TZ_OFFSET_SECS).unwrap();
        assert_eq!(plus8.utc_ms, REF_UNIX_SEC * 1000);
        assert_eq!(plus8.iso8601, "2025-01-01T08:00:00+08:00");

        let utc = decode_timestamp(&val, TimestampEpoch::UnixSec, 0).unwrap();
        assert_eq!(utc.utc_ms, REF_UNIX_SEC * 1000);
        assert_eq!(utc.iso8601, "2025-01-01T00:00:00+00:00");

        let minus5 = decode_timestamp(&val, TimestampEpoch::UnixSec, -18_000).unwrap();
        assert_eq!(minus5.utc_ms, REF_UNIX_SEC * 1000);
        assert_eq!(minus5.iso8601, "2024-12-31T19:00:00-05:00");
    }

    #[test]
    fn parses_time_literals_with_timezones_and_fractions() {
        let expected = REF_UNIX_SEC * 1_000_000_000;
        assert_eq!(parse_time_literal("2025-01-01", 0).unwrap(), expected);
        assert_eq!(
            parse_time_literal("2025-01-01", DEFAULT_TZ_OFFSET_SECS).unwrap(),
            (REF_UNIX_SEC - 28_800) * 1_000_000_000
        );
        assert_eq!(
            parse_time_literal("2025-01-01T00:00:00Z", 28_800).unwrap(),
            expected
        );
        assert_eq!(
            parse_time_literal("2025-01-01T08:00:00+08:00", 0).unwrap(),
            expected
        );
        assert_eq!(
            parse_time_literal("2024-12-31T19:00:00-05:00", 0).unwrap(),
            expected
        );
        assert_eq!(
            parse_time_literal("2025-01-01T00:00:00.5Z", 0).unwrap(),
            expected + 500_000_000
        );
        assert!(parse_time_literal("2025-13-40", 0).is_err());
        assert!(parse_time_literal("2025-02-29", 0).is_err());
        assert!(parse_time_literal("2024-02-29", 0).is_ok());
        assert!(parse_time_literal("2025-01-01T25:00:00Z", 0).is_err());
        assert!(parse_time_literal("2025-01-01 00:00:00", 0).is_err());
    }

    #[test]
    fn guesses_plausible_candidate_epochs() {
        let candidates = guess_candidate_epochs(&CellValue::Int(REF_UNIX_SEC), 28_800);
        assert!(candidates
            .iter()
            .any(|c| c.epoch == TimestampEpoch::UnixSec && c.utc_ms == REF_UNIX_SEC * 1000));
        assert!(candidates.iter().all(|c| c.utc_ms >= 788_918_400_000));

        let cocoa = guess_candidate_epochs(
            &CellValue::Int(REF_UNIX_SEC - 978_307_200),
            DEFAULT_TZ_OFFSET_SECS,
        );
        assert!(cocoa.iter().any(|c| c.epoch == TimestampEpoch::CocoaSec));

        let since_1601_secs = REF_UNIX_SEC + 11_644_473_600;
        let filetime = guess_candidate_epochs(
            &CellValue::Int(since_1601_secs * 10_000_000),
            DEFAULT_TZ_OFFSET_SECS,
        );
        assert!(filetime
            .iter()
            .any(|c| c.epoch == TimestampEpoch::WindowsFiletime));

        let none = guess_candidate_epochs(&CellValue::Text("nope".to_string()), 28_800);
        assert!(none.is_empty());
    }
}
