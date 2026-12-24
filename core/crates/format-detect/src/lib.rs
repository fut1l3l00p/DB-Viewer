//! Three-stage file format detection pipeline (extension-independent):
//! 1. Magic bytes match
//! 2. Header / structural validation
//! 3. Heuristic & encryption detection + forensic format metadata

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use futileviewer_model::{Confidence, EncryptionHint, FormatDetectionResult, FormatMetadata};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const BPLIST_MAGIC: &[u8; 8] = b"bplist00";
/// LevelDB SSTable 8-byte trailer magic (little-endian 0xdb4775248b80fb57).
const LEVELDB_SST_MAGIC: [u8; 8] = [0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb];
const SAMPLE_HEAD_BYTES: usize = 4096;
const SAMPLE_TAIL_BYTES: usize = 64;

/// Detect a file's format from disk using only read-only sampling.
pub fn detect_file(path: &Path) -> io::Result<FormatDetectionResult> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let head_len = (len as usize).min(SAMPLE_HEAD_BYTES);
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head)?;

    let mut tail = Vec::new();
    if len > SAMPLE_TAIL_BYTES as u64 {
        file.seek(SeekFrom::End(-(SAMPLE_TAIL_BYTES as i64)))?;
        tail.resize(SAMPLE_TAIL_BYTES, 0);
        file.read_exact(&mut tail)?;
    } else {
        tail.extend_from_slice(&head);
    }

    let has_crc_companion = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|name| path.with_file_name(format!("{name}.crc")).exists())
        .unwrap_or(false);
    let has_wal_companion = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|name| path.with_file_name(format!("{name}-wal")).exists())
        .unwrap_or(false);

    Ok(detect_bytes(
        &head,
        &tail,
        len,
        has_wal_companion,
        has_crc_companion,
    ))
}

/// Pure detection pipeline over sampled head/tail bytes (ideal for unit tests and in-memory BLOBs).
pub fn detect_bytes(
    head: &[u8],
    tail: &[u8],
    total_len: u64,
    has_wal_companion: bool,
    has_crc_companion: bool,
) -> FormatDetectionResult {
    // ---- Stage 1 & 2: Magic bytes + Header structure validation ----

    // 1. SQLite 3
    if head.len() >= 100 && &head[..16] == SQLITE_MAGIC {
        let page_size_raw = u16::from_be_bytes([head[16], head[17]]);
        let page_size_valid =
            page_size_raw == 1 || (page_size_raw >= 512 && page_size_raw.is_power_of_two());
        let confidence = if page_size_valid {
            Confidence::Certain
        } else {
            Confidence::High
        };
        return FormatDetectionResult {
            format_id: "sqlite3".to_string(),
            confidence,
            encryption: None,
            metadata: metadata_for("sqlite3"),
        };
    }

    // 2. Binary plist (bplist00)
    if head.len() >= 8 && &head[..8] == BPLIST_MAGIC {
        let trailer_valid = total_len >= 40 && tail.len() >= 32;
        return FormatDetectionResult {
            format_id: "bplist00".to_string(),
            confidence: if trailer_valid {
                Confidence::Certain
            } else {
                Confidence::High
            },
            encryption: None,
            metadata: metadata_for("bplist00"),
        };
    }

    // 3. LevelDB SSTable (.ldb / .sst)
    if tail.len() >= 8 && tail[tail.len() - 8..] == LEVELDB_SST_MAGIC {
        return FormatDetectionResult {
            format_id: "leveldb".to_string(),
            confidence: Confidence::Certain,
            encryption: None,
            metadata: metadata_for("leveldb"),
        };
    }

    // 3b. Windows Recycle Bin $I metadata (V1 fixed 544 bytes / V2 path-length prefixed)
    if recycle_bin_version(head, total_len).is_some() {
        return FormatDetectionResult {
            format_id: "recycle_bin_i".to_string(),
            confidence: Confidence::Certain,
            encryption: None,
            metadata: metadata_for("recycle_bin_i"),
        };
    }

    // 4. Realm database ("T-DB" magic at offset 16..20 in 24-byte header)
    if head.len() >= 24 && &head[16..20] == b"T-DB" {
        return FormatDetectionResult {
            format_id: "realm".to_string(),
            confidence: Confidence::Certain,
            encryption: None,
            metadata: metadata_for("realm"),
        };
    }

    // 5. XML plist / generic XML / JSON
    if let Ok(text) = std::str::from_utf8(head) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with("<?xml")
            || trimmed.starts_with("<!DOCTYPE plist")
            || trimmed.starts_with("<plist")
        {
            if trimmed.contains("<plist") || trimmed.contains("DTD PLIST") {
                return FormatDetectionResult {
                    format_id: "xml_plist".to_string(),
                    confidence: Confidence::Certain,
                    encryption: None,
                    metadata: metadata_for("xml_plist"),
                };
            }
            return FormatDetectionResult {
                format_id: "xml".to_string(),
                confidence: Confidence::High,
                encryption: None,
                metadata: metadata_for("xml"),
            };
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('[')) && looks_like_json(trimmed) {
            return FormatDetectionResult {
                format_id: "json".to_string(),
                confidence: Confidence::High,
                encryption: None,
                metadata: metadata_for("json"),
            };
        }
    }

    // ---- Stage 3: Heuristics & Encryption Detection ----

    // 6. MMKV detection (modern MMKV sentinel `ff ff ff 07` at offset 4..8, or 4-byte LE actual_size + .crc)
    if head.len() >= 8 {
        let has_mmkv_sentinel = head[4..8] == [0xff, 0xff, 0xff, 0x07];
        if has_mmkv_sentinel {
            return FormatDetectionResult {
                format_id: "mmkv".to_string(),
                confidence: Confidence::Certain,
                encryption: None,
                metadata: metadata_for("mmkv"),
            };
        }
        let declared = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as u64;
        if has_crc_companion {
            let entropy = shannon_entropy(head);
            if entropy >= 7.5 && total_len >= 64 {
                return FormatDetectionResult {
                    format_id: "mmkv".to_string(),
                    confidence: Confidence::Medium,
                    encryption: Some(EncryptionHint {
                        scheme: "mmkv_aes_cfb".to_string(),
                        message: "检测到同名 .crc 校验文件且主体高熵，疑似 AES-CFB 加密的 MMKV 文件（需提供 cryptKey）".to_string(),
                        requires_key: true,
                    }),
                    metadata: metadata_for("mmkv"),
                };
            }
            if declared > 0 && declared + 4 <= total_len {
                return FormatDetectionResult {
                    format_id: "mmkv".to_string(),
                    confidence: Confidence::High,
                    encryption: None,
                    metadata: metadata_for("mmkv"),
                };
            }
        }
    }

    // 7. Encrypted SQLite / SQLCipher heuristic
    // High Shannon entropy + page-aligned size (multiple of 1024 or 4096) and >= 4096 bytes
    if total_len >= 4096 && total_len.is_multiple_of(1024) && !head.is_empty() {
        let entropy = shannon_entropy(head);
        if entropy >= 7.6 {
            let confidence = if has_wal_companion {
                Confidence::High
            } else {
                Confidence::Medium
            };
            return FormatDetectionResult {
                format_id: "sqlcipher_suspected".to_string(),
                confidence,
                encryption: Some(EncryptionHint {
                    scheme: "sqlcipher".to_string(),
                    message: "文件高熵且按页大小（1024/4096 字节）对齐，疑似 SQLCipher 加密数据库（请提供密钥/参数或调用密钥推导插件）".to_string(),
                    requires_key: true,
                }),
                metadata: metadata_for("sqlcipher_suspected"),
            };
        }
    }

    // 8. Plain UTF-8 text / log fallback
    if !head.is_empty() && looks_like_text(head) {
        return FormatDetectionResult {
            format_id: "text_log".to_string(),
            confidence: Confidence::Medium,
            encryption: None,
            metadata: metadata_for("text_log"),
        };
    }

    // 9. Unknown binary -> Hex fallback
    FormatDetectionResult {
        format_id: "unknown_binary".to_string(),
        confidence: Confidence::Low,
        encryption: None,
        metadata: metadata_for("unknown_binary"),
    }
}

fn recycle_bin_version(head: &[u8], total_len: u64) -> Option<u64> {
    if head.len() < 8 {
        return None;
    }
    let version = u64::from_le_bytes([
        head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
    ]);
    match version {
        1 => {
            if head.len() < 24 || total_len != 544 {
                return None;
            }
            if utf16le_path_sane(&head[24..]) {
                Some(1)
            } else {
                None
            }
        }
        2 => {
            if head.len() < 28 {
                return None;
            }
            let chars = u32::from_le_bytes([head[24], head[25], head[26], head[27]]) as u64;
            if (1..=32768).contains(&chars)
                && 28u64.saturating_add(chars.saturating_mul(2)) == total_len
                && utf16le_path_sane(&head[28..])
            {
                Some(2)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn utf16le_path_sane(bytes: &[u8]) -> bool {
    let usable = bytes.len() & !1;
    if usable < 2 {
        return false;
    }
    let mut units = Vec::new();
    let (chunks, _) = bytes[..usable].as_chunks::<2>();
    for chunk in chunks {
        let unit = u16::from_le_bytes(*chunk);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let Ok(decoded) = String::from_utf16(&units) else {
        return false;
    };
    !decoded.is_empty()
        && decoded
            .chars()
            .all(|character| !character.is_control() || character == '\t')
}

fn looks_like_json(trimmed: &str) -> bool {
    let mut non_ws = trimmed.chars().filter(|c| !c.is_whitespace());
    matches!(
        (non_ws.next(), non_ws.next()),
        (Some('{'), Some('"') | Some('}'))
            | (
                Some('['),
                Some('{')
                    | Some('[')
                    | Some('"')
                    | Some(']')
                    | Some('0'..='9')
                    | Some('-')
                    | Some('t')
                    | Some('f')
                    | Some('n')
            )
    )
}

fn looks_like_text(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let control = s
        .bytes()
        .filter(|&b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        .count();
    control == 0
}

/// Compute Shannon entropy (bits per byte, range 0.0..=8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Static forensic metadata catalog in Chinese.
pub fn metadata_for(format_id: &str) -> FormatMetadata {
    match format_id {
        "sqlite3" => FormatMetadata {
            format_id: "sqlite3".to_string(),
            display_name: "SQLite 3 数据库".to_string(),
            platforms: vec!["Android".into(), "iOS".into(), "macOS".into(), "Windows".into(), "Linux".into()],
            forensic_notes: "移动端与桌面端最常见的嵌入式关系数据库；支持检查主库与 WAL 差异、页级 freelist 与未分配空间残留。".to_string(),
            spec_url: Some("https://www.sqlite.org/fileformat2.html".to_string()),
        },
        "sqlcipher_suspected" => FormatMetadata {
            format_id: "sqlcipher_suspected".to_string(),
            display_name: "疑似 SQLCipher 加密数据库".to_string(),
            platforms: vec!["Android".into(), "iOS".into(), "Windows".into(), "macOS".into()],
            forensic_notes: "常见于微信（EnMicroMsg.db / WCDB）、QQ/NTQQ 等加密库；需提供密钥与 KDF 参数后解密只读查看。".to_string(),
            spec_url: Some("https://www.zetetic.net/sqlcipher/design/".to_string()),
        },
        "bplist00" => FormatMetadata {
            format_id: "bplist00".to_string(),
            display_name: "Apple 二进制属性列表 (bplist00)".to_string(),
            platforms: vec!["iOS".into(), "macOS".into()],
            forensic_notes: "常用于保存应用偏好设置、系统状态、Safari 书签/下载记录及 NSKeyedArchiver 序列化对象。".to_string(),
            spec_url: Some("https://opensource.apple.com/source/CF/CF-1153.18/CFBinaryPList.c".to_string()),
        },
        "xml_plist" => FormatMetadata {
            format_id: "xml_plist".to_string(),
            display_name: "Apple XML 属性列表 (plist)".to_string(),
            platforms: vec!["iOS".into(), "macOS".into()],
            forensic_notes: "明文 XML 格式的 Apple 属性列表，常保存系统配置、启动项与应用元数据。".to_string(),
            spec_url: Some("https://www.apple.com/DTDs/PropertyList-1.0.dtd".to_string()),
        },
        "leveldb" => FormatMetadata {
            format_id: "leveldb".to_string(),
            display_name: "LevelDB SSTable / KV 存储".to_string(),
            platforms: vec!["Windows".into(), "macOS".into(), "Linux".into(), "Android".into()],
            forensic_notes: "常见于 Chrome/Edge/Electron IndexedDB 与 LocalStorage，按 LSM-Tree 组织，可能保留历史覆盖或删除标记。".to_string(),
            spec_url: Some("https://github.com/google/leveldb/blob/main/doc/table_format.md".to_string()),
        },
        "mmkv" => FormatMetadata {
            format_id: "mmkv".to_string(),
            display_name: "腾讯 MMKV 键值存储".to_string(),
            platforms: vec!["Android".into(), "iOS".into()],
            forensic_notes: "微信及大量国产移动 App 使用的 mmap Protobuf 追加式 KV 存储，可能包含覆盖前的历史记录。".to_string(),
            spec_url: Some("https://github.com/Tencent/MMKV".to_string()),
        },
        "realm" => FormatMetadata {
            format_id: "realm".to_string(),
            display_name: "Realm 移动数据库".to_string(),
            platforms: vec!["Android".into(), "iOS".into()],
            forensic_notes: "移动应用嵌入式对象数据库，规划通过独立 Realm 插件（基于 realm-core）接入解析。".to_string(),
            spec_url: Some("https://github.com/realm/realm-core".to_string()),
        },
        "json" => FormatMetadata {
            format_id: "json".to_string(),
            display_name: "JSON 结构化文档".to_string(),
            platforms: vec!["跨平台".into()],
            forensic_notes: "常见于浏览器配置（Preferences/Bookmarks）、应用缓存与导出日志。".to_string(),
            spec_url: Some("https://datatracker.ietf.org/doc/html/rfc8259".to_string()),
        },
        "xml" => FormatMetadata {
            format_id: "xml".to_string(),
            display_name: "XML 结构化文档".to_string(),
            platforms: vec!["Android".into(), "Windows".into(), "跨平台".into()],
            forensic_notes: "常见于 Android SharedPreferences 与应用配置文件。".to_string(),
            spec_url: Some("https://www.w3.org/TR/xml/".to_string()),
        },
        "text_log" => FormatMetadata {
            format_id: "text_log".to_string(),
            display_name: "纯文本 / 日志文件".to_string(),
            platforms: vec!["跨平台".into()],
            forensic_notes: "可读文本或日志流，支持编码查看、行级浏览与字节搜索。".to_string(),
            spec_url: None,
        },
        "recycle_bin_i" => FormatMetadata {
            format_id: "recycle_bin_i".to_string(),
            display_name: "Windows 回收站 $I 元数据".to_string(),
            platforms: vec!["Windows".into()],
            forensic_notes: "记录被删除文件的原始路径、原始大小与删除时间（FILETIME），配合同目录 $R 数据文件可定位并还原被删文件。".to_string(),
            spec_url: None,
        },
        _ => FormatMetadata {
            format_id: "unknown_binary".to_string(),
            display_name: "未知二进制文件（Hex 视图）".to_string(),
            platforms: vec!["跨平台".into()],
            forensic_notes: "未匹配已知魔数或结构特征，已自动降级为只读 Hex 视图与原始字节搜索。".to_string(),
            spec_url: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sqlite_header() {
        let mut buf = vec![0u8; 100];
        buf[..16].copy_from_slice(SQLITE_MAGIC);
        buf[16..18].copy_from_slice(&4096u16.to_be_bytes());
        let res = detect_bytes(&buf, &buf, 4096, false, false);
        assert_eq!(res.format_id, "sqlite3");
        assert_eq!(res.confidence, Confidence::Certain);
        assert!(res.encryption.is_none());
    }

    #[test]
    fn detects_bplist_and_xml_plist() {
        let mut bplist = vec![0u8; 64];
        bplist[..8].copy_from_slice(BPLIST_MAGIC);
        let res = detect_bytes(&bplist, &bplist, 64, false, false);
        assert_eq!(res.format_id, "bplist00");
        assert_eq!(res.confidence, Confidence::Certain);

        let xml = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>";
        let res = detect_bytes(xml, xml, xml.len() as u64, false, false);
        assert_eq!(res.format_id, "xml_plist");
    }

    #[test]
    fn detects_suspected_sqlcipher() {
        // High-entropy 4096-byte buffer
        let mut data = vec![0u8; 4096];
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for b in &mut data {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        let res = detect_bytes(&data, &data[4032..], 4096, true, false);
        assert_eq!(res.format_id, "sqlcipher_suspected");
        assert!(res.encryption.is_some());
        assert_eq!(res.confidence, Confidence::High);
    }

    #[test]
    fn detects_json_and_leveldb() {
        let json = br#"{"hello": "world", "ts": 1700000000}"#;
        let res = detect_bytes(json, json, json.len() as u64, false, false);
        assert_eq!(res.format_id, "json");

        let mut sst = vec![0u8; 64];
        sst[56..64].copy_from_slice(&LEVELDB_SST_MAGIC);
        let res = detect_bytes(&sst, &sst, 64, false, false);
        assert_eq!(res.format_id, "leveldb");
        assert_eq!(res.confidence, Confidence::Certain);
    }

    #[test]
    fn detects_recycle_bin_v1_and_v2() {
        // V1: fixed 544-byte layout, version 1, path at offset 24 as UTF-16LE.
        let mut v1 = vec![0u8; 544];
        v1[..8].copy_from_slice(&1u64.to_le_bytes());
        v1[8..16].copy_from_slice(&1234u64.to_le_bytes());
        v1[16..24].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
        let utf16: Vec<u16> = "C:\\Temp\\note.txt".encode_utf16().collect();
        for (index, unit) in utf16.iter().enumerate() {
            let offset = 24 + index * 2;
            v1[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let res = detect_bytes(&v1, &v1, 544, false, false);
        assert_eq!(res.format_id, "recycle_bin_i");
        assert_eq!(res.confidence, Confidence::Certain);
        assert_eq!(res.metadata.display_name, "Windows 回收站 $I 元数据");

        // V2: version 2 with path char count at offset 24.
        let path = "C:\\Users\\demo\\secret.txt";
        let chars = path.encode_utf16().count() as u32;
        let mut v2 = vec![0u8; 28 + chars as usize * 2];
        v2[..8].copy_from_slice(&2u64.to_le_bytes());
        v2[8..16].copy_from_slice(&4096u64.to_le_bytes());
        v2[16..24].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
        v2[24..28].copy_from_slice(&chars.to_le_bytes());
        for (index, unit) in path.encode_utf16().enumerate() {
            let offset = 28 + index * 2;
            v2[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let total = v2.len() as u64;
        let res = detect_bytes(&v2, &v2, total, false, false);
        assert_eq!(res.format_id, "recycle_bin_i");
        assert_eq!(res.confidence, Confidence::Certain);

        // Version 1 with a mismatched total length must not be misdetected.
        let res = detect_bytes(&v1, &v1, 500, false, false);
        assert_ne!(res.format_id, "recycle_bin_i");

        // Version 2 with matching length but implausible UTF-16LE path bytes
        // (control characters / invalid surrogates) must not be misdetected.
        let chars = 8u32;
        let mut bogus_v2 = vec![0u8; 28 + chars as usize * 2];
        bogus_v2[..8].copy_from_slice(&2u64.to_le_bytes());
        bogus_v2[8..16].copy_from_slice(&4096u64.to_le_bytes());
        bogus_v2[16..24].copy_from_slice(&0u64.to_le_bytes());
        bogus_v2[24..28].copy_from_slice(&chars.to_le_bytes());
        for offset in (28..28 + chars as usize * 2).step_by(2) {
            bogus_v2[offset..offset + 2].copy_from_slice(&0x0001u16.to_le_bytes());
        }
        let total = bogus_v2.len() as u64;
        let res = detect_bytes(&bogus_v2, &bogus_v2, total, false, false);
        assert_ne!(res.format_id, "recycle_bin_i");
    }
}
