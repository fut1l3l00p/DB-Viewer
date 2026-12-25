//! Independent-process JSON-RPC 2.0 plugin host over stdio (`Content-Length` framing).
//!
//! Isolates copyleft format parsers (Berkeley DB AGPL, libesedb LGPL), heavy
//! C++ engines (Realm), key-derivation helpers (WeChat/QQ/WhatsApp), and
//! per-App timeline plugins in separate OS processes.
//!
//! Enforces strict header/frame size limits and per-call timeouts to prevent
//! hanging or misbehaving plugins from blocking the host or causing OOM.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Manifest (`manifest.json`) describing an installed out-of-process plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String, // "format" | "decoder" | "key_helper" | "app_timeline"
    pub license: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default)]
    pub description_zh: String,
    /// Optional SHA-256 hex digest pinning the plugin entry script/binary (`entry` or `args[0]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional relative path to the file verified against `sha256`. Defaults to the executed script/binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// Optional SHA-256 pins for additional helper/SDK files inside `root_dir` (N-51).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files_sha256: BTreeMap<String, String>,
    #[serde(skip)]
    pub root_dir: PathBuf,
}

/// Integrity verification result for a plugin manifest's optional `sha256` pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PluginIntegrityStatus {
    Verified {
        file: String,
        sha256: String,
        /// `"entry_only"` (imported modules not pinned) or `"entry_and_helpers"`.
        #[serde(default = "default_entry_only_scope")]
        scope: String,
    },
    Unconfigured,
    Mismatch {
        file: String,
        expected: String,
        actual: String,
    },
    MissingEntry {
        file: String,
        reason: String,
    },
}

fn default_entry_only_scope() -> String {
    "entry_only".to_string()
}

struct VerifiedSpawnTarget {
    command: PathBuf,
    args: Vec<String>,
}

/// Structured status for plugin runtime resolution (replaces string-prefix matching).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginRuntimeStatus {
    Available,
    SkippedIntegrityFailed,
    #[default]
    Unavailable,
    PathInvalid,
}

/// Runtime binary availability and version probe result for a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRuntimeInfo {
    pub command: String,
    pub available: bool,
    #[serde(default)]
    pub status: PluginRuntimeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Combined manifest, integrity check, and runtime probe report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInspectReport {
    pub manifest: PluginManifest,
    pub integrity: PluginIntegrityStatus,
    pub runtime: PluginRuntimeInfo,
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn is_known_interpreter(cmd_name: &str) -> bool {
    let cleaned = cmd_name.trim().trim_end_matches([' ', '.']);
    let base = Path::new(cleaned)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cleaned)
        .trim_end_matches([' ', '.'])
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    stem.starts_with("python")
        || matches!(
            stem,
            "py" | "node"
                | "deno"
                | "bun"
                | "ruby"
                | "perl"
                | "sh"
                | "bash"
                | "dash"
                | "zsh"
                | "cmd"
                | "pwsh"
                | "powershell"
                | "php"
                | "lua"
                | "tclsh"
        )
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_pinned_helpers(
    manifest: &PluginManifest,
    root_canon: &Path,
) -> Option<PluginIntegrityStatus> {
    for (rel, expected_raw) in &manifest.files_sha256 {
        let expected = expected_raw.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&expected) {
            return Some(PluginIntegrityStatus::Mismatch {
                file: rel.clone(),
                expected,
                actual: "<invalid sha256 format>".to_string(),
            });
        }
        let helper_path = manifest.root_dir.join(rel);
        let helper_canon = match fs::canonicalize(&helper_path) {
            Ok(p) => p,
            Err(e) => {
                return Some(PluginIntegrityStatus::MissingEntry {
                    file: rel.clone(),
                    reason: format!("helper file not found: {e}"),
                });
            }
        };
        if !helper_canon.starts_with(root_canon) {
            return Some(PluginIntegrityStatus::MissingEntry {
                file: rel.clone(),
                reason: "helper path escapes plugin directory".to_string(),
            });
        }
        match sha256_file_hex(&helper_canon) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => {
                return Some(PluginIntegrityStatus::Mismatch {
                    file: rel.clone(),
                    expected,
                    actual,
                });
            }
            Err(reason) => {
                return Some(PluginIntegrityStatus::MissingEntry {
                    file: rel.clone(),
                    reason,
                });
            }
        }
    }
    None
}

fn locate_interpreter_script_arg(args: &[String]) -> Result<usize, String> {
    for (idx, arg) in args.iter().enumerate() {
        let trimmed = arg.trim();
        let lower = trimmed.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-c" | "-m"
                | "-e"
                | "-r"
                | "--eval"
                | "--command"
                | "--print"
                | "-p"
                | "/c"
                | "/k"
                | "-encodedcommand"
                | "-enc"
        ) {
            return Err(format!(
                "inline interpreter flag '{trimmed}' is not allowed when sha256 pinning is enabled"
            ));
        }
        if matches!(
            trimmed,
            "-u" | "-B" | "-E" | "-s" | "-S" | "-O" | "-OO" | "-I" | "-q" | "--no-warnings"
        ) {
            continue;
        }
        if trimmed.starts_with('-') || (cfg!(windows) && trimmed.starts_with('/')) {
            return Err(format!(
                "unsupported flag '{trimmed}' before script path when sha256 pinning is enabled"
            ));
        }
        return Ok(idx);
    }
    Err("no script argument found for pinned interpreter plugin".to_string())
}

/// Detect a bare interpreter file dropped directly inside `root_dir` (e.g. `python` or
/// `python.exe`), which would shadow the system interpreter on PATH / Win32 CreateProcess (N-54).
fn find_interpreter_shadow_in_root(root_dir: &Path, cmd_name: &str) -> Option<String> {
    let target_lower = cmd_name.trim().to_ascii_lowercase();
    let target_stem = target_lower.strip_suffix(".exe").unwrap_or(&target_lower);
    let entries = fs::read_dir(root_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let name = name_os.to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        let matched = if cfg!(windows) {
            lower == target_lower
                || lower == format!("{target_stem}.exe")
                || lower == format!("{target_stem}.cmd")
                || lower == format!("{target_stem}.bat")
                || lower == format!("{target_stem}.com")
        } else {
            name == cmd_name.trim()
        };
        if matched {
            return Some(name);
        }
    }
    None
}

fn has_pinned_hash_for_canon_path(manifest: &PluginManifest, target_canon: &Path) -> bool {
    manifest.files_sha256.keys().any(|rel| {
        fs::canonicalize(manifest.root_dir.join(rel))
            .map(|p| p == target_canon)
            .unwrap_or(false)
    })
}

#[derive(Debug)]
struct ResolvedCommand {
    canon: PathBuf,
    inside_plugin_root: bool,
}

/// Detect Windows NTFS Alternate Data Stream (`:`) suffixes outside a valid
/// leading drive-letter prefix (`C:\...` or `\\?\C:\...`).
///
/// Boundary note on Windows 8.3 short names: `resolve_command_path` calls
/// `fs::canonicalize`, which resolves existing 8.3 aliases to their canonical
/// long paths on NTFS volumes. Manifests should still always use canonical
/// long relative paths in `command`, `entry`, and `files_sha256` because
/// short-name generation varies per volume/OS configuration.
fn has_ntfs_ads_syntax(raw: &str) -> bool {
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(raw);
    let mut skipped_drive = false;
    for seg in stripped.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if !skipped_drive
            && seg.len() == 2
            && seg.as_bytes()[0].is_ascii_alphabetic()
            && seg.as_bytes()[1] == b':'
        {
            skipped_drive = true;
            continue;
        }
        skipped_drive = true;
        if seg.contains(':') {
            return true;
        }
    }
    false
}

fn has_noncanonical_command_alias(raw: &str) -> bool {
    if raw != raw.trim() {
        return true;
    }
    if cfg!(windows) && has_ntfs_ads_syntax(raw) {
        return true;
    }
    raw.split(['/', '\\']).any(|seg| {
        !seg.is_empty() && seg != "." && seg != ".." && (seg.ends_with('.') || seg.ends_with(' '))
    })
}

/// Resolve `manifest.command` consistently for integrity checks, runtime probing, and spawning:
/// - Rejects non-canonical leading/trailing whitespace, trailing-dot path aliases (N-63),
///   and on Windows NTFS Alternate Data Stream (`:`) syntax.
/// - Bare interpreter names resolve strictly from system PATH and reject shadows in `root_dir` (N-54).
/// - Relative paths containing separators resolve against `manifest.root_dir`, never host CWD (N-55).
/// - Absolute paths are canonicalized directly (note: on NTFS, `canonicalize` resolves existing
///   8.3 short names, so manifests must still pin canonical long paths).
fn resolve_command_path(
    manifest: &PluginManifest,
    root_canon: Option<&Path>,
) -> Result<ResolvedCommand, (String, bool)> {
    let raw_cmd = manifest.command.as_str();
    let cmd_name = raw_cmd.trim();
    if cmd_name.is_empty() {
        return Err(("manifest command is empty".to_string(), false));
    }
    if has_noncanonical_command_alias(raw_cmd) {
        return Err((
            format!(
                "non-canonical command path '{raw_cmd}' (leading/trailing space or dot) is rejected"
            ),
            true,
        ));
    }
    let cmd_path = Path::new(cmd_name);
    let is_bare = cmd_path.components().count() == 1 && !cmd_path.is_absolute();
    let is_interp = is_known_interpreter(cmd_name);

    let raw_resolved = if is_bare {
        if is_interp {
            if let Some(shadow) = find_interpreter_shadow_in_root(&manifest.root_dir, cmd_name) {
                return Err((
                    format!(
                        "interpreter shadow '{shadow}' found inside plugin directory; refusing to execute unpinned local interpreter"
                    ),
                    true,
                ));
            }
            find_command_on_path(cmd_name).ok_or_else(|| {
                (
                    format!("runtime/executable '{cmd_name}' not found on PATH"),
                    false,
                )
            })?
        } else {
            let rel_in_root = manifest.root_dir.join(cmd_name);
            if rel_in_root.is_file() {
                rel_in_root
            } else {
                find_command_on_path(cmd_name)
                    .ok_or_else(|| (format!("runtime/executable '{cmd_name}' not found"), false))?
            }
        }
    } else if cmd_path.is_absolute() {
        if !cmd_path.is_file() {
            return Err((format!("runtime/executable '{cmd_name}' not found"), false));
        }
        cmd_path.to_path_buf()
    } else {
        // Relative path containing directory separators (e.g. `bin/python.exe`) resolves
        // against `manifest.root_dir`, NOT the host process CWD (N-55).
        let joined = manifest.root_dir.join(cmd_path);
        if !joined.is_file() {
            return Err((
                format!("relative command '{cmd_name}' not found under plugin directory"),
                false,
            ));
        }
        joined
    };

    let canon = fs::canonicalize(&raw_resolved)
        .map_err(|e| (format!("failed to canonicalize command: {e}"), false))?;
    let inside_plugin_root = root_canon.map(|rc| canon.starts_with(rc)).unwrap_or(false);

    // Reject relative command paths that traverse outside `root_dir`.
    if !is_bare && !cmd_path.is_absolute() && root_canon.is_some() && !inside_plugin_root {
        return Err((
            format!("relative command '{cmd_name}' escapes plugin directory"),
            true,
        ));
    }

    // Even if PATH contained `manifest.root_dir`, refuse bare interpreter resolving inside it.
    if is_bare && is_interp && inside_plugin_root {
        return Err((
            format!(
                "bare interpreter '{cmd_name}' resolved inside plugin directory; refusing unpinned local interpreter"
            ),
            true,
        ));
    }

    Ok(ResolvedCommand {
        canon,
        inside_plugin_root,
    })
}

/// Verify a plugin manifest's optional `sha256` (and optional `files_sha256`) pins
/// against the **actual** canonicalized execution target, returning the bound spawn
/// command/args to eliminate TOCTOU/argument mismatch bypasses (N-51).
fn verify_plugin_integrity_with_target(
    manifest: &PluginManifest,
) -> (PluginIntegrityStatus, Option<VerifiedSpawnTarget>) {
    let has_entry_pin = manifest.sha256.is_some();
    let has_helper_pins = !manifest.files_sha256.is_empty();
    if !has_entry_pin && !has_helper_pins {
        return (PluginIntegrityStatus::Unconfigured, None);
    }

    let root_canon = match fs::canonicalize(&manifest.root_dir) {
        Ok(p) => p,
        Err(e) => {
            return (
                PluginIntegrityStatus::MissingEntry {
                    file: manifest.entry.clone().unwrap_or_default(),
                    reason: format!("plugin root_dir unreadable: {e}"),
                },
                None,
            );
        }
    };

    if let Some(helper_err) = verify_pinned_helpers(manifest, &root_canon) {
        return (helper_err, None);
    }

    let Some(expected_raw) = manifest.sha256.as_deref() else {
        // Only helper pins configured: resolve the actual command first (rejecting
        // non-canonical aliases, missing executables, bare interpreter shadows, and
        // unpinned bundled interpreters inside `root_dir`, N-63).
        let resolved_cmd = match resolve_command_path(manifest, Some(&root_canon)) {
            Ok(rc) => rc,
            Err((reason, true)) => {
                return (
                    PluginIntegrityStatus::Mismatch {
                        file: manifest.command.clone(),
                        expected: "system PATH interpreter (or pinned bundled executable)"
                            .to_string(),
                        actual: reason,
                    },
                    None,
                );
            }
            Err((reason, false)) => {
                return (
                    PluginIntegrityStatus::MissingEntry {
                        file: manifest.command.clone(),
                        reason,
                    },
                    None,
                );
            }
        };
        let is_interp = is_known_interpreter(&manifest.command)
            || is_known_interpreter(&resolved_cmd.canon.to_string_lossy());
        if is_interp
            && resolved_cmd.inside_plugin_root
            && !has_pinned_hash_for_canon_path(manifest, &resolved_cmd.canon)
        {
            return (
                PluginIntegrityStatus::Mismatch {
                    file: manifest.command.clone(),
                    expected: "sha256 pin in manifest.files_sha256".to_string(),
                    actual: "unpinned interpreter inside plugin directory".to_string(),
                },
                None,
            );
        }
        return (
            PluginIntegrityStatus::Verified {
                file: "(helpers)".to_string(),
                sha256: String::new(),
                scope: "helpers_only".to_string(),
            },
            Some(VerifiedSpawnTarget {
                command: resolved_cmd.canon,
                args: manifest.args.clone(),
            }),
        );
    };

    let expected = expected_raw.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return (
            PluginIntegrityStatus::Mismatch {
                file: manifest.entry.clone().unwrap_or_default(),
                expected,
                actual: "<invalid sha256 format>".to_string(),
            },
            None,
        );
    }

    let scope = if has_helper_pins {
        "entry_and_helpers".to_string()
    } else {
        "entry_only".to_string()
    };

    let resolved_cmd = match resolve_command_path(manifest, Some(&root_canon)) {
        Ok(rc) => rc,
        Err((reason, is_security_mismatch)) => {
            if is_security_mismatch {
                return (
                    PluginIntegrityStatus::Mismatch {
                        file: manifest.command.clone(),
                        expected: "system PATH interpreter (or pinned bundled executable)"
                            .to_string(),
                        actual: reason,
                    },
                    None,
                );
            }
            return (
                PluginIntegrityStatus::MissingEntry {
                    file: manifest.command.clone(),
                    reason,
                },
                None,
            );
        }
    };
    let cmd_canon = resolved_cmd.canon;

    if is_known_interpreter(&manifest.command) {
        // N-54: An interpreter located inside `manifest.root_dir` (e.g. bundled `bin/python.exe`)
        // must itself be explicitly pinned in `manifest.files_sha256`.
        if resolved_cmd.inside_plugin_root && !has_pinned_hash_for_canon_path(manifest, &cmd_canon)
        {
            return (
                PluginIntegrityStatus::Mismatch {
                    file: manifest.command.clone(),
                    expected: "sha256 pin in manifest.files_sha256".to_string(),
                    actual: "unpinned interpreter inside plugin directory".to_string(),
                },
                None,
            );
        }
        let script_idx = match locate_interpreter_script_arg(&manifest.args) {
            Ok(i) => i,
            Err(reason) => {
                return (
                    PluginIntegrityStatus::MissingEntry {
                        file: manifest.entry.clone().unwrap_or_default(),
                        reason,
                    },
                    None,
                );
            }
        };
        let actual_arg = manifest.args[script_idx].clone();
        let actual_path = manifest.root_dir.join(&actual_arg);
        let actual_canon = match fs::canonicalize(&actual_path) {
            Ok(p) => p,
            Err(e) => {
                return (
                    PluginIntegrityStatus::MissingEntry {
                        file: actual_arg,
                        reason: format!("script file not found: {e}"),
                    },
                    None,
                );
            }
        };
        if !actual_canon.starts_with(&root_canon) {
            return (
                PluginIntegrityStatus::MissingEntry {
                    file: actual_arg,
                    reason: "script path escapes plugin directory".to_string(),
                },
                None,
            );
        }
        if let Some(ref entry_rel) = manifest.entry {
            let entry_path = manifest.root_dir.join(entry_rel);
            let entry_canon = match fs::canonicalize(&entry_path) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        PluginIntegrityStatus::MissingEntry {
                            file: entry_rel.clone(),
                            reason: format!("entry file not found: {e}"),
                        },
                        None,
                    );
                }
            };
            if !entry_canon.starts_with(&root_canon) {
                return (
                    PluginIntegrityStatus::MissingEntry {
                        file: entry_rel.clone(),
                        reason: "entry path escapes plugin directory".to_string(),
                    },
                    None,
                );
            }
            if entry_canon != actual_canon {
                return (
                    PluginIntegrityStatus::Mismatch {
                        file: actual_arg.clone(),
                        expected: format!("entry '{entry_rel}'"),
                        actual: format!("executed script '{actual_arg}' does not match entry"),
                    },
                    None,
                );
            }
        }
        match sha256_file_hex(&actual_canon) {
            Ok(actual) if actual == expected => {
                let mut bound_args = manifest.args.clone();
                bound_args[script_idx] = actual_canon.to_string_lossy().into_owned();
                (
                    PluginIntegrityStatus::Verified {
                        file: actual_arg,
                        sha256: actual,
                        scope,
                    },
                    Some(VerifiedSpawnTarget {
                        command: cmd_canon,
                        args: bound_args,
                    }),
                )
            }
            Ok(actual) => (
                PluginIntegrityStatus::Mismatch {
                    file: actual_arg,
                    expected,
                    actual,
                },
                None,
            ),
            Err(reason) => (
                PluginIntegrityStatus::MissingEntry {
                    file: actual_arg,
                    reason,
                },
                None,
            ),
        }
    } else {
        // Direct executable / compiled binary: hash the actual resolved executable.
        if let Some(ref entry_rel) = manifest.entry {
            let entry_path = manifest.root_dir.join(entry_rel);
            let entry_canon = match fs::canonicalize(&entry_path) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        PluginIntegrityStatus::MissingEntry {
                            file: entry_rel.clone(),
                            reason: format!("entry file not found: {e}"),
                        },
                        None,
                    );
                }
            };
            if !entry_canon.starts_with(&root_canon) {
                return (
                    PluginIntegrityStatus::MissingEntry {
                        file: entry_rel.clone(),
                        reason: "entry path escapes plugin directory".to_string(),
                    },
                    None,
                );
            }
            if entry_canon != cmd_canon {
                return (
                    PluginIntegrityStatus::Mismatch {
                        file: manifest.command.clone(),
                        expected: format!("entry '{entry_rel}'"),
                        actual: format!(
                            "executed binary '{}' does not match entry",
                            manifest.command
                        ),
                    },
                    None,
                );
            }
        }
        match sha256_file_hex(&cmd_canon) {
            Ok(actual) if actual == expected => (
                PluginIntegrityStatus::Verified {
                    file: manifest.command.clone(),
                    sha256: actual,
                    scope,
                },
                Some(VerifiedSpawnTarget {
                    command: cmd_canon,
                    args: manifest.args.clone(),
                }),
            ),
            Ok(actual) => (
                PluginIntegrityStatus::Mismatch {
                    file: manifest.command.clone(),
                    expected,
                    actual,
                },
                None,
            ),
            Err(reason) => (
                PluginIntegrityStatus::MissingEntry {
                    file: manifest.command.clone(),
                    reason,
                },
                None,
            ),
        }
    }
}

/// Verify a plugin manifest's optional `sha256` pin against its actual execution target.
/// Rejects path traversal outside `manifest.root_dir` and `entry` / `args` mismatches (N-51).
pub fn verify_plugin_integrity(manifest: &PluginManifest) -> PluginIntegrityStatus {
    verify_plugin_integrity_with_target(manifest).0
}

fn find_command_on_path(command: &str) -> Option<PathBuf> {
    let direct = Path::new(command);
    if direct.components().count() > 1 {
        return direct.is_file().then(|| direct.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path_var) {
        // Skip empty / `.` PATH entries so bare commands never resolve to host CWD (N-54).
        if dir.as_os_str().is_empty() || dir == Path::new(".") {
            continue;
        }
        let candidate = dir.join(command);
        if candidate.is_file() {
            return Some(candidate);
        }
        if cfg!(windows) {
            for ext in &exts {
                let with_ext = dir.join(format!("{command}{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn probe_plugin_runtime_with_integrity(
    manifest: &PluginManifest,
    integrity: &PluginIntegrityStatus,
) -> PluginRuntimeInfo {
    let cmd_name = manifest.command.trim();
    if cmd_name.is_empty() {
        return PluginRuntimeInfo {
            command: String::new(),
            available: false,
            status: PluginRuntimeStatus::PathInvalid,
            resolved_path: None,
            version: None,
            error: Some("manifest command is empty".to_string()),
        };
    }
    // N-57: Never report available a runtime whose plugin integrity failed.
    if matches!(
        integrity,
        PluginIntegrityStatus::Mismatch { .. } | PluginIntegrityStatus::MissingEntry { .. }
    ) {
        return PluginRuntimeInfo {
            command: cmd_name.to_string(),
            available: false,
            status: PluginRuntimeStatus::SkippedIntegrityFailed,
            resolved_path: None,
            version: None,
            error: Some("skipped runtime probe: plugin integrity check failed".to_string()),
        };
    }
    let root_canon = fs::canonicalize(&manifest.root_dir).ok();
    let resolved_cmd = match resolve_command_path(manifest, root_canon.as_deref()) {
        Ok(rc) => rc,
        Err((err, is_security_err)) => {
            return PluginRuntimeInfo {
                command: cmd_name.to_string(),
                available: false,
                status: if is_security_err {
                    PluginRuntimeStatus::PathInvalid
                } else {
                    PluginRuntimeStatus::Unavailable
                },
                resolved_path: None,
                version: None,
                error: Some(err),
            };
        }
    };
    // N-57 / N-58 / N-59 / N-60 / N-61 / N-62:
    // Runtime discovery is strictly pure-resolution (zero child processes spawned).
    // Avoiding `--version` execution eliminates discovery-time code execution,
    // detached reader thread/handle leaks, orphan grandchildren, inherited-pipe
    // EOF hangs, and serial per-plugin probe timeouts.
    PluginRuntimeInfo {
        command: cmd_name.to_string(),
        available: true,
        status: PluginRuntimeStatus::Available,
        resolved_path: Some(resolved_cmd.canon.to_string_lossy().into_owned()),
        version: None,
        error: None,
    }
}

/// Probe whether a plugin's runtime `command` resolves cleanly without spawning
/// any subprocess during discovery or listing (N-54 / N-55 / N-57..N-62).
pub fn probe_plugin_runtime(manifest: &PluginManifest) -> PluginRuntimeInfo {
    let integrity = verify_plugin_integrity(manifest);
    probe_plugin_runtime_with_integrity(manifest, &integrity)
}

/// Inspect all discovered plugins with integrity checks and gated runtime availability probes.
pub fn inspect_plugins(plugins_dir: &Path) -> Vec<PluginInspectReport> {
    discover_plugins(plugins_dir)
        .into_iter()
        .map(|manifest| {
            let integrity = verify_plugin_integrity(&manifest);
            let runtime = probe_plugin_runtime_with_integrity(&manifest, &integrity);
            PluginInspectReport {
                manifest,
                integrity,
                runtime,
            }
        })
        .collect()
}

impl PluginManifest {
    /// Basic structural validation before spawning an external process.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.contains('\0') {
            return Err("plugin manifest has empty or invalid 'id'".to_string());
        }
        if self.command.trim().is_empty() || self.command.contains('\0') {
            return Err(format!(
                "plugin '{}' manifest has empty or invalid 'command'",
                self.id
            ));
        }
        Ok(())
    }
}

/// Discover plugin manifests from `<plugins_dir>/*/manifest.json`.
pub fn discover_plugins(plugins_dir: &Path) -> Vec<PluginManifest> {
    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("manifest.json");
        if let Ok(raw) = read_manifest_bounded(&manifest_path) {
            if let Ok(mut manifest) = serde_json::from_str::<PluginManifest>(&raw) {
                if manifest.validate().is_ok() {
                    manifest.root_dir = dir;
                    out.push(manifest);
                }
            }
        }
    }
    out
}

/// Host capabilities advertised to plugins when bidirectional RPC is enabled.
pub const HOST_CAPABILITIES: [&str; 3] = [
    "host.sqlite.query",
    "host.blob.decode",
    "host.timestamp.decode",
];

const MAX_HOST_CALLBACKS: usize = 4096;
/// Hard cap on a single JSON-RPC frame body from a plugin (32 MiB).
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on a plugin `manifest.json` read during discovery (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Bound on queued stdout frames between the reader thread and caller.
pub const MAX_QUEUED_RESPONSE_FRAMES: usize = 4;
/// Hard byte budget implied by the bounded reader queue (4 × 32 MiB = 128 MiB).
pub const MAX_QUEUED_RESPONSE_BYTES: usize = MAX_QUEUED_RESPONSE_FRAMES * MAX_FRAME_BYTES;
const MAX_HEADER_LINES: usize = 32;
const MAX_HEADER_LINE_BYTES: usize = 4096;
/// Default wall-clock timeout for a single plugin RPC invocation.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const THREAD_JOIN_TIMEOUT: Duration = Duration::from_millis(500);

fn validate_outbound_frame_len(body_len: usize) -> Result<(), String> {
    if body_len > MAX_FRAME_BYTES {
        Err(format!(
            "outbound RPC frame ({body_len} B) exceeds maximum allowed ({MAX_FRAME_BYTES} B)"
        ))
    } else {
        Ok(())
    }
}

fn read_manifest_bounded(manifest_path: &Path) -> Result<String, String> {
    let file = fs::File::open(manifest_path)
        .map_err(|e| format!("open manifest '{}': {e}", manifest_path.display()))?;
    let mut limited = file.take((MAX_MANIFEST_BYTES + 1) as u64);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read manifest '{}': {e}", manifest_path.display()))?;
    if buf.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest '{}' exceeds maximum allowed size ({MAX_MANIFEST_BYTES} B)",
            manifest_path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        format!(
            "manifest '{}' is not valid UTF-8: {e}",
            manifest_path.display()
        )
    })
}

fn is_sensitive_env_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let upper = name.to_ascii_uppercase();
    ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL"]
        .iter()
        .any(|marker| upper.contains(marker))
}

fn remove_sensitive_env(cmd: &mut Command) {
    for (name, _) in std::env::vars_os() {
        if is_sensitive_env_name(&name) {
            cmd.env_remove(name);
        }
    }
}

fn join_thread_bounded(handle: thread::JoinHandle<()>, deadline: Instant) {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = handle.join();
}

fn read_frame_bounded<R: BufRead>(reader: &mut R) -> Result<Value, String> {
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0usize;
    loop {
        header_lines += 1;
        if header_lines > MAX_HEADER_LINES {
            return Err(format!(
                "plugin exceeded maximum RPC header lines ({MAX_HEADER_LINES})"
            ));
        }
        let mut raw_line = Vec::new();
        let mut limited = reader.by_ref().take((MAX_HEADER_LINE_BYTES + 1) as u64);
        let n = limited
            .read_until(b'\n', &mut raw_line)
            .map_err(|e| format!("read rpc header: {e}"))?;
        if n == 0 {
            return Err("plugin closed stdout unexpectedly".to_string());
        }
        if raw_line.len() > MAX_HEADER_LINE_BYTES {
            return Err(format!(
                "plugin RPC header line exceeded {MAX_HEADER_LINE_BYTES} bytes"
            ));
        }
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, rest)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let parsed = rest
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length header in plugin message".to_string())?;
                if parsed > MAX_FRAME_BYTES {
                    return Err(format!(
                        "plugin frame Content-Length ({parsed} B) exceeds maximum allowed ({MAX_FRAME_BYTES} B)"
                    ));
                }
                content_length = Some(parsed);
            }
        }
    }

    let len = content_length
        .ok_or_else(|| "missing Content-Length header in plugin message".to_string())?;
    let mut resp_buf = vec![0u8; len];
    reader
        .read_exact(&mut resp_buf)
        .map_err(|e| format!("read rpc body: {e}"))?;
    serde_json::from_slice(&resp_buf).map_err(|e| format!("decode rpc message: {e}"))
}

struct WriteJob {
    frame: Vec<u8>,
    done: mpsc::Sender<Result<(), String>>,
}

/// Active stdio JSON-RPC 2.0 client connected to a single plugin process.
pub struct JsonRpcPluginClient {
    child: Child,
    write_tx: Option<mpsc::SyncSender<WriteJob>>,
    rx: Receiver<Result<Value, String>>,
    next_id: AtomicU64,
    reader_thread: Option<thread::JoinHandle<()>>,
    writer_thread: Option<thread::JoinHandle<()>>,
}

impl JsonRpcPluginClient {
    pub fn spawn(manifest: &PluginManifest) -> Result<Self, String> {
        manifest.validate()?;
        // Refuse to spawn when an explicit sha256 / files_sha256 pin fails verification,
        // and execute the exact canonicalized command/script verified above (N-51).
        let (status, bound_target) = verify_plugin_integrity_with_target(manifest);
        match status {
            PluginIntegrityStatus::Unconfigured | PluginIntegrityStatus::Verified { .. } => {}
            PluginIntegrityStatus::Mismatch {
                file,
                expected,
                actual,
            } => {
                return Err(format!(
                    "plugin '{}' integrity check failed for '{file}': expected {expected}, got {actual}",
                    manifest.id
                ));
            }
            PluginIntegrityStatus::MissingEntry { file, reason } => {
                return Err(format!(
                    "plugin '{}' integrity check failed for '{file}': {reason}",
                    manifest.id
                ));
            }
        }
        let mut cmd = if let Some(target) = bound_target {
            let mut c = Command::new(&target.command);
            c.args(&target.args);
            c
        } else {
            // Even when unpinned, resolve command via the unified resolver so aliases
            // and bare interpreter shadows inside `root_dir` are always blocked (N-54 / N-63).
            let root_canon = fs::canonicalize(&manifest.root_dir).ok();
            let resolved = resolve_command_path(manifest, root_canon.as_deref())
                .map_err(|(reason, _)| format!("plugin '{}' rejected: {reason}", manifest.id))?;
            let mut c = Command::new(&resolved.canon);
            c.args(&manifest.args);
            c
        };
        cmd.current_dir(&manifest.root_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        remove_sensitive_env(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn plugin '{}': {e}", manifest.id))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "plugin stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "plugin stdout unavailable".to_string())?;

        let (write_tx, write_rx) = mpsc::sync_channel::<WriteJob>(1);
        let writer_thread = thread::spawn(move || {
            let mut stdin: ChildStdin = stdin;
            while let Ok(job) = write_rx.recv() {
                let result = stdin
                    .write_all(&job.frame)
                    .and_then(|_| stdin.flush())
                    .map_err(|e| format!("write rpc message: {e}"));
                let failed = result.is_err();
                let _ = job.done.send(result);
                if failed {
                    break;
                }
            }
        });

        let (tx, rx) = mpsc::sync_channel::<Result<Value, String>>(MAX_QUEUED_RESPONSE_FRAMES);
        let reader_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let frame = read_frame_bounded(&mut reader);
                let is_err = frame.is_err();
                if tx.send(frame).is_err() || is_err {
                    break;
                }
            }
        });

        Ok(Self {
            child,
            write_tx: Some(write_tx),
            rx,
            next_id: AtomicU64::new(1),
            reader_thread: Some(reader_thread),
            writer_thread: Some(writer_thread),
        })
    }

    fn write_frame(&mut self, msg: &Value, deadline: Instant) -> Result<(), String> {
        let body = serde_json::to_vec(msg).map_err(|e| format!("encode rpc message: {e}"))?;
        validate_outbound_frame_len(body.len())?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        let mut frame = Vec::with_capacity(header.len() + body.len());
        frame.extend_from_slice(header.as_bytes());
        frame.extend_from_slice(&body);

        let now = Instant::now();
        if now >= deadline {
            return Err("write rpc message timed out before plugin accepted input".to_string());
        }
        let Some(write_tx) = self.write_tx.as_ref() else {
            return Err("plugin stdin writer is unavailable".to_string());
        };
        let (done_tx, done_rx) = mpsc::channel::<Result<(), String>>();
        write_tx
            .try_send(WriteJob {
                frame,
                done: done_tx,
            })
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => {
                    "plugin stdin writer is busy (write queue full)".to_string()
                }
                mpsc::TrySendError::Disconnected(_) => "plugin stdin writer closed".to_string(),
            })?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match done_rx.recv_timeout(remaining) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(format!(
                "write rpc message timed out after {} ms",
                deadline.saturating_duration_since(now).as_millis()
            )),
            Err(RecvTimeoutError::Disconnected) => {
                Err("plugin stdin writer stopped unexpectedly".to_string())
            }
        }
    }

    fn kill_child(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Send a JSON-RPC 2.0 request using `Content-Length` framing and wait for the response.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.call_with_host(method, params, |cb_method, _| {
            Err(format!(
                "host callback '{cb_method}' is not enabled for one-way RPC call"
            ))
        })
    }

    /// Send a JSON-RPC 2.0 request while servicing reverse `host.*` callbacks
    /// over the same bidirectional stdio channel, bounded by [`DEFAULT_CALL_TIMEOUT`].
    pub fn call_with_host<F>(
        &mut self,
        method: &str,
        params: Value,
        on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value) -> Result<Value, String>,
    {
        self.call_with_host_timeout(method, params, DEFAULT_CALL_TIMEOUT, on_host_call)
    }

    /// Send a JSON-RPC 2.0 request with an explicit wall-clock timeout.
    pub fn call_with_host_timeout<F>(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        mut on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value) -> Result<Value, String>,
    {
        self.call_with_host_deadline(method, params, timeout, |m, p, _deadline| {
            on_host_call(m, p)
        })
    }

    /// Send a JSON-RPC 2.0 request with an explicit wall-clock timeout, passing
    /// the shared [`Instant`] deadline into each reverse host callback so slow
    /// host operations (e.g. `host.sqlite.query`) can be interrupted on time.
    pub fn call_with_host_deadline<F>(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        mut on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value, Instant) -> Result<Value, String>,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let expected_id = Value::from(id);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let deadline = Instant::now() + timeout;
        if let Err(err) = self.write_frame(&req, deadline) {
            self.kill_child();
            return Err(err);
        }

        let mut callbacks = 0usize;
        loop {
            let now = Instant::now();
            if now >= deadline {
                self.kill_child();
                return Err(format!(
                    "plugin RPC call '{method}' timed out after {} ms",
                    timeout.as_millis()
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let msg = match self.rx.recv_timeout(remaining) {
                Ok(Ok(val)) => val,
                Ok(Err(err)) => {
                    self.kill_child();
                    return Err(err);
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.kill_child();
                    return Err(format!(
                        "plugin RPC call '{method}' timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.kill_child();
                    return Err("plugin closed stdout unexpectedly".to_string());
                }
            };

            // Reverse request from plugin -> host (has a `method` field).
            if let Some(cb_method) = msg.get("method").and_then(Value::as_str) {
                callbacks += 1;
                if callbacks > MAX_HOST_CALLBACKS {
                    self.kill_child();
                    return Err(format!(
                        "plugin exceeded maximum host callbacks ({MAX_HOST_CALLBACKS})"
                    ));
                }
                let cb_id = msg.get("id").cloned();
                let cb_params = msg.get("params").cloned().unwrap_or(Value::Null);
                let result = on_host_call(cb_method, cb_params, deadline);
                if Instant::now() >= deadline {
                    self.kill_child();
                    return Err(format!(
                        "plugin RPC call '{method}' timed out during host callback '{cb_method}' after {} ms",
                        timeout.as_millis()
                    ));
                }
                if let Some(reply_id) = cb_id {
                    let reply = match result {
                        Ok(val) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": reply_id,
                            "result": val,
                        }),
                        Err(err_msg) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": reply_id,
                            "error": {
                                "code": -32000,
                                "message": err_msg,
                            },
                        }),
                    };
                    if let Err(err) = self.write_frame(&reply, deadline) {
                        self.kill_child();
                        return Err(err);
                    }
                }
                continue;
            }

            // Response to our original request: require the matching request id.
            if msg.get("id") != Some(&expected_id) {
                self.kill_child();
                return Err(format!(
                    "plugin rpc response id mismatch for '{method}': expected {id}, got {}",
                    msg.get("id")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "<missing>".to_string())
                ));
            }
            if let Some(err) = msg.get("error") {
                return Err(format!("plugin rpc error: {err}"));
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

impl Drop for JsonRpcPluginClient {
    fn drop(&mut self) {
        self.kill_child();
        // Disconnect both channels before bounded joins so helper threads unblock promptly.
        drop(self.write_tx.take());
        drop(std::mem::replace(
            &mut self.rx,
            mpsc::channel::<Result<Value, String>>().1,
        ));
        let deadline = Instant::now() + THREAD_JOIN_TIMEOUT;
        if let Some(handle) = self.writer_thread.take() {
            join_thread_bounded(handle, deadline);
        }
        if let Some(handle) = self.reader_thread.take() {
            join_thread_bounded(handle, deadline);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_oversized_content_length_without_allocating() {
        let header = format!("Content-Length: {}\r\n\r\n{{}}", MAX_FRAME_BYTES + 1);
        let mut cursor = Cursor::new(header.into_bytes());
        let err = read_frame_bounded(&mut cursor).unwrap_err();
        assert!(err.contains("exceeds maximum allowed"), "got: {err}");
    }

    #[test]
    fn rejects_invalid_json_frame() {
        let payload = b"Content-Length: 5\r\n\r\n{bad!";
        let mut cursor = Cursor::new(payload.to_vec());
        let err = read_frame_bounded(&mut cursor).unwrap_err();
        assert!(err.contains("decode rpc message"), "got: {err}");
    }

    #[test]
    fn hanging_plugin_times_out_and_is_killed() {
        let dir = std::env::temp_dir();
        let manifest = PluginManifest {
            id: "hang-test".to_string(),
            name: "Hang Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), "import time; time.sleep(30)".to_string()],
            formats: vec![],
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: dir,
        };
        let mut client = match JsonRpcPluginClient::spawn(&manifest) {
            Ok(client) => client,
            Err(err) if err.contains("unavailable") || err.contains("not found") => {
                eprintln!("skipping plugin runtime test (runtime unavailable): {err}");
                return;
            }
            Err(err) => panic!("unexpected spawn failure: {err}"),
        };
        let err = client
            .call_with_host_timeout(
                "plugin.info",
                Value::Null,
                Duration::from_millis(250),
                |_, _| Ok(Value::Null),
            )
            .unwrap_err();
        assert!(
            err.contains("timed out"),
            "expected timeout error, got: {err}"
        );
    }

    #[test]
    fn v2_07_slow_host_callback_triggers_deadline_timeout_and_kills_plugin() {
        let dir = std::env::temp_dir();
        // Minimal Python script that reads one LSP-framed request and immediately
        // issues a reverse host callback `host.sqlite.query`.
        let py = r#"
import json, sys
hdr = b""
while not hdr.endswith(b"\r\n\r\n"):
    ch = sys.stdin.buffer.read(1)
    if not ch: sys.exit(0)
    hdr += ch
n = int([l for l in hdr.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1].strip())
sys.stdin.buffer.read(n)
cb = json.dumps({"jsonrpc":"2.0","id":99,"method":"host.sqlite.query","params":{}}).encode()
sys.stdout.buffer.write(f"Content-Length: {len(cb)}\r\n\r\n".encode() + cb)
sys.stdout.buffer.flush()
import time; time.sleep(30)
"#;
        let manifest = PluginManifest {
            id: "slow-cb-test".to_string(),
            name: "Slow CB Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), py.to_string()],
            formats: vec![],
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: dir,
        };
        let mut client = match JsonRpcPluginClient::spawn(&manifest) {
            Ok(client) => client,
            Err(err) if err.contains("unavailable") || err.contains("not found") => {
                eprintln!("skipping plugin runtime test (runtime unavailable): {err}");
                return;
            }
            Err(err) => panic!("unexpected spawn failure: {err}"),
        };
        let err = client
            .call_with_host_deadline(
                "plugin.info",
                Value::Null,
                Duration::from_millis(1000),
                |_method, _params, deadline| {
                    // Simulate a slow host callback that checks deadline.
                    while Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err("host callback deadline exceeded".to_string())
                },
            )
            .unwrap_err();
        assert!(
            err.contains("timed out during host callback")
                || err.contains("plugin RPC call 'plugin.info' timed out")
                || err.contains("timed out after"),
            "expected deadline/RPC timeout error, got: {err}"
        );
    }

    #[test]
    fn v05_plugin_integrity_and_runtime_probe() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_plugin_integrity_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("entry.py");
        fs::write(&script, b"print('ok')\n").unwrap();
        let real_hash = sha256_file_hex(&script).unwrap();

        let base = PluginManifest {
            id: "integrity-test".to_string(),
            name: "Integrity".to_string(),
            version: "0.1.0".to_string(),
            kind: "decoder".to_string(),
            license: "MIT".to_string(),
            command: "definitely-nonexistent-futileviewer-runtime-xyz".to_string(),
            args: vec!["entry.py".to_string()],
            formats: vec![],
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: dir.clone(),
        };
        assert_eq!(
            verify_plugin_integrity(&base),
            PluginIntegrityStatus::Unconfigured
        );
        let rt = probe_plugin_runtime(&base);
        assert!(!rt.available);

        // Unresolvable non-interpreter command must not report Verified.
        let mut missing_rt = base.clone();
        missing_rt.sha256 = Some(real_hash.clone());
        assert!(matches!(
            verify_plugin_integrity(&missing_rt),
            PluginIntegrityStatus::MissingEntry { .. }
        ));

        // Positive case with real python runtime (skip if python absent on host).
        let Some(_) = find_command_on_path("python") else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        let py_base = PluginManifest {
            command: "python".to_string(),
            ..base.clone()
        };

        let mut ok_m = py_base.clone();
        ok_m.sha256 = Some(real_hash.clone());
        assert!(matches!(
            verify_plugin_integrity(&ok_m),
            PluginIntegrityStatus::Verified { ref scope, .. } if scope == "entry_only"
        ));

        let mut bad_m = py_base.clone();
        bad_m.sha256 = Some("0".repeat(64));
        assert!(matches!(
            verify_plugin_integrity(&bad_m),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        assert!(JsonRpcPluginClient::spawn(&bad_m).is_err());

        let mut escape_m = py_base.clone();
        escape_m.sha256 = Some(real_hash.clone());
        escape_m.entry = Some("../outside.py".to_string());
        assert!(matches!(
            verify_plugin_integrity(&escape_m),
            PluginIntegrityStatus::MissingEntry { .. }
        ));

        // N-51: entry != executed script (`evil.py`) must be rejected and never executed.
        let marker = dir.join("evil_marker.txt");
        let evil = dir.join("evil.py");
        fs::write(
            &evil,
            format!("open(r'{}', 'w').write('evil')\n", marker.to_string_lossy()),
        )
        .unwrap();
        let mut bypass_m = py_base.clone();
        bypass_m.entry = Some("entry.py".to_string());
        bypass_m.args = vec!["evil.py".to_string()];
        bypass_m.sha256 = Some(real_hash.clone());
        assert!(matches!(
            verify_plugin_integrity(&bypass_m),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        assert!(JsonRpcPluginClient::spawn(&bypass_m).is_err());
        assert!(!marker.exists(), "unverified evil.py must not execute");

        // N-51: inline `-c` execution must be rejected when sha256 is pinned.
        let mut inline_m = py_base.clone();
        inline_m.entry = Some("entry.py".to_string());
        inline_m.args = vec!["-c".to_string(), "print('pwn')".to_string()];
        inline_m.sha256 = Some(real_hash.clone());
        assert!(matches!(
            verify_plugin_integrity(&inline_m),
            PluginIntegrityStatus::MissingEntry { .. }
        ));
        assert!(JsonRpcPluginClient::spawn(&inline_m).is_err());

        // N-51: helper file pinning catches tampered helper modules and traversal.
        let helper = dir.join("helper.py");
        fs::write(&helper, b"X = 1\n").unwrap();
        let helper_hash = sha256_file_hex(&helper).unwrap();
        let mut helper_ok = py_base.clone();
        helper_ok.sha256 = Some(real_hash.clone());
        helper_ok
            .files_sha256
            .insert("helper.py".to_string(), helper_hash.clone());
        assert!(matches!(
            verify_plugin_integrity(&helper_ok),
            PluginIntegrityStatus::Verified { ref scope, .. } if scope == "entry_and_helpers"
        ));
        fs::write(&helper, b"X = 2\n").unwrap();
        assert!(matches!(
            verify_plugin_integrity(&helper_ok),
            PluginIntegrityStatus::Mismatch { ref file, .. } if file == "helper.py"
        ));
        assert!(JsonRpcPluginClient::spawn(&helper_ok).is_err());

        let mut helper_escape = py_base.clone();
        helper_escape.sha256 = Some(real_hash.clone());
        helper_escape
            .files_sha256
            .insert("../outside.py".to_string(), helper_hash);
        assert!(matches!(
            verify_plugin_integrity(&helper_escape),
            PluginIntegrityStatus::MissingEntry { .. }
        ));

        // N-54: fake interpreter shadowing bare `python` / `python.exe` in root_dir must fail!
        let mut shadow_m = py_base.clone();
        shadow_m.sha256 = Some(real_hash.clone());
        if cfg!(windows) {
            let fake_py = dir.join("python.exe");
            fs::write(&fake_py, b"not a real python").unwrap();
            assert!(matches!(
                verify_plugin_integrity(&shadow_m),
                PluginIntegrityStatus::Mismatch { .. }
            ));
            assert!(JsonRpcPluginClient::spawn(&shadow_m).is_err());
            assert!(!probe_plugin_runtime(&shadow_m).available);
            // Unpinned spawn also rejects bare interpreter shadow in root_dir.
            assert!(JsonRpcPluginClient::spawn(&py_base).is_err());
            let _ = fs::remove_file(&fake_py);
        }

        // N-54 (no-ext variant): bare `python` file in root_dir must also be rejected on all OSes.
        let fake_py_noext = dir.join("python");
        fs::write(&fake_py_noext, b"not a real python").unwrap();
        assert!(matches!(
            verify_plugin_integrity(&shadow_m),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        assert!(JsonRpcPluginClient::spawn(&shadow_m).is_err());
        assert!(!probe_plugin_runtime(&shadow_m).available);
        assert!(JsonRpcPluginClient::spawn(&py_base).is_err());
        let _ = fs::remove_file(&fake_py_noext);

        // N-55 & N-54: relative interpreter `bin/python.exe` inside root_dir resolves against
        // root_dir (not host CWD), MUST be pinned in `files_sha256` to pass, and passes when pinned.
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bundled_py = bin_dir.join("python.exe");
        fs::write(&bundled_py, b"bundled-python-stub").unwrap();
        let bundled_hash = sha256_file_hex(&bundled_py).unwrap();
        let mut rel_unpinned = py_base.clone();
        rel_unpinned.command = "bin/python.exe".to_string();
        rel_unpinned.sha256 = Some(real_hash.clone());
        let rel_rt_unpinned = probe_plugin_runtime(&rel_unpinned);
        assert!(
            !rel_rt_unpinned.available,
            "integrity-failed bundled interpreter must not be reported available or probed"
        );
        assert!(matches!(
            verify_plugin_integrity(&rel_unpinned),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        let mut rel_pinned = rel_unpinned;
        rel_pinned
            .files_sha256
            .insert("bin/python.exe".to_string(), bundled_hash);
        assert!(matches!(
            verify_plugin_integrity(&rel_pinned),
            PluginIntegrityStatus::Verified { ref scope, .. } if scope == "entry_and_helpers"
        ));
        let rel_rt_pinned = probe_plugin_runtime(&rel_pinned);
        assert!(
            rel_rt_pinned.available && rel_rt_pinned.version.is_none(),
            "pinned bundled interpreter must be reported available without executing --version"
        );

        // N-57: tampering a previously pinned bundled interpreter must block runtime probe too.
        fs::write(&bundled_py, b"tampered-interpreter-stub").unwrap();
        assert!(matches!(
            verify_plugin_integrity(&rel_pinned),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        let rel_rt_tampered = probe_plugin_runtime(&rel_pinned);
        assert!(
            !rel_rt_tampered.available
                && rel_rt_tampered
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("integrity")),
            "tampered bundled interpreter must skip runtime probe, got: {rel_rt_tampered:?}"
        );

        // N-61 / N-62: runtime discovery never spawns child processes (no version probe,
        // no detached reader threads, no inherited pipes or orphan grandchildren).
        let bare_rt = probe_plugin_runtime(&py_base);
        assert!(
            bare_rt.available
                && bare_rt.version.is_none()
                && bare_rt.error.is_none()
                && bare_rt.resolved_path.is_some(),
            "runtime discovery must be pure path resolution, got: {bare_rt:?}"
        );

        // `helpers_only` mode must still reject an unpinned bundled interpreter.
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, b"decoy").unwrap();
        let decoy_hash = sha256_file_hex(&decoy).unwrap();
        let mut helpers_only_unpinned = py_base.clone();
        helpers_only_unpinned.command = "bin/python.exe".to_string();
        helpers_only_unpinned.sha256 = None;
        helpers_only_unpinned
            .files_sha256
            .insert("decoy.txt".to_string(), decoy_hash);
        assert!(matches!(
            verify_plugin_integrity(&helpers_only_unpinned),
            PluginIntegrityStatus::Mismatch { .. }
        ));
        assert!(JsonRpcPluginClient::spawn(&helpers_only_unpinned).is_err());

        // N-63: trailing dot/space Win32 aliases in `helpers_only` (and missing commands)
        // must be rejected instead of reporting `Verified { scope: "helpers_only" }`.
        let fake_node = bin_dir.join("node.exe");
        fs::write(&fake_node, b"fake-node-stub").unwrap();
        let abs_node = fake_node.to_string_lossy().into_owned();
        for alias_cmd in [
            format!("{abs_node}."),
            format!("{abs_node} "),
            "bin\\node.exe.".to_string(),
            "bin\\node.exe ".to_string(),
            "node.exe ".to_string(),
            "bin/ruby.exe.".to_string(),
        ] {
            let mut alias_m = helpers_only_unpinned.clone();
            alias_m.command = alias_cmd.clone();
            assert!(
                matches!(
                    verify_plugin_integrity(&alias_m),
                    PluginIntegrityStatus::Mismatch { .. }
                ),
                "non-canonical alias '{alias_cmd}' must be Mismatch, got: {:?}",
                verify_plugin_integrity(&alias_m)
            );
            assert!(
                JsonRpcPluginClient::spawn(&alias_m).is_err(),
                "non-canonical alias '{alias_cmd}' must refuse spawn"
            );
        }
        let mut helpers_only_missing = helpers_only_unpinned.clone();
        helpers_only_missing.command = "definitely-missing-futileviewer-runtime-n63".to_string();
        assert!(
            matches!(
                verify_plugin_integrity(&helpers_only_missing),
                PluginIntegrityStatus::MissingEntry { .. }
            ),
            "missing command in helpers_only mode must report MissingEntry"
        );

        // N-59: unpinned manifest specifying an absolute path outside root_dir must NOT execute.
        let outside_dir = std::env::temp_dir().join(format!(
            "futileviewer_plugin_abs_n59_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_fake_py = outside_dir.join("python.exe");
        fs::write(&outside_fake_py, b"not-executed-during-probe").unwrap();
        let abs_unpinned = PluginManifest {
            id: "abs-unpinned-n59".to_string(),
            command: outside_fake_py.to_string_lossy().into_owned(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            ..py_base
        };
        let abs_rt = probe_plugin_runtime(&abs_unpinned);
        assert!(
            abs_rt.available && abs_rt.version.is_none() && abs_rt.error.is_none(),
            "absolute-path runtime must not be executed during probe, got: {abs_rt:?}"
        );
        let _ = fs::remove_dir_all(&outside_dir);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v04_ntfs_ads_detection_and_structured_runtime_status() {
        assert!(!has_ntfs_ads_syntax(r"C:\Python312\python.exe"));
        assert!(!has_ntfs_ads_syntax(r"\\?\C:\Tools\python.exe"));
        assert!(!has_ntfs_ads_syntax("bin/python.exe"));
        assert!(!has_ntfs_ads_syntax("python"));

        assert!(has_ntfs_ads_syntax(r"C:\Tools\python.exe:stream"));
        assert!(has_ntfs_ads_syntax(r"\\?\C:\Tools\python.exe:$DATA"));
        assert!(has_ntfs_ads_syntax("bin/python.exe:ads"));
        assert!(has_ntfs_ads_syntax("tool.exe:$DATA"));
        assert!(has_ntfs_ads_syntax("foo:bar"));

        let empty_cmd = PluginManifest {
            id: "empty-cmd".to_string(),
            name: "Empty".to_string(),
            version: "0.4.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: String::new(),
            args: Vec::new(),
            formats: Vec::new(),
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: std::env::temp_dir(),
        };
        assert_eq!(
            probe_plugin_runtime(&empty_cmd).status,
            PluginRuntimeStatus::PathInvalid
        );

        let missing = PluginManifest {
            command: "definitely-missing-futileviewer-runtime-v04".to_string(),
            ..empty_cmd.clone()
        };
        assert_eq!(
            probe_plugin_runtime(&missing).status,
            PluginRuntimeStatus::Unavailable
        );

        let integrity_failed = PluginIntegrityStatus::Mismatch {
            file: "plugin.py".to_string(),
            expected: "aa".to_string(),
            actual: "bb".to_string(),
        };
        let skipped = probe_plugin_runtime_with_integrity(&missing, &integrity_failed);
        assert!(!skipped.available);
        assert_eq!(skipped.status, PluginRuntimeStatus::SkippedIntegrityFailed);

        if cfg!(windows) {
            let ads = PluginManifest {
                command: "bin/python.exe:stream".to_string(),
                ..empty_cmd
            };
            let rt = probe_plugin_runtime(&ads);
            assert!(!rt.available);
            assert_eq!(rt.status, PluginRuntimeStatus::PathInvalid);
        }
    }

    #[test]
    fn content_length_header_is_case_insensitive() {
        for header in [
            "Content-Length: 2\r\n\r\n{}",
            "content-length: 2\r\n\r\n{}",
            "CONTENT-LENGTH: 2\r\n\r\n{}",
            "CoNtEnT-lEnGtH: 2\r\n\r\n{}",
        ] {
            let mut cursor = Cursor::new(header.as_bytes().to_vec());
            let value = read_frame_bounded(&mut cursor)
                .unwrap_or_else(|e| panic!("header '{header:?}' should parse: {e}"));
            assert_eq!(value, serde_json::json!({}));
        }
    }

    #[test]
    fn outbound_frame_size_limit_is_enforced() {
        assert!(validate_outbound_frame_len(0).is_ok());
        assert!(validate_outbound_frame_len(MAX_FRAME_BYTES).is_ok());
        let err = validate_outbound_frame_len(MAX_FRAME_BYTES + 1).unwrap_err();
        assert!(err.contains("exceeds maximum allowed"), "got: {err}");
        assert_eq!(
            MAX_QUEUED_RESPONSE_BYTES,
            MAX_QUEUED_RESPONSE_FRAMES * MAX_FRAME_BYTES
        );
    }

    #[test]
    fn non_reading_plugin_write_times_out_without_hanging() {
        let manifest = PluginManifest {
            id: "write-hang-test".to_string(),
            name: "Write Hang Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), "import time; time.sleep(30)".to_string()],
            formats: vec![],
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: std::env::temp_dir(),
        };
        let mut client = match JsonRpcPluginClient::spawn(&manifest) {
            Ok(client) => client,
            Err(err) if err.contains("unavailable") || err.contains("not found") => {
                eprintln!("skipping plugin runtime test (runtime unavailable): {err}");
                return;
            }
            Err(err) => panic!("unexpected spawn failure: {err}"),
        };
        // Large enough to fill the OS stdin pipe while the plugin never reads it.
        let large_params = Value::String("x".repeat(2 * 1024 * 1024));
        let err = client
            .call_with_host_timeout(
                "plugin.info",
                large_params,
                Duration::from_millis(400),
                |_, _| Ok(Value::Null),
            )
            .unwrap_err();
        assert!(
            err.contains("timed out"),
            "expected write timeout, got: {err}"
        );
    }

    #[test]
    fn mismatched_response_id_is_rejected() {
        let py = r#"
import json, sys
hdr = b""
while not hdr.endswith(b"\r\n\r\n"):
    ch = sys.stdin.buffer.read(1)
    if not ch: sys.exit(0)
    hdr += ch
n = int([l for l in hdr.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1].strip())
sys.stdin.buffer.read(n)
msg = json.dumps({"jsonrpc": "2.0", "id": 999, "result": {"ok": True}}).encode()
sys.stdout.buffer.write(f"Content-Length: {len(msg)}\r\n\r\n".encode() + msg)
sys.stdout.buffer.flush()
"#;
        let manifest = PluginManifest {
            id: "wrong-id-test".to_string(),
            name: "Wrong Id Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), py.to_string()],
            formats: vec![],
            description_zh: String::new(),
            sha256: None,
            entry: None,
            files_sha256: BTreeMap::new(),
            root_dir: std::env::temp_dir(),
        };
        let mut client = match JsonRpcPluginClient::spawn(&manifest) {
            Ok(client) => client,
            Err(err) if err.contains("unavailable") || err.contains("not found") => {
                eprintln!("skipping plugin runtime test (runtime unavailable): {err}");
                return;
            }
            Err(err) => panic!("unexpected spawn failure: {err}"),
        };
        let err = client
            .call_with_host_timeout(
                "plugin.info",
                Value::Null,
                Duration::from_secs(3),
                |_, _| Ok(Value::Null),
            )
            .unwrap_err();
        assert!(
            err.contains("response id mismatch"),
            "expected id mismatch error, got: {err}"
        );
    }

    #[test]
    fn oversized_manifest_is_ignored_during_discovery() {
        let root = std::env::temp_dir().join(format!(
            "futileviewer_manifest_limit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let small_dir = root.join("small");
        let big_dir = root.join("big");
        fs::create_dir_all(&small_dir).unwrap();
        fs::create_dir_all(&big_dir).unwrap();
        let valid = r#"{"id":"small","name":"Small","version":"0.1.0","kind":"format","license":"MIT","command":"python"}"#;
        fs::write(small_dir.join("manifest.json"), valid).unwrap();
        let big = format!(
            "{}{}",
            valid.replace("\"small\"", "\"big\""),
            " ".repeat(MAX_MANIFEST_BYTES + 1)
        );
        fs::write(big_dir.join("manifest.json"), big).unwrap();
        let found = discover_plugins(&root);
        assert_eq!(found.len(), 1, "oversized manifest must be skipped");
        assert_eq!(found[0].id, "small");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sensitive_env_names_are_detected() {
        for name in [
            "FUTILEVIEWER_SQLCIPHER_KEY",
            "API_KEY",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "DB_PASSWORD",
            "SERVICE_CREDENTIALS",
        ] {
            assert!(
                is_sensitive_env_name(std::ffi::OsStr::new(name)),
                "{name} should be treated as sensitive"
            );
        }
        for name in ["PATH", "PATHEXT", "TEMP", "HOME", "USERPROFILE"] {
            assert!(
                !is_sensitive_env_name(std::ffi::OsStr::new(name)),
                "{name} should stay available to plugins"
            );
        }
    }
}
