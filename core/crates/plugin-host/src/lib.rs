//! Declarative App Semantic Profiles, JSON-RPC 2.0 stdio plugin host, and
//! optional offline translation bridge (Phase 3).

pub mod profiles;
pub mod rpc;
pub mod translate;

pub use profiles::{
    builtin_profiles, load_profiles_from_dir, match_profiles, AppProfile, ProfileQuery,
};
pub use rpc::{
    discover_plugins, inspect_plugins, probe_plugin_runtime, verify_plugin_integrity,
    JsonRpcPluginClient, PluginInspectReport, PluginIntegrityStatus, PluginManifest,
    PluginRuntimeInfo, PluginRuntimeStatus, DEFAULT_CALL_TIMEOUT, HOST_CAPABILITIES,
    MAX_FRAME_BYTES, MAX_MANIFEST_BYTES, MAX_QUEUED_RESPONSE_BYTES, MAX_QUEUED_RESPONSE_FRAMES,
};
pub use translate::{translate_offline, TranslateProvider, TranslateRequest, TranslateResponse};
