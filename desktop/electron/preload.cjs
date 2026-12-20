'use strict';

const { contextBridge, ipcRenderer, webUtils } = require('electron');

// Explicit IPC channel allowlist (F-04): reject any unlisted channel.
const ALLOWED_CHANNELS = new Set([
  'open_source',
  'close_source',
  'verify_source',
  'hash_status',
  'list_sources',
  'list_datasets',
  'get_schema',
  'get_tree',
  'set_view_mode',
  'start_query',
  'fetch_query_page',
  'count_query',
  'query_page',
  'count_dataset',
  'validate_filter',
  'cancel_query',
  'timestamp_epochs',
  'interpret_timestamp',
  'decode_timestamp_candidates',
  'decode_timestamp_value',
  'raw_size',
  'raw_read_binary',
  'list_pages',
  'read_page',
  'open_sqlcipher',
  'execute_sql',
  'locate_offset',
  'locate_row',
  'decode_blob',
  'capabilities',
  'recover_deleted',
  'recover_deleted_report',
  'match_app_profiles',
  'translate_offline',
  'list_plugins',
  'call_plugin',
  'get_session_log',
  'byte_search',
  'start_byte_search',
  'search_status',
  'search_hits',
  'cancel_search',
  'export_dataset',
  'search_log',
  'read_log_window',
  'extract_strings',
  'pick_file',
  'pick_save_path',
]);

contextBridge.exposeInMainWorld('forensicApi', {
  isElectron: true,
  invoke: (channel, args) => {
    if (typeof channel !== 'string' || !ALLOWED_CHANNELS.has(channel)) {
      return Promise.reject(new Error(`Blocked unlisted IPC channel: ${String(channel)}`));
    }
    return ipcRenderer.invoke(`fdbv:${channel}`, args ?? {});
  },
  getPathForFile: (file) => {
    try {
      return webUtils.getPathForFile(file);
    } catch {
      return file && typeof file.path === 'string' ? file.path : '';
    }
  },
});
