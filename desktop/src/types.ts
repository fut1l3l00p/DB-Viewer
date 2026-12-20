// TypeScript DTO definitions matching `forensic-db-service` serde JSON output.

export type SourceId = string;
export type DatasetId = string;
export type QueryId = string;
export type BlobRefId = string;

export interface Capabilities {
  read_only: boolean;
  can_write: boolean;
  supports_wal_views: boolean;
  supports_sqlcipher: boolean;
}

export type OpenMode =
  | { WorkingCopy: { copy_dir: string | null } }
  | 'ZeroCopyImmutable';

export type ViewMode = 'MainWithWal' | 'MainOnly' | 'WalFrames';

export type HashState =
  | 'Pending'
  | { Computing: { progress: number } }
  | { Ready: { sha256: string } }
  | { Failed: { error: string } };

export interface EncryptionHint {
  scheme: string;
  message: string;
  requires_key: boolean;
}

export interface FormatMetadata {
  format_id: string;
  display_name: string;
  platforms: string[];
  forensic_notes: string;
  spec_url: string | null;
}

export interface FormatDetectionResult {
  format_id: string;
  confidence: 'Low' | 'Medium' | 'High' | 'Certain';
  encryption: EncryptionHint | null;
  metadata: FormatMetadata;
}

export interface ParserCapabilities {
  supports_tables: boolean;
  supports_tree: boolean;
  supports_kv: boolean;
  supports_sql_query: boolean;
  supports_page_access: boolean;
  supports_deleted_recovery: boolean;
  supports_wal: boolean;
  supports_encryption: boolean;
  supports_timestamp_hints: boolean;
}

export interface EpochInfo {
  id: string;
  label_zh: string;
  description_zh: string;
}

export interface PageSummary {
  page_number: number;
  offset: number;
  len: number;
  page_kind: string;
  cell_count: number | null;
  freebytes: number | null;
  label: string | null;
}

export interface SourceInfo {
  id: SourceId;
  path: string;
  name: string;
  size_bytes: number;
  mtime_unix_ms: number | null;
  sha256: string | null;
  hash_state: HashState;
  format: string;
  view_mode: ViewMode;
  read_only: boolean;
  working_copy_dir: string | null;
  capabilities: Capabilities;
  detection?: FormatDetectionResult | null;
  parser_capabilities?: ParserCapabilities | null;
  companions?: string[];
  wal_size_bytes?: number | null;
  sibling_dbs?: string[];
}

export interface VerifyReport {
  source_id: SourceId;
  ok: boolean;
  recorded_sha256: string | null;
  current_sha256: string | null;
  hash_matches: boolean | null;
  mtime_unchanged: boolean;
  warnings: string[];
}

export type DatasetKind =
  | 'Table'
  | 'View'
  | 'WithoutRowidTable'
  | 'PlistRoot'
  | 'RawHex'
  | 'ProfileDataset'
  | 'PluginDataset';

export interface DatasetSummary {
  id: DatasetId;
  source_id: SourceId;
  name: string;
  kind: DatasetKind;
  row_count_estimate: number | null;
}

export interface FieldSemantic {
  kind: string;
  epoch: string | null;
  translatable: boolean;
}

export interface FieldSchema {
  name: string;
  declared_type: string;
  storage_affinity: string;
  semantic: FieldSemantic | null;
  pushdown: boolean;
}

export interface DatasetSchema {
  source_id: SourceId;
  dataset_id: DatasetId;
  fields: FieldSchema[];
  rowid_column: string | null;
  primary_key: string[];
}

export type BlobRefValue = {
  id: BlobRefId;
  len: number;
  preview_hex: string;
};

export type CellValue =
  | { kind: 'Null' }
  | { kind: 'Int'; value: number }
  | { kind: 'Float'; value: number }
  | { kind: 'Text'; value: string }
  | { kind: 'BlobRef'; value: BlobRefValue };

export interface RowData {
  rowid: number | null;
  values: CellValue[];
}

export interface SortSpec {
  field: string;
  dir: 'Asc' | 'Desc';
}

export interface QueryRequest {
  source_id: SourceId;
  dataset_id: DatasetId;
  filter: string | null;
  sort: SortSpec[];
  page_size: number | null;
}

export interface PageResult<T> {
  rows: T[];
  next_cursor: string | null;
  has_more: boolean;
  total_estimate: number | null;
  type_mismatch_count?: number;
}

export interface CountResult {
  exact: number | null;
  estimate: number;
  is_exact: boolean;
}

export interface FilterDiagnostic {
  message: string;
  span_start: number;
  span_end: number;
}

export interface FilterValidation {
  valid: boolean;
  pushdown_supported: boolean;
  diagnostics: FilterDiagnostic[];
}

export interface TimestampCandidateDto {
  epoch: string;
  unix_ms: number;
  formatted: string;
  label_zh?: string;
  confidence?: number;
}

export type RawTarget =
  | { SourceMain: SourceId }
  | { SourceWal: SourceId }
  | { Blob: BlobRefId };

export type ByteSearchMode =
  | {
      Text: {
        pattern: string;
        encodings: string[];
        ascii_case_insensitive: boolean;
      };
    }
  | { HexPattern: { pattern: string } }
  | { ByteRegex: { pattern: string; max_match_len: number } };

export interface ByteSearchHit {
  offset: number;
  len: number;
  encoding: string | null;
  preview_hex: string;
  region: string | null;
  wal_frame?: number | null;
  page_number?: number | null;
  table_name?: string | null;
}

export type ExportFormat = 'Csv' | 'JsonLines';

export type BlobExportMode = 'Hex' | 'Base64' | 'Skip';

export interface ExportOptions {
  output_path: string | null;
  include_metadata_header: boolean;
  include_decoded_timestamps: boolean;
  timezone: string;
  blob_mode: BlobExportMode;
  limit: number | null;
}

export interface ExportResult {
  path: string;
  format: ExportFormat;
  row_count: number;
  bytes_written: number;
  sha256: string | null;
  meta_path: string | null;
}

export interface SessionEvent {
  ts_utc: string;
  source_id: SourceId | null;
  kind: string;
  meta: Record<string, string>;
}

export interface TreeNode {
  key: string;
  value_type: string;
  display_value: string;
  raw_value: string | null;
  children: TreeNode[];
}

export interface ServiceError {
  kind: string;
  message: string;
}

export interface SqlCipherParams {
  key: string;
  key_is_raw_hex?: boolean;
  cipher_compatibility?: number | null;
  cipher_page_size?: number | null;
  kdf_iter?: number | null;
  hmac_algorithm?: string | null;
  kdf_algorithm?: string | null;
}

export interface SqlQueryResult {
  columns: string[];
  rows: RowData[];
  truncated: boolean;
  elapsed_ms: number;
}

export interface RegionSpan {
  kind: string;
  offset: number;
  len: number;
  label: string | null;
}

export interface LocateResult {
  offset: number;
  page: number;
  page_size: number;
  kind: string;
  table: string | null;
  rowid: number | null;
  region: RegionSpan | null;
  description: string | null;
}

export interface DecodeNode {
  kind: string;
  label: string;
  offset: number;
  len: number;
  preview: string | null;
  value: string | null;
  children: DecodeNode[];
}

export interface RecoveredFragment {
  page_number: number;
  file_offset: number;
  len: number;
  status: string;
  region_kind: string;
  text_preview: string;
  raw_hex: string;
  table_name?: string | null;
  wal_frame_index?: number | null;
}

export interface RecoveredRecordField {
  name: string;
  value: string;
}

export interface RecoveredRecord {
  page_number: number;
  wal_frame_index?: number | null;
  file_offset: number;
  table_name?: string | null;
  rowid: number;
  region_kind: string;
  fields: RecoveredRecordField[];
}

export interface RecoveryReport {
  pages_scanned: number;
  total_pages: number;
  freelist_trunks_scanned: number;
  freelist_leaves_scanned: number;
  wal_frames_total: number;
  wal_frames_scanned: number;
  wal_old_frames_scanned: number;
  wal_truncated: boolean;
  truncated_pages: boolean;
  truncated_results: boolean;
  fragments: RecoveredFragment[];
  records?: RecoveredRecord[];
}

export interface BuildCapabilities {
  supports_sqlcipher: boolean;
}

export interface LogSearchMatch {
  line_no: number;
  byte_offset: number;
  preview: string;
}

export interface LogSearchResult {
  total_matches: number;
  lines_scanned: number;
  truncated: boolean;
  truncated_lines?: number;
  matches: LogSearchMatch[];
}

export interface ExtractedString {
  offset: number;
  len: number;
  encoding: string;
  text: string;
  truncated?: boolean;
}

export interface HexHighlight {
  offset: number;
  len: number;
  label?: string;
}
