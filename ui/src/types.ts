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
