// Async UI API. In Electron it forwards via Preload IPC to the Rust napi-rs
// native addon; in a plain browser preview it uses a read-only synthetic demo
// adapter with the same API.

import type {
  BlobExportMode,
  BuildCapabilities,
  ByteSearchHit,
  ByteSearchMode,
  CellValue,
  CountResult,
  DatasetId,
  DatasetSchema,
  DatasetSummary,
  DecodeNode,
  EpochInfo,
  ExportFormat,
  ExportOptions,
  ExportResult,
  ExtractedString,
  FieldSchema,
  FilterDiagnostic,
  FilterValidation,
  HashState,
  LocateResult,
  LogSearchMatch,
  LogSearchResult,
  PageResult,
  PageSummary,
  RawTarget,
  RecoveredFragment,
  RecoveryReport,
  RowData,
  SessionEvent,
  SortSpec,
  SourceId,
  SourceInfo,
  SqlCipherParams,
  SqlQueryResult,
  TimestampCandidateDto,
  TreeNode,
  VerifyReport,
  ViewMode,
} from './types';

declare global {
  interface Window {
    forensicApi?: {
      isElectron: boolean;
      invoke: (channel: string, args?: Record<string, unknown>) => Promise<unknown>;
      getPathForFile: (file: File) => string;
    };
  }
}

export const isElectronRuntime =
  typeof window !== 'undefined' && Boolean(window.forensicApi?.isElectron);

// Alias kept for existing component imports.
export const isTauriRuntime = isElectronRuntime;

function errorMessage(error: unknown): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  try {
    return JSON.stringify(error);
  } catch {
    return String(error);
  }
}

async function call<T>(channel: string, args?: Record<string, unknown>): Promise<T> {
  if (!window.forensicApi) {
    throw new Error('Electron preload bridge is unavailable');
  }
  try {
    return (await window.forensicApi.invoke(channel, args)) as T;
  } catch (error) {
    throw new Error(errorMessage(error));
  }
}

export interface ViewerApi {
  openSource(
    path: string,
    zeroCopy: boolean,
    copyDir: string | null,
    autoLinkCompanions?: boolean,
  ): Promise<SourceInfo>;
  closeSource(sourceId: SourceId): Promise<VerifyReport>;
  verifySource(sourceId: SourceId): Promise<VerifyReport>;
  hashStatus(sourceId: SourceId): Promise<HashState>;
  listSources(): Promise<SourceInfo[]>;
  listDatasets(sourceId: SourceId): Promise<DatasetSummary[]>;
  getSchema(sourceId: SourceId, datasetId: DatasetId): Promise<DatasetSchema>;
  getTree(sourceId: SourceId, datasetId: DatasetId): Promise<TreeNode>;
  setViewMode(sourceId: SourceId, mode: ViewMode): Promise<SourceInfo>;
  startQuery(
    sourceId: SourceId,
    datasetId: DatasetId,
    filter?: string | null,
    tzOffsetSecs?: number | null,
    pageSize?: number | null,
    sort?: SortSpec[] | null,
  ): Promise<string>;
  fetchQueryPage(
    queryId: string,
    cursor: string | null,
    limit: number,
  ): Promise<PageResult<RowData>>;
  countQuery(queryId: string): Promise<CountResult>;
  queryPage(
    sourceId: SourceId,
    datasetId: DatasetId,
    cursor: string | null,
    limit: number,
    filter?: string | null,
    tzOffsetSecs?: number | null,
  ): Promise<PageResult<RowData>>;
  countDataset(
    sourceId: SourceId,
    datasetId: DatasetId,
    filter?: string | null,
    tzOffsetSecs?: number | null,
  ): Promise<CountResult>;
  validateFilter(
    expr: string,
    sourceId: SourceId,
    datasetId: DatasetId,
  ): Promise<FilterValidation>;
  cancelQuery(queryId: string): Promise<void>;
  decodeTimestampCandidates(
    value: CellValue,
    tzOffsetSecs: number,
  ): Promise<TimestampCandidateDto[]>;
  decodeTimestampValue(
    value: CellValue,
    epoch: string,
    tzOffsetSecs: number,
  ): Promise<string | null>;
  timestampEpochs(): Promise<EpochInfo[]>;
  listPages(sourceId: SourceId, startPage: number, limit: number): Promise<PageSummary[]>;
  openSqlcipher(
    path: string,
    zeroCopy: boolean,
    copyDir: string | null,
    params: SqlCipherParams,
  ): Promise<SourceInfo>;
  executeSql(sourceId: SourceId, sql: string, limit?: number): Promise<SqlQueryResult>;
  locateOffset(sourceId: SourceId, offset: number): Promise<LocateResult>;
  locateRow(sourceId: SourceId, datasetId: DatasetId, rowid: number): Promise<LocateResult>;
  decodeBlob(target: RawTarget, maxDepth?: number): Promise<DecodeNode[]>;
  capabilities(): Promise<BuildCapabilities>;
  recoverDeleted(
    sourceId: SourceId,
    maxPages?: number,
    maxResults?: number,
  ): Promise<RecoveredFragment[]>;
  recoverDeletedReport(
    sourceId: SourceId,
    maxPages?: number,
    maxResults?: number,
    query?: string | null,
  ): Promise<RecoveryReport>;
  matchAppProfiles(sourceId: SourceId): Promise<
    Array<{
      id: string;
      name_zh: string;
      app: string;
      platform: string;
      queries: Array<{ id: string; title_zh: string; sql: string }>;
    }>
  >;
  listPlugins(): Promise<
    Array<{
      id: string;
      name: string;
      version: string;
      kind: string;
      license: string;
      description_zh: string;
    }>
  >;
  callPlugin(
    pluginId: string,
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>>;
  rawSize(target: RawTarget): Promise<number>;
  rawReadBinary(target: RawTarget, offset: number, len: number): Promise<Uint8Array>;
  getSessionLog(sourceId: SourceId | null): Promise<SessionEvent[]>;
  byteSearch(target: RawTarget, mode: ByteSearchMode): Promise<string>;
  startByteSearch(target: RawTarget, mode: ByteSearchMode): Promise<string>;
  searchStatus(searchId: string): Promise<{
    search_id: string;
    state: 'running' | 'completed' | 'cancelled' | 'failed';
    hit_count: number;
    truncated: boolean;
    truncated_reason: string | null;
    scanned_bytes: number;
    total_bytes: number;
    error: string | null;
  }>;
  searchHits(searchId: string, page: number, pageSize: number): Promise<PageResult<ByteSearchHit>>;
  cancelSearch(searchId: string): Promise<void>;
  exportDataset(
    sourceId: SourceId,
    datasetId: DatasetId,
    filter: string | null,
    tzOffsetSecs: number | null,
    format: ExportFormat,
    options: ExportOptions,
  ): Promise<ExportResult>;
  searchLog(
    sourceId: SourceId,
    query: string,
    isRegex: boolean,
    ignoreCase: boolean,
    stripAnsi: boolean,
    maxResults?: number,
  ): Promise<LogSearchResult>;
  readLogWindow(
    sourceId: SourceId,
    byteOffset: number,
    lineNoHint: number,
    maxLines?: number,
    stripAnsi?: boolean,
  ): Promise<LogSearchMatch[]>;
  extractStrings(
    target: RawTarget,
    encoding: string,
    minLen?: number,
    maxResults?: number,
    startOffset?: number,
    maxScanBytes?: number,
  ): Promise<ExtractedString[]>;
  pickFile(): Promise<string | null>;
}

// ---------------------------------------------------------------------------
// Electron IPC -> Rust napi-rs adapter
// ---------------------------------------------------------------------------

async function invokeRawReadBinary(
  target: RawTarget,
  offset: number,
  len: number,
): Promise<Uint8Array> {
  const result = await call<ArrayBuffer | Uint8Array | number[]>('raw_read_binary', {
    target,
    offset,
    len,
  });
  if (result instanceof Uint8Array) {
    return result;
  }
  if (result instanceof ArrayBuffer) {
    return new Uint8Array(result);
  }
  if (ArrayBuffer.isView(result)) {
    const view = result as ArrayBufferView;
    return new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  }
  if (Array.isArray(result)) {
    return Uint8Array.from(result);
  }
  return new Uint8Array(0);
}

const electronApi: ViewerApi = {
  openSource: (path, zeroCopy, copyDir, autoLinkCompanions = true) =>
    call<SourceInfo>('open_source', { path, zeroCopy, copyDir, autoLinkCompanions }),
  closeSource: (sourceId) => call<VerifyReport>('close_source', { sourceId }),
  verifySource: (sourceId) => call<VerifyReport>('verify_source', { sourceId }),
  hashStatus: (sourceId) => call<HashState>('hash_status', { sourceId }),
  listSources: () => call<SourceInfo[]>('list_sources'),
  listDatasets: (sourceId) => call<DatasetSummary[]>('list_datasets', { sourceId }),
  getSchema: (sourceId, datasetId) => call<DatasetSchema>('get_schema', { sourceId, datasetId }),
  getTree: (sourceId, datasetId) => call<TreeNode>('get_tree', { sourceId, datasetId }),
  setViewMode: (sourceId, mode) => call<SourceInfo>('set_view_mode', { sourceId, mode }),
  startQuery: (sourceId, datasetId, filter = null, tzOffsetSecs = null, pageSize = null, sort = null) =>
    call<string>('start_query', {
      sourceId,
      datasetId,
      filter,
      tzOffsetSecs,
      pageSize,
      sort,
    }),
  fetchQueryPage: (queryId, cursor, limit) =>
    call<PageResult<RowData>>('fetch_query_page', {
      queryId,
      cursor,
      limit,
    }),
  countQuery: (queryId) => call<CountResult>('count_query', { queryId }),
  queryPage: (sourceId, datasetId, cursor, limit, filter = null, tzOffsetSecs = null) =>
    call<PageResult<RowData>>('query_page', {
      sourceId,
      datasetId,
      cursor,
      limit,
      filter,
      tzOffsetSecs,
    }),
  countDataset: (sourceId, datasetId, filter = null, tzOffsetSecs = null) =>
    call<CountResult>('count_dataset', {
      sourceId,
      datasetId,
      filter,
      tzOffsetSecs,
    }),
  validateFilter: (expr, sourceId, datasetId) =>
    call<FilterValidation>('validate_filter', { expr, sourceId, datasetId }),
  cancelQuery: async (queryId) => {
    await call<void>('cancel_query', { queryId });
  },
  decodeTimestampCandidates: async (value, tzOffsetSecs) => {
    const raw = await call<
      Array<{
        epoch: string;
        label_zh?: string;
        utc_ms: number;
        iso8601: string;
        confidence?: number;
      }>
    >('decode_timestamp_candidates', { value, tzOffsetSecs });
    return raw.map((item) => ({
      epoch: item.epoch,
      unix_ms: item.utc_ms,
      formatted: item.iso8601,
      label_zh: item.label_zh,
      confidence: item.confidence,
    }));
  },
  decodeTimestampValue: (value, epoch, tzOffsetSecs) =>
    call<string | null>('decode_timestamp_value', { value, epoch, tzOffsetSecs }),
  timestampEpochs: () => call<EpochInfo[]>('timestamp_epochs'),
  listPages: (sourceId, startPage, limit) =>
    call<PageSummary[]>('list_pages', { sourceId, startPage, limit }),
  openSqlcipher: (path, zeroCopy, copyDir, params) =>
    call<SourceInfo>('open_sqlcipher', { path, zeroCopy, copyDir, params }),
  executeSql: (sourceId, sql, limit = 1000) =>
    call<SqlQueryResult>('execute_sql', { sourceId, sql, limit }),
  locateOffset: (sourceId, offset) => call<LocateResult>('locate_offset', { sourceId, offset }),
  locateRow: (sourceId, datasetId, rowid) =>
    call<LocateResult>('locate_row', { sourceId, datasetId, rowid }),
  decodeBlob: (target, maxDepth = 4) => call<DecodeNode[]>('decode_blob', { target, maxDepth }),
  capabilities: () => call<BuildCapabilities>('capabilities', {}),
  recoverDeleted: (sourceId, maxPages = 512, maxResults = 500) =>
    call('recover_deleted', { sourceId, maxPages, maxResults }),
  recoverDeletedReport: (sourceId, maxPages = 4096, maxResults = 2000, query = null) =>
    call<RecoveryReport>('recover_deleted_report', { sourceId, maxPages, maxResults, query }),
  matchAppProfiles: (sourceId) => call('match_app_profiles', { sourceId }),
  listPlugins: () => call('list_plugins'),
  callPlugin: (pluginId, method, params) => call('call_plugin', { pluginId, method, params }),
  rawSize: (target) => call<number>('raw_size', { target }),
  rawReadBinary: invokeRawReadBinary,
  getSessionLog: (sourceId) => call<SessionEvent[]>('get_session_log', { sourceId }),
  byteSearch: (target, mode) => call<string>('byte_search', { target, mode }),
  startByteSearch: (target, mode) => call<string>('start_byte_search', { target, mode }),
  searchStatus: (searchId) => call('search_status', { searchId }),
  searchHits: (searchId, page, pageSize) =>
    call<PageResult<ByteSearchHit>>('search_hits', { searchId, page, pageSize }),
  cancelSearch: async (searchId) => {
    await call<void>('cancel_search', { searchId });
  },
  exportDataset: (sourceId, datasetId, filter, tzOffsetSecs, format, options) =>
    call<ExportResult>('export_dataset', {
      sourceId,
      datasetId,
      filter,
      tzOffsetSecs,
      format,
      options,
    }),
  searchLog: (sourceId, query, isRegex, ignoreCase, stripAnsi, maxResults = 5000) =>
    call<LogSearchResult>('search_log', {
      sourceId,
      query,
      isRegex,
      ignoreCase,
      stripAnsi,
      maxResults,
    }),
  readLogWindow: (sourceId, byteOffset, lineNoHint, maxLines = 40, stripAnsi = true) =>
    call<LogSearchMatch[]>('read_log_window', {
      sourceId,
      byteOffset,
      lineNoHint,
      maxLines,
      stripAnsi,
    }),
  extractStrings: (
    target,
    encoding,
    minLen = 4,
    maxResults = 500,
    startOffset = 0,
    maxScanBytes = 4 * 1024 * 1024,
  ) =>
    call<ExtractedString[]>('extract_strings', {
      target,
      encoding,
      minLen,
      maxResults,
      startOffset,
      maxScanBytes,
    }),
  pickFile: () => call<string | null>('pick_file'),
};

// ---------------------------------------------------------------------------
// Browser preview demo adapter (read-only synthetic data)
// ---------------------------------------------------------------------------

interface DemoSource {
  info: SourceInfo;
  datasets: DatasetSummary[];
  schemas: Map<string, DatasetSchema>;
  rows: Map<string, RowData[]>;
  tree: TreeNode | null;
  bytes: Uint8Array;
  blobs: Map<string, Uint8Array>;
}

interface DemoSearchSession {
  hits: ByteSearchHit[];
  cancelled: boolean;
}

const demoState = {
  counter: 0,
  searchCounter: 0,
  sources: new Map<string, DemoSource>(),
  searches: new Map<string, DemoSearchSession>(),
  events: [
    {
      ts_utc: '2026-01-01T00:00:00.000Z',
      source_id: null,
      kind: 'session_start',
      meta: { mode: 'browser-preview' },
    },
  ] as SessionEvent[],
  pickIndex: 0,
};

const DEMO_PATHS = [
  'demo://synthetic/contacts.db',
  'demo://synthetic/preferences.plist',
  'demo://synthetic/carve.bin',
];

function toHex(bytes: Uint8Array): string {
  let output = '';
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, '0');
  }
  return output;
}

function makeBytes(length: number, seed: number): Uint8Array {
  const bytes = new Uint8Array(length);
  let state = (seed * 2654435761) >>> 0 || 0x9e3779b9;
  for (let index = 0; index < length; index += 1) {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    bytes[index] = state & 0xff;
  }
  return bytes;
}

function makeSha256(seedText: string): string {
  let hash = 0x811c9dc5;
  let output = '';
  for (let block = 0; block < 8; block += 1) {
    for (const char of seedText) {
      hash ^= char.charCodeAt(0);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    hash ^= block + 0x9e3779b9;
    output += hash.toString(16).padStart(8, '0');
  }
  return output.slice(0, 64);
}

function nowUtc(): string {
  return new Date().toISOString();
}

function pushEvent(sourceId: SourceId | null, kind: string, meta: Record<string, string>): void {
  demoState.events.push({ ts_utc: nowUtc(), source_id: sourceId, kind, meta });
}

function field(
  name: string,
  declaredType: string,
  affinity: string,
  semantic: FieldSchema['semantic'] = null,
): FieldSchema {
  return {
    name,
    declared_type: declaredType,
    storage_affinity: affinity,
    semantic,
    pushdown: false,
  };
}

function makeBlobRef(blobId: string, bytes: Uint8Array): CellValue {
  return {
    kind: 'BlobRef',
    value: {
      id: blobId,
      len: bytes.length,
      preview_hex: toHex(bytes.slice(0, 8)),
    },
  };
}

interface SqliteDemoData {
  datasets: DatasetSummary[];
  schemas: Map<string, DatasetSchema>;
  rows: Map<string, RowData[]>;
  blobs: Map<string, Uint8Array>;
  bytes: Uint8Array;
}

function buildSqliteDemo(sourceId: string): SqliteDemoData {
  const mainBytes = makeBytes(2048, 17);
  mainBytes.set([0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00], 0);

  const names = [
    'Alice Chen',
    'Bob Lin',
    'Carol Wu',
    'David Park',
    'Elena Zhao',
    'Frank Liu',
    'Grace Sun',
    'Henry Zhou',
    'Iris Tang',
    'Jack Ma',
  ];
  const blobs = new Map<string, Uint8Array>();
  const contacts: RowData[] = [];
  for (let index = 1; index <= 45; index += 1) {
    const blobId = `blob-avatar-${index}`;
    const blobBytes = makeBytes(32, index * 13 + 7);
    blobs.set(blobId, blobBytes);
    contacts.push({
      rowid: index,
      values: [
        { kind: 'Int', value: index },
        { kind: 'Text', value: `${names[(index - 1) % names.length]} #${index}` },
        index % 7 === 0
          ? { kind: 'Null' }
          : { kind: 'Text', value: `user${index}@example.test` },
        { kind: 'Float', value: Number((50 + ((index * 7) % 50) + (index % 4) * 0.25).toFixed(2)) },
        { kind: 'Int', value: index % 2 },
        makeBlobRef(blobId, blobBytes),
        index % 5 === 0 ? { kind: 'Null' } : { kind: 'Text', value: `Case note ${index}` },
        { kind: 'Int', value: 1735689600000 + index * 3600000 },
      ],
    });
  }

  const messages: RowData[] = [];
  for (let index = 1; index <= 24; index += 1) {
    const attachmentBytes = makeBytes(48, index * 29 + 3);
    const attachmentId = `blob-attachment-${index}`;
    blobs.set(attachmentId, attachmentBytes);
    messages.push({
      rowid: index,
      values: [
        { kind: 'Int', value: index },
        { kind: 'Int', value: ((index - 1) % 45) + 1 },
        { kind: 'Text', value: `Synthetic message body ${index}` },
        { kind: 'Int', value: 1767225600 + index * 3600 },
        index % 4 === 0 ? makeBlobRef(attachmentId, attachmentBytes) : { kind: 'Null' },
      ],
    });
  }

  const activeContacts: RowData[] = contacts
    .filter((row) => {
      const active = row.values[4];
      return active.kind === 'Int' && active.value === 1;
    })
    .map((row, index) => ({
      rowid: index + 1,
      values: [row.values[0], row.values[1], row.values[2], row.values[3]],
    }));

  const schemas = new Map<string, DatasetSchema>();
  schemas.set('contacts', {
    source_id: sourceId,
    dataset_id: 'contacts',
    fields: [
      field('id', 'INTEGER', 'INTEGER'),
      field('name', 'TEXT', 'TEXT'),
      field('email', 'TEXT', 'TEXT'),
      field('score', 'REAL', 'REAL'),
      field('active', 'INTEGER', 'INTEGER'),
      field('avatar', 'BLOB', 'BLOB'),
      field('note', 'TEXT', 'TEXT'),
      field('created_at', 'INTEGER', 'INTEGER', {
        kind: 'timestamp',
        epoch: 'unix_ms',
        translatable: false,
      }),
    ],
    rowid_column: 'rowid',
    primary_key: ['id'],
  });
  schemas.set('messages', {
    source_id: sourceId,
    dataset_id: 'messages',
    fields: [
      field('id', 'INTEGER', 'INTEGER'),
      field('contact_id', 'INTEGER', 'INTEGER'),
      field('body', 'TEXT', 'TEXT'),
      field('sent_at', 'INTEGER', 'INTEGER', {
        kind: 'timestamp',
        epoch: 'unix_s',
        translatable: false,
      }),
      field('attachment', 'BLOB', 'BLOB'),
    ],
    rowid_column: 'rowid',
    primary_key: ['id'],
  });
  schemas.set('active_contacts', {
    source_id: sourceId,
    dataset_id: 'active_contacts',
    fields: [
      field('id', 'INTEGER', 'INTEGER'),
      field('name', 'TEXT', 'TEXT'),
      field('email', 'TEXT', 'TEXT'),
      field('score', 'REAL', 'REAL'),
    ],
    rowid_column: null,
    primary_key: [],
  });

  const datasets: DatasetSummary[] = [
    {
      id: 'contacts',
      source_id: sourceId,
      name: 'contacts',
      kind: 'Table',
      row_count_estimate: contacts.length,
    },
    {
      id: 'messages',
      source_id: sourceId,
      name: 'messages',
      kind: 'Table',
      row_count_estimate: messages.length,
    },
    {
      id: 'active_contacts',
      source_id: sourceId,
      name: 'active_contacts',
      kind: 'View',
      row_count_estimate: activeContacts.length,
    },
  ];

  const rows = new Map<string, RowData[]>();
  rows.set('contacts', contacts);
  rows.set('messages', messages);
  rows.set('active_contacts', activeContacts);

  return { datasets, schemas, rows, blobs, bytes: mainBytes };
}

function buildPlistDemo(sourceId: string): SqliteDemoData {
  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>CFBundleIdentifier</key><string>org.forensicdb.demo</string>',
    '  <key>CFBundleVersion</key><string>0.1.0</string>',
    '  <key>Preferences</key>',
    '  <dict>',
    '    <key>AutoUpdate</key><true/>',
    '    <key>MaxRecent</key><integer>10</integer>',
    '    <key>LastPath</key><string>/cases/demo/evidence.db</string>',
    '  </dict>',
    '  <key>RecentFiles</key>',
    '  <array>',
    '    <string>evidence-01.db</string>',
    '    <string>evidence-02.db</string>',
    '    <string>notes.txt</string>',
    '  </array>',
    '</dict>',
    '</plist>',
  ].join('\n');
  const bytes = new TextEncoder().encode(xml);

  const rows: RowData[] = [
    {
      rowid: 1,
      values: [
        { kind: 'Text', value: 'CFBundleIdentifier' },
        { kind: 'Text', value: 'String' },
        { kind: 'Text', value: 'org.forensicdb.demo' },
      ],
    },
    {
      rowid: 2,
      values: [
        { kind: 'Text', value: 'CFBundleVersion' },
        { kind: 'Text', value: 'String' },
        { kind: 'Text', value: '0.1.0' },
      ],
    },
    {
      rowid: 3,
      values: [
        { kind: 'Text', value: 'Preferences.AutoUpdate' },
        { kind: 'Text', value: 'Bool' },
        { kind: 'Text', value: 'true' },
      ],
    },
    {
      rowid: 4,
      values: [
        { kind: 'Text', value: 'Preferences.MaxRecent' },
        { kind: 'Text', value: 'Int' },
        { kind: 'Text', value: '10' },
      ],
    },
  ];

  const schemas = new Map<string, DatasetSchema>();
  schemas.set('root', {
    source_id: sourceId,
    dataset_id: 'root',
    fields: [
      field('path', 'TEXT', 'TEXT'),
      field('type', 'TEXT', 'TEXT'),
      field('value', 'TEXT', 'TEXT'),
    ],
    rowid_column: null,
    primary_key: [],
  });

  const datasets: DatasetSummary[] = [
    {
      id: 'root',
      source_id: sourceId,
      name: 'root',
      kind: 'PlistRoot',
      row_count_estimate: rows.length,
    },
  ];
  const rowMap = new Map<string, RowData[]>();
  rowMap.set('root', rows);
  return { datasets, schemas, rows: rowMap, blobs: new Map(), bytes };
}

function buildRawDemo(sourceId: string): SqliteDemoData {
  const bytes = makeBytes(1024, 99);
  const datasets: DatasetSummary[] = [
    {
      id: 'raw',
      source_id: sourceId,
      name: 'raw',
      kind: 'RawHex',
      row_count_estimate: null,
    },
  ];
  const schemas = new Map<string, DatasetSchema>();
  schemas.set('raw', {
    source_id: sourceId,
    dataset_id: 'raw',
    fields: [],
    rowid_column: null,
    primary_key: [],
  });
  const rows = new Map<string, RowData[]>();
  rows.set('raw', []);
  return { datasets, schemas, rows, blobs: new Map(), bytes };
}

function demoOpenSource(
  path: string,
  zeroCopy: boolean,
  copyDir: string | null,
): SourceInfo {
  const trimmed = path.trim();
  if (!trimmed) {
    throw new Error('evidence path must not be empty');
  }
  demoState.counter += 1;
  const sourceId = `demo-src-${demoState.counter}`;
  const lower = trimmed.toLowerCase();
  const format = lower.endsWith('.plist')
    ? 'plist'
    : lower.endsWith('.bin') || lower.endsWith('.raw') || lower.endsWith('.txt')
      ? 'raw'
      : 'sqlite';
  const data =
    format === 'plist'
      ? buildPlistDemo(sourceId)
      : format === 'raw'
        ? buildRawDemo(sourceId)
        : buildSqliteDemo(sourceId);

  const segments = trimmed.split(/[\\/]/);
  const name = segments[segments.length - 1] || trimmed;
  const sha256 = makeSha256(trimmed);
  const info: SourceInfo = {
    id: sourceId,
    path: trimmed,
    name,
    size_bytes: data.bytes.length,
    mtime_unix_ms: 1767225600000,
    sha256,
    hash_state: { Ready: { sha256 } },
    format,
    view_mode: zeroCopy ? 'MainOnly' : 'MainWithWal',
    read_only: true,
    working_copy_dir: zeroCopy
      ? null
      : copyDir
        ? `${copyDir}/${sourceId}/copy`
        : `demo://working-copy/${sourceId}/copy`,
    capabilities: {
      read_only: true,
      can_write: false,
      supports_wal_views: format === 'sqlite',
      supports_sqlcipher: false,
    },
  };

  const tree: TreeNode | null =
    format === 'plist'
      ? buildPlistDemoTree()
      : format === 'raw'
        ? {
            key: 'raw',
            value_type: 'RawHex',
            display_value: `${data.bytes.length} bytes`,
            raw_value: null,
            children: [],
          }
        : null;

  demoState.sources.set(sourceId, {
    info,
    datasets: data.datasets,
    schemas: data.schemas,
    rows: data.rows,
    tree,
    bytes: data.bytes,
    blobs: data.blobs,
  });
  pushEvent(sourceId, 'open', {
    path: trimmed,
    mode: zeroCopy ? 'zero_copy_immutable' : 'working_copy',
    size_bytes: String(data.bytes.length),
  });
  return info;
}

function buildPlistDemoTree(): TreeNode {
  const leaf = (key: string, type: string, value: string): TreeNode => ({
    key,
    value_type: type,
    display_value: value,
    raw_value: value,
    children: [],
  });
  return {
    key: 'root',
    value_type: 'Dict',
    display_value: '{4 items}',
    raw_value: null,
    children: [
      leaf('CFBundleIdentifier', 'String', 'org.forensicdb.demo'),
      leaf('CFBundleVersion', 'String', '0.1.0'),
      {
        key: 'Preferences',
        value_type: 'Dict',
        display_value: '{3 items}',
        raw_value: null,
        children: [
          leaf('AutoUpdate', 'Bool', 'true'),
          leaf('MaxRecent', 'Int', '10'),
          leaf('LastPath', 'String', '/cases/demo/evidence.db'),
        ],
      },
      {
        key: 'RecentFiles',
        value_type: 'Array',
        display_value: '[3 items]',
        raw_value: null,
        children: [
          leaf('[0]', 'String', 'evidence-01.db'),
          leaf('[1]', 'String', 'evidence-02.db'),
          leaf('[2]', 'String', 'notes.txt'),
        ],
      },
    ],
  };
}

function requireDemoSource(sourceId: SourceId): DemoSource {
  const source = demoState.sources.get(sourceId);
  if (!source) {
    throw new Error(`evidence source is not open: ${sourceId}`);
  }
  return source;
}

function demoReport(sourceId: SourceId): VerifyReport {
  const source = requireDemoSource(sourceId);
  const sha = source.info.sha256;
  return {
    source_id: sourceId,
    ok: true,
    recorded_sha256: sha,
    current_sha256: sha,
    hash_matches: sha !== null,
    mtime_unchanged: true,
    warnings: [],
  };
}

function findDemoBlob(blobId: string): Uint8Array | null {
  for (const source of demoState.sources.values()) {
    const blob = source.blobs.get(blobId);
    if (blob) {
      return blob;
    }
  }
  return null;
}

function demoBytesForTarget(target: RawTarget): Uint8Array {
  if ('SourceMain' in target) {
    return requireDemoSource(target.SourceMain).bytes;
  }
  if ('SourceWal' in target) {
    requireDemoSource(target.SourceWal);
    return new Uint8Array(0);
  }
  const blob = findDemoBlob(target.Blob);
  if (!blob) {
    throw new Error(`blob reference not found: ${target.Blob}`);
  }
  return blob;
}

// ---------------------------------------------------------------------------
// Browser preview demo byte search & export
// ---------------------------------------------------------------------------

type DemoEncKind = 'utf-8' | 'ascii' | 'utf-16le' | 'utf-16be' | 'latin-1';

const DEMO_SEARCH_PREVIEW_CONTEXT = 16;
const DEMO_SEARCH_MAX_HITS = 100_000;

function parseDemoEncoding(name: string): DemoEncKind | null {
  switch (name.trim().toLowerCase()) {
    case 'utf-8':
    case 'utf8':
      return 'utf-8';
    case 'ascii':
    case 'us-ascii':
      return 'ascii';
    case 'utf-16le':
    case 'utf16le':
      return 'utf-16le';
    case 'utf-16be':
    case 'utf16be':
      return 'utf-16be';
    case 'latin-1':
    case 'latin1':
    case 'iso-8859-1':
      return 'latin-1';
    default:
      return null;
  }
}

function demoEncodePattern(pattern: string, encoding: DemoEncKind): Uint8Array {
  if (encoding === 'utf-8') {
    return new TextEncoder().encode(pattern);
  }
  if (encoding === 'ascii') {
    if (!/^[\x00-\x7f]*$/.test(pattern)) {
      throw new Error('ascii encoding requires an ASCII-only pattern');
    }
    return Uint8Array.from(pattern, (ch) => ch.charCodeAt(0));
  }
  if (encoding === 'latin-1') {
    const out = new Uint8Array(pattern.length);
    for (let index = 0; index < pattern.length; index += 1) {
      const code = pattern.charCodeAt(index);
      if (code > 0xff) {
        throw new Error(
          `latin-1 encoding cannot represent character U+${code.toString(16).toUpperCase().padStart(4, '0')}`,
        );
      }
      out[index] = code;
    }
    return out;
  }
  const out: number[] = [];
  for (let index = 0; index < pattern.length; index += 1) {
    const unit = pattern.charCodeAt(index);
    if (encoding === 'utf-16le') {
      out.push(unit & 0xff, (unit >>> 8) & 0xff);
    } else {
      out.push((unit >>> 8) & 0xff, unit & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function demoFoldAscii(bytes: Uint8Array, encoding: DemoEncKind): Uint8Array {
  const out = bytes.slice();
  if (encoding === 'utf-16le') {
    for (let index = 0; index + 1 < out.length; index += 1) {
      if (out[index] >= 0x41 && out[index] <= 0x5a && out[index + 1] === 0x00) {
        out[index] += 0x20;
      }
    }
    return out;
  }
  if (encoding === 'utf-16be') {
    for (let index = 0; index + 1 < out.length; index += 1) {
      if (out[index] === 0x00 && out[index + 1] >= 0x41 && out[index + 1] <= 0x5a) {
        out[index + 1] += 0x20;
      }
    }
    return out;
  }
  for (let index = 0; index < out.length; index += 1) {
    if (out[index] >= 0x41 && out[index] <= 0x5a) {
      out[index] += 0x20;
    }
  }
  return out;
}

function demoParseHexPattern(pattern: string): (number | null)[] {
  const compact = pattern.replace(/\s+/g, '');
  if (compact.length === 0) {
    throw new Error('hex pattern must not be empty');
  }
  if (compact.length % 2 !== 0) {
    throw new Error('hex pattern must contain an even number of digits');
  }
  const out: (number | null)[] = [];
  for (let index = 0; index < compact.length; index += 2) {
    const token = compact.slice(index, index + 2);
    if (token === '??') {
      out.push(null);
    } else if (token.includes('?')) {
      throw new Error(`invalid hex wildcard token: ${token}`);
    } else if (!/^[0-9a-fA-F]{2}$/.test(token)) {
      throw new Error(`invalid hex byte: ${token}`);
    } else {
      out.push(Number.parseInt(token, 16));
    }
  }
  return out;
}

function demoPreviewHex(bytes: Uint8Array, offset: number, len: number): string {
  const from = Math.max(0, offset - DEMO_SEARCH_PREVIEW_CONTEXT);
  const to = Math.min(bytes.length, offset + len + DEMO_SEARCH_PREVIEW_CONTEXT);
  return toHex(bytes.slice(from, to));
}

function demoFindHits(bytes: Uint8Array, mode: ByteSearchMode): ByteSearchHit[] {
  const found: { offset: number; len: number; encoding: string | null }[] = [];
  if ('Text' in mode) {
    const { pattern, encodings, ascii_case_insensitive } = mode.Text;
    if (pattern.length === 0) {
      throw new Error('text search pattern must not be empty');
    }
    const requested = encodings.length === 0 ? ['utf-8'] : encodings;
    const seen = new Set<string>();
    for (const name of requested) {
      const kind = parseDemoEncoding(name);
      if (!kind) {
        throw new Error(`unsupported text encoding: ${name}`);
      }
      let needle = demoEncodePattern(pattern, kind);
      if (ascii_case_insensitive) {
        needle = demoFoldAscii(needle, kind);
      }
      if (needle.length === 0) {
        continue;
      }
      const haystack = ascii_case_insensitive ? demoFoldAscii(bytes, kind) : bytes;
      let cursor = 0;
      while (cursor + needle.length <= haystack.length) {
        let matched = true;
        for (let idx = 0; idx < needle.length; idx += 1) {
          if (haystack[cursor + idx] !== needle[idx]) {
            matched = false;
            break;
          }
        }
        if (matched) {
          const key = `${cursor}|${kind}`;
          if (!seen.has(key)) {
            seen.add(key);
            found.push({ offset: cursor, len: needle.length, encoding: kind });
            if (found.length >= DEMO_SEARCH_MAX_HITS) {
              break;
            }
          }
          cursor += needle.length;
        } else {
          cursor += 1;
        }
      }
      if (found.length >= DEMO_SEARCH_MAX_HITS) {
        break;
      }
    }
  } else if ('HexPattern' in mode) {
    const pattern = demoParseHexPattern(mode.HexPattern.pattern);
    const plen = pattern.length;
    for (let start = 0; start + plen <= bytes.length; start += 1) {
      let matched = true;
      for (let idx = 0; idx < plen; idx += 1) {
        const expected = pattern[idx];
        if (expected !== null && bytes[start + idx] !== expected) {
          matched = false;
          break;
        }
      }
      if (matched) {
        found.push({ offset: start, len: plen, encoding: null });
        if (found.length >= DEMO_SEARCH_MAX_HITS) {
          break;
        }
      }
    }
  } else {
    const { pattern, max_match_len } = mode.ByteRegex;
    if (pattern.length === 0) {
      throw new Error('byte regex pattern must not be empty');
    }
    const limit = max_match_len === 0 ? 4096 : Math.min(max_match_len, 65_536);
    let regex: RegExp;
    try {
      regex = new RegExp(pattern, 'g');
    } catch (error) {
      throw new Error(
        `invalid byte regex: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    let latin1 = '';
    for (let index = 0; index < bytes.length; index += 0x8000) {
      latin1 += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
    }
    let match: RegExpExecArray | null;
    while ((match = regex.exec(latin1)) !== null) {
      if (match[0].length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      if (match[0].length > limit) {
        throw new Error(
          `regex match of length ${match[0].length} exceeds max_match_len ${limit}`,
        );
      }
      found.push({ offset: match.index, len: match[0].length, encoding: null });
      if (found.length >= DEMO_SEARCH_MAX_HITS) {
        break;
      }
    }
  }
  found.sort(
    (left, right) =>
      left.offset - right.offset ||
      (left.encoding ?? '').localeCompare(right.encoding ?? ''),
  );
  return found.map((item) => ({
    offset: item.offset,
    len: item.len,
    encoding: item.encoding,
    preview_hex: demoPreviewHex(bytes, item.offset, item.len),
    region: null,
  }));
}

function demoCsvEscape(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

function demoBlobText(
  bytes: Uint8Array | null,
  previewHex: string,
  mode: BlobExportMode,
): string {
  if (mode === 'Skip') {
    return '';
  }
  if (mode === 'Hex') {
    return bytes ? toHex(bytes) : previewHex;
  }
  if (!bytes) {
    return '';
  }
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function demoSerializeExport(
  source: DemoSource,
  schema: DatasetSchema,
  rows: RowData[],
  format: ExportFormat,
  options: ExportOptions,
): Uint8Array {
  const cellText = (cell: CellValue): string | number | null => {
    switch (cell.kind) {
      case 'Null':
        return null;
      case 'Int':
      case 'Float':
        return cell.value;
      case 'Text':
        return cell.value;
      case 'BlobRef': {
        const bytes = source.blobs.get(cell.value.id) ?? findDemoBlob(cell.value.id);
        return demoBlobText(bytes, cell.value.preview_hex, options.blob_mode);
      }
    }
  };
  if (format === 'Csv') {
    const lines: string[] = [];
    if (options.include_metadata_header) {
      lines.push(`# dataset=${schema.dataset_id} timezone=${options.timezone}`);
    }
    lines.push(schema.fields.map((item) => demoCsvEscape(item.name)).join(','));
    for (const row of rows) {
      lines.push(
        row.values
          .map((cell) => {
            const value = cellText(cell);
            return value === null ? '' : demoCsvEscape(String(value));
          })
          .join(','),
      );
    }
    return new TextEncoder().encode(`${lines.join('\n')}\n`);
  }
  const lines: string[] = [];
  if (options.include_metadata_header) {
    lines.push(
      JSON.stringify({
        provenance: { dataset: schema.dataset_id, timezone: options.timezone },
      }),
    );
  }
  for (const row of rows) {
    const object: Record<string, string | number | null> = {};
    schema.fields.forEach((item, index) => {
      object[item.name] = cellText(row.values[index] ?? { kind: 'Null' });
    });
    lines.push(JSON.stringify(object));
  }
  return new TextEncoder().encode(`${lines.join('\n')}\n`);
}

// ---------------------------------------------------------------------------
// Browser preview demo filter engine & timestamp decoding
// ---------------------------------------------------------------------------

interface DemoLiteral {
  kind: 'string' | 'number' | 'bool';
  value: string | number | boolean;
}

type DemoFilterExpr =
  | { kind: 'and' | 'or'; left: DemoFilterExpr; right: DemoFilterExpr }
  | { kind: 'not'; expr: DemoFilterExpr }
  | { kind: 'is_null'; field: string; negated: boolean }
  | { kind: 'compare'; field: string; op: string; literal: DemoLiteral };

interface DemoToken {
  kind: 'ident' | 'string' | 'number' | 'op' | 'lparen' | 'rparen' | 'eof';
  text: string;
  start: number;
  end: number;
  literal?: DemoLiteral;
}

class DemoFilterError extends Error {
  diagnostic: FilterDiagnostic;

  constructor(message: string, start: number, end: number) {
    super(message);
    this.name = 'DemoFilterError';
    this.diagnostic = { message, span_start: start, span_end: end };
  }
}

function lexDemoFilter(input: string): DemoToken[] {
  const tokens: DemoToken[] = [];
  let index = 0;
  while (index < input.length) {
    const ch = input[index];
    if (/\s/.test(ch)) {
      index += 1;
      continue;
    }
    const start = index;
    if (ch === '"') {
      index += 1;
      let value = '';
      let closed = false;
      const escapes: Record<string, string> = {
        '"': '"',
        '\\': '\\',
        n: '\n',
        r: '\r',
        t: '\t',
      };
      while (index < input.length) {
        const current = input[index];
        if (current === '\\') {
          if (index + 1 >= input.length) {
            break;
          }
          const escaped = input[index + 1];
          if (!Object.prototype.hasOwnProperty.call(escapes, escaped)) {
            throw new DemoFilterError(
              `invalid_escape: invalid escape sequence '\\${escaped}'`,
              index,
              index + 2,
            );
          }
          value += escapes[escaped];
          index += 2;
          continue;
        }
        if (current === '"') {
          closed = true;
          index += 1;
          break;
        }
        value += current;
        index += 1;
      }
      if (!closed) {
        throw new DemoFilterError(
          'unterminated_string: unterminated string literal',
          start,
          input.length,
        );
      }
      tokens.push({
        kind: 'string',
        text: input.slice(start, index),
        start,
        end: index,
        literal: { kind: 'string', value },
      });
      continue;
    }
    if (ch === '`') {
      index += 1;
      let value = '';
      let closed = false;
      while (index < input.length) {
        const current = input[index];
        if (current === '\\' && index + 1 < input.length) {
          value += input[index + 1];
          index += 2;
          continue;
        }
        if (current === '`') {
          closed = true;
          index += 1;
          break;
        }
        value += current;
        index += 1;
      }
      if (!closed) {
        throw new DemoFilterError(
          'unterminated_identifier: unterminated backtick identifier',
          start,
          input.length,
        );
      }
      tokens.push({ kind: 'ident', text: value, start, end: index });
      continue;
    }
    if (ch === '(') {
      tokens.push({ kind: 'lparen', text: '(', start, end: index + 1 });
      index += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen', text: ')', start, end: index + 1 });
      index += 1;
      continue;
    }
    if (ch === '&' && input[index + 1] === '&') {
      tokens.push({ kind: 'op', text: '&&', start, end: index + 2 });
      index += 2;
      continue;
    }
    if (ch === '|' && input[index + 1] === '|') {
      tokens.push({ kind: 'op', text: '||', start, end: index + 2 });
      index += 2;
      continue;
    }
    if (
      (ch === '=' || ch === '!' || ch === '<' || ch === '>') &&
      input[index + 1] === '='
    ) {
      tokens.push({ kind: 'op', text: `${ch}=`, start, end: index + 2 });
      index += 2;
      continue;
    }
    if (ch === '<' || ch === '>') {
      tokens.push({ kind: 'op', text: ch, start, end: index + 1 });
      index += 1;
      continue;
    }
    if (ch === '!') {
      tokens.push({ kind: 'op', text: '!', start, end: index + 1 });
      index += 1;
      continue;
    }
    if (ch === '=') {
      throw new DemoFilterError("unexpected_token: unexpected token '='", start, index + 1);
    }
    if (/\d/.test(ch) || (ch === '-' && /\d/.test(input[index + 1] ?? ''))) {
      let cursor = index;
      if (input[cursor] === '-') {
        cursor += 1;
      }
      while (/\d/.test(input[cursor] ?? '')) {
        cursor += 1;
      }
      if (input[cursor] === '.' && /\d/.test(input[cursor + 1] ?? '')) {
        cursor += 1;
        while (/\d/.test(input[cursor] ?? '')) {
          cursor += 1;
        }
      }
      const text = input.slice(start, cursor);
      const value = Number(text);
      if (!Number.isFinite(value)) {
        throw new DemoFilterError('invalid_number: invalid number literal', start, cursor);
      }
      tokens.push({
        kind: 'number',
        text,
        start,
        end: cursor,
        literal: { kind: 'number', value },
      });
      index = cursor;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let cursor = index + 1;
      while (/[A-Za-z0-9_]/.test(input[cursor] ?? '')) {
        cursor += 1;
      }
      tokens.push({ kind: 'ident', text: input.slice(start, cursor), start, end: cursor });
      index = cursor;
      continue;
    }
    throw new DemoFilterError(
      `unexpected_token: unexpected character '${ch}'`,
      start,
      index + 1,
    );
  }
  tokens.push({ kind: 'eof', text: '', start: input.length, end: input.length });
  return tokens;
}

class DemoFilterParser {
  private readonly tokens: DemoToken[];
  private readonly fields: Set<string>;
  private pos = 0;

  constructor(input: string, schema: DatasetSchema) {
    this.tokens = lexDemoFilter(input);
    this.fields = new Set(schema.fields.map((item) => item.name));
  }

  parse(): DemoFilterExpr {
    const first = this.current();
    if (first.kind === 'eof') {
      throw new DemoFilterError(
        'missing_operand: expected expression but reached end of input',
        first.start,
        first.end,
      );
    }
    const expr = this.parseOr();
    const trailing = this.current();
    if (trailing.kind !== 'eof') {
      throw new DemoFilterError(
        `unexpected_token: unexpected trailing token '${trailing.text}'`,
        trailing.start,
        trailing.end,
      );
    }
    return expr;
  }

  private current(): DemoToken {
    return this.tokens[Math.min(this.pos, this.tokens.length - 1)];
  }

  private advance(): DemoToken {
    const token = this.current();
    if (this.pos < this.tokens.length - 1) {
      this.pos += 1;
    }
    return token;
  }

  private isKeyword(token: DemoToken, keyword: string): boolean {
    return token.kind === 'ident' && token.text === keyword;
  }

  private parseOr(): DemoFilterExpr {
    let left = this.parseAnd();
    while (
      this.isKeyword(this.current(), 'or') ||
      (this.current().kind === 'op' && this.current().text === '||')
    ) {
      this.advance();
      left = { kind: 'or', left, right: this.parseAnd() };
    }
    return left;
  }

  private parseAnd(): DemoFilterExpr {
    let left = this.parseNot();
    while (
      this.isKeyword(this.current(), 'and') ||
      (this.current().kind === 'op' && this.current().text === '&&')
    ) {
      this.advance();
      left = { kind: 'and', left, right: this.parseNot() };
    }
    return left;
  }

  private parseNot(): DemoFilterExpr {
    const token = this.current();
    if (
      this.isKeyword(token, 'not') ||
      (token.kind === 'op' && token.text === '!')
    ) {
      this.advance();
      if (this.current().kind === 'eof') {
        throw new DemoFilterError(
          "missing_operand: expected expression after 'not'",
          token.end,
          token.end,
        );
      }
      return { kind: 'not', expr: this.parseNot() };
    }
    return this.parseComparison();
  }

  private parseComparison(): DemoFilterExpr {
    const token = this.current();
    if (token.kind === 'lparen') {
      this.advance();
      const inner = this.parseOr();
      const close = this.current();
      if (close.kind !== 'rparen') {
        throw new DemoFilterError(
          'unmatched_paren: expected closing parenthesis',
          close.start,
          close.end,
        );
      }
      this.advance();
      return inner;
    }
    if (token.kind !== 'ident') {
      throw new DemoFilterError(
        `unexpected_token: expected field name but found '${token.text || 'end of input'}'`,
        token.start,
        token.end,
      );
    }
    const fieldToken = this.advance();
    if (!this.fields.has(fieldToken.text)) {
      throw new DemoFilterError(
        `unknown_field: unknown field '${fieldToken.text}'`,
        fieldToken.start,
        fieldToken.end,
      );
    }
    const next = this.current();
    if (next.kind === 'eof') {
      throw new DemoFilterError(
        'missing_operand: expected comparison operator after field',
        next.start,
        next.end,
      );
    }
    if (this.isKeyword(next, 'is')) {
      this.advance();
      let negated = false;
      if (this.isKeyword(this.current(), 'not')) {
        negated = true;
        this.advance();
      }
      if (!this.isKeyword(this.current(), 'null')) {
        const bad = this.current();
        throw new DemoFilterError(
          "unexpected_token: expected 'null' after 'is'",
          bad.start,
          bad.end,
        );
      }
      this.advance();
      return { kind: 'is_null', field: fieldToken.text, negated };
    }
    const textOps = ['contains', 'icontains', 'starts_with', 'ends_with'];
    let op: string | null = null;
    if (
      next.kind === 'op' &&
      ['==', '!=', '<', '<=', '>', '>='].includes(next.text)
    ) {
      op = next.text;
    } else if (next.kind === 'ident' && textOps.includes(next.text)) {
      op = next.text;
    }
    if (op === null) {
      throw new DemoFilterError(
        `unexpected_token: expected comparison operator but found '${next.text}'`,
        next.start,
        next.end,
      );
    }
    this.advance();
    const literalToken = this.current();
    let literal: DemoLiteral;
    if (literalToken.literal) {
      literal = literalToken.literal;
    } else if (
      literalToken.kind === 'ident' &&
      (literalToken.text === 'true' || literalToken.text === 'false')
    ) {
      literal = { kind: 'bool', value: literalToken.text === 'true' };
    } else {
      throw new DemoFilterError(
        'missing_operand: expected literal value',
        literalToken.start,
        literalToken.end,
      );
    }
    this.advance();
    return { kind: 'compare', field: fieldToken.text, op, literal };
  }
}

function parseDemoFilter(
  expr: string,
  schema: DatasetSchema,
): { expr: DemoFilterExpr | null; validation: FilterValidation } {
  try {
    const parser = new DemoFilterParser(expr, schema);
    const parsed = parser.parse();
    return {
      expr: parsed,
      validation: { valid: true, pushdown_supported: false, diagnostics: [] },
    };
  } catch (error) {
    if (error instanceof DemoFilterError) {
      return {
        expr: null,
        validation: {
          valid: false,
          pushdown_supported: false,
          diagnostics: [error.diagnostic],
        },
      };
    }
    throw error;
  }
}

interface DemoEvalOutcome {
  matched: boolean;
  mismatch: boolean;
}

function compareDemoLiteral(
  cell: CellValue,
  op: string,
  literal: DemoLiteral,
): DemoEvalOutcome {
  if (cell.kind === 'Null') {
    return { matched: false, mismatch: false };
  }
  if (literal.kind === 'string') {
    if (cell.kind !== 'Text') {
      return { matched: false, mismatch: true };
    }
    const left = cell.value;
    const right = literal.value as string;
    switch (op) {
      case '==':
        return { matched: left === right, mismatch: false };
      case '!=':
        return { matched: left !== right, mismatch: false };
      case 'contains':
        return { matched: left.includes(right), mismatch: false };
      case 'icontains':
        return { matched: left.toLowerCase().includes(right.toLowerCase()), mismatch: false };
      case 'starts_with':
        return { matched: left.startsWith(right), mismatch: false };
      case 'ends_with':
        return { matched: left.endsWith(right), mismatch: false };
      case '<':
        return { matched: left < right, mismatch: false };
      case '<=':
        return { matched: left <= right, mismatch: false };
      case '>':
        return { matched: left > right, mismatch: false };
      case '>=':
        return { matched: left >= right, mismatch: false };
      default:
        return { matched: false, mismatch: true };
    }
  }
  if (literal.kind === 'number') {
    if (cell.kind !== 'Int' && cell.kind !== 'Float') {
      return { matched: false, mismatch: true };
    }
    const left = cell.value;
    const right = literal.value as number;
    switch (op) {
      case '==':
        return { matched: left === right, mismatch: false };
      case '!=':
        return { matched: left !== right, mismatch: false };
      case '<':
        return { matched: left < right, mismatch: false };
      case '<=':
        return { matched: left <= right, mismatch: false };
      case '>':
        return { matched: left > right, mismatch: false };
      case '>=':
        return { matched: left >= right, mismatch: false };
      default:
        return { matched: false, mismatch: true };
    }
  }
  return { matched: false, mismatch: true };
}

function evalDemoExpr(
  expr: DemoFilterExpr,
  row: RowData,
  fields: FieldSchema[],
): DemoEvalOutcome {
  switch (expr.kind) {
    case 'and': {
      const left = evalDemoExpr(expr.left, row, fields);
      const right = evalDemoExpr(expr.right, row, fields);
      return {
        matched: left.matched && right.matched,
        mismatch: left.mismatch || right.mismatch,
      };
    }
    case 'or': {
      const left = evalDemoExpr(expr.left, row, fields);
      const right = evalDemoExpr(expr.right, row, fields);
      return {
        matched: left.matched || right.matched,
        mismatch: left.mismatch || right.mismatch,
      };
    }
    case 'not': {
      const inner = evalDemoExpr(expr.expr, row, fields);
      return { matched: !inner.matched, mismatch: inner.mismatch };
    }
    case 'is_null': {
      const index = fields.findIndex((item) => item.name === expr.field);
      const cell = index >= 0 ? row.values[index] ?? { kind: 'Null' as const } : { kind: 'Null' as const };
      const isNull = cell.kind === 'Null';
      return { matched: expr.negated ? !isNull : isNull, mismatch: false };
    }
    case 'compare': {
      const index = fields.findIndex((item) => item.name === expr.field);
      const cell = index >= 0 ? row.values[index] ?? { kind: 'Null' as const } : { kind: 'Null' as const };
      return compareDemoLiteral(cell, expr.op, expr.literal);
    }
  }
}

function filterDemoRows(
  rows: RowData[],
  schema: DatasetSchema,
  expr: DemoFilterExpr,
): { rows: RowData[]; mismatchCount: number } {
  const matched: RowData[] = [];
  let mismatchCount = 0;
  for (const row of rows) {
    const outcome = evalDemoExpr(expr, row, schema.fields);
    if (outcome.mismatch) {
      mismatchCount += 1;
    }
    if (outcome.matched) {
      matched.push(row);
    }
  }
  return { rows: matched, mismatchCount };
}

interface DemoEpochDef {
  name: string;
  unitNs: number;
  offsetNs: number;
}

const DEMO_EPOCHS: DemoEpochDef[] = [
  { name: 'unix_s', unitNs: 1_000_000_000, offsetNs: 0 },
  { name: 'unix_ms', unitNs: 1_000_000, offsetNs: 0 },
  { name: 'unix_us', unitNs: 1_000, offsetNs: 0 },
  { name: 'unix_ns', unitNs: 1, offsetNs: 0 },
  { name: 'cocoa_s', unitNs: 1_000_000_000, offsetNs: 978_307_200 * 1_000_000_000 },
  { name: 'webkit_us', unitNs: 1_000, offsetNs: -11_644_473_600 * 1_000_000_000 },
  { name: 'windows_filetime', unitNs: 100, offsetNs: -11_644_473_600 * 1_000_000_000 },
  { name: 'dotnet_ticks', unitNs: 100, offsetNs: -621_355_968_000_000_000 * 100 },
  { name: 'hfs_plus_s', unitNs: 1_000_000_000, offsetNs: -2_082_844_800 * 1_000_000_000 },
];

const DEMO_EPOCH_ALIASES: Record<string, string> = {
  unix: 'unix_s',
  unix_sec: 'unix_s',
  unix_seconds: 'unix_s',
  unixsec: 'unix_s',
  unix_millis: 'unix_ms',
  unixmillis: 'unix_ms',
  unix_micros: 'unix_us',
  unixmicros: 'unix_us',
  unix_nanos: 'unix_ns',
  unixnanos: 'unix_ns',
  cocoa: 'cocoa_s',
  cocoa_sec: 'cocoa_s',
  cocoa_seconds: 'cocoa_s',
  mac_absolute: 'cocoa_s',
  webkit: 'webkit_us',
  chrome_us: 'webkit_us',
  chrome: 'webkit_us',
  filetime: 'windows_filetime',
  windows_ft: 'windows_filetime',
  dotnet: 'dotnet_ticks',
  net_ticks: 'dotnet_ticks',
  ticks: 'dotnet_ticks',
  hfs_plus: 'hfs_plus_s',
  hfsplus: 'hfs_plus_s',
  hfs: 'hfs_plus_s',
  mac_hfs_s: 'hfs_plus_s',
};

const DEMO_PLAUSIBLE_START_MS = Date.UTC(1995, 0, 1);
const DEMO_PLAUSIBLE_END_MS = Date.UTC(2041, 0, 1);

function resolveDemoEpoch(name: string): DemoEpochDef | null {
  const normalized = name.trim().toLowerCase();
  const canonical = DEMO_EPOCH_ALIASES[normalized] ?? normalized;
  return DEMO_EPOCHS.find((epoch) => epoch.name === canonical) ?? null;
}

function formatDemoTimestamp(unixMs: number, tzOffsetSecs: number): string {
  const localMs = unixMs + tzOffsetSecs * 1000;
  const local = new Date(localMs);
  const iso = local.toISOString();
  const base = iso.slice(0, 19);
  const millis = local.getUTCMilliseconds();
  const fractional = millis === 0 ? '' : `.${String(millis).padStart(3, '0')}`;
  const sign = tzOffsetSecs >= 0 ? '+' : '-';
  const abs = Math.abs(Math.trunc(tzOffsetSecs));
  const hours = String(Math.floor(abs / 3600)).padStart(2, '0');
  const minutes = String(Math.floor((abs % 3600) / 60)).padStart(2, '0');
  return `${base}${fractional}${sign}${hours}:${minutes}`;
}

function decodeDemoTimestamp(
  value: CellValue,
  epoch: DemoEpochDef,
  tzOffsetSecs: number,
): { unixMs: number; formatted: string } | null {
  let nativeNs: number;
  if (value.kind === 'Int') {
    nativeNs = value.value * epoch.unitNs;
  } else if (value.kind === 'Float') {
    if (!Number.isFinite(value.value)) {
      return null;
    }
    nativeNs = Math.round(value.value * epoch.unitNs);
  } else {
    return null;
  }
  if (!Number.isFinite(nativeNs)) {
    return null;
  }
  const utcNs = nativeNs + epoch.offsetNs;
  if (!Number.isFinite(utcNs)) {
    return null;
  }
  const unixMs = Math.floor(utcNs / 1_000_000);
  if (!Number.isFinite(unixMs) || Math.abs(unixMs) > 8_640_000_000_000_000) {
    return null;
  }
  return { unixMs, formatted: formatDemoTimestamp(unixMs, tzOffsetSecs) };
}

function demoGuessTimestampCandidates(
  value: CellValue,
  tzOffsetSecs: number,
): TimestampCandidateDto[] {
  if (value.kind !== 'Int' && value.kind !== 'Float') {
    return [];
  }
  const candidates: TimestampCandidateDto[] = [];
  for (const epoch of DEMO_EPOCHS) {
    const decoded = decodeDemoTimestamp(value, epoch, tzOffsetSecs);
    if (
      decoded &&
      decoded.unixMs >= DEMO_PLAUSIBLE_START_MS &&
      decoded.unixMs < DEMO_PLAUSIBLE_END_MS
    ) {
      candidates.push({
        epoch: epoch.name,
        unix_ms: decoded.unixMs,
        formatted: decoded.formatted,
      });
    }
  }
  return candidates;
}

let demoQueryCounter = 0;
const demoQueries = new Map<
  string,
  {
    sourceId: SourceId;
    datasetId: DatasetId;
    filter: string | null;
    tzOffsetSecs: number | null;
    cancelled: boolean;
  }
>();

const demoApi: ViewerApi = {
  openSource: async (path, zeroCopy, copyDir) => demoOpenSource(path, zeroCopy, copyDir),
  closeSource: async (sourceId) => {
    const report = demoReport(sourceId);
    pushEvent(sourceId, 'close', { ok: String(report.ok) });
    demoState.sources.delete(sourceId);
    return report;
  },
  verifySource: async (sourceId) => {
    const report = demoReport(sourceId);
    pushEvent(sourceId, 'verify', {
      ok: String(report.ok),
      rehash: 'true',
    });
    return report;
  },
  hashStatus: async (sourceId) => requireDemoSource(sourceId).info.hash_state,
  listSources: async () =>
    Array.from(demoState.sources.values())
      .map((source) => source.info)
      .sort((left, right) => left.id.localeCompare(right.id)),
  listDatasets: async (sourceId) => requireDemoSource(sourceId).datasets,
  getSchema: async (sourceId, datasetId) => {
    const source = requireDemoSource(sourceId);
    const schema = source.schemas.get(datasetId);
    if (!schema) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    return schema;
  },
  getTree: async (sourceId, datasetId) => {
    const source = requireDemoSource(sourceId);
    if (source.info.format === 'sqlite') {
      throw new Error('tree view is only available for plist and raw sources');
    }
    if (!source.tree) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    return source.tree;
  },
  setViewMode: async (sourceId, mode) => {
    const source = requireDemoSource(sourceId);
    if (source.info.format !== 'sqlite') {
      throw new Error('view mode switching is only supported for SQLite sources');
    }
    if (
      source.info.working_copy_dir === null &&
      source.info.view_mode === 'MainOnly' &&
      mode === 'MainWithWal'
    ) {
      throw new Error('zero-copy immutable sources only support the main-only view');
    }
    const previous = source.info.view_mode;
    source.info = { ...source.info, view_mode: mode };
    pushEvent(sourceId, 'view_mode', { from: previous, to: mode });
    return source.info;
  },
  startQuery: async (sourceId, datasetId, filter = null, tzOffsetSecs = null) => {
    const id = `demo-q-${++demoQueryCounter}`;
    demoQueries.set(id, {
      sourceId,
      datasetId,
      filter: filter ?? null,
      tzOffsetSecs: tzOffsetSecs ?? null,
      cancelled: false,
    });
    return id;
  },
  fetchQueryPage: async (queryId, cursor, limit) => {
    const q = demoQueries.get(queryId);
    if (!q) {
      throw new Error(`query not found: ${queryId}`);
    }
    if (q.cancelled) {
      throw new Error('query cancelled');
    }
    return demoApi.queryPage(q.sourceId, q.datasetId, cursor, limit, q.filter, q.tzOffsetSecs);
  },
  countQuery: async (queryId) => {
    const q = demoQueries.get(queryId);
    if (!q) {
      throw new Error(`query not found: ${queryId}`);
    }
    if (q.cancelled) {
      throw new Error('query cancelled');
    }
    return demoApi.countDataset(q.sourceId, q.datasetId, q.filter, q.tzOffsetSecs);
  },
  queryPage: async (sourceId, datasetId, cursor, limit, filter, _tzOffsetSecs) => {
    const source = requireDemoSource(sourceId);
    if (limit <= 0) {
      throw new Error('limit must be greater than zero');
    }
    const allRows = source.rows.get(datasetId);
    if (!allRows) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    let rows = allRows;
    let mismatchCount = 0;
    if (filter && filter.trim().length > 0) {
      const schema = source.schemas.get(datasetId);
      if (!schema) {
        throw new Error(`dataset not found: ${datasetId}`);
      }
      const parsed = parseDemoFilter(filter, schema);
      if (!parsed.expr) {
        throw new Error(
          `invalid filter: ${parsed.validation.diagnostics.map((item) => item.message).join('; ')}`,
        );
      }
      const filtered = filterDemoRows(allRows, schema, parsed.expr);
      rows = filtered.rows;
      mismatchCount = filtered.mismatchCount;
    }
    let offset = 0;
    if (cursor !== null) {
      offset = Number.parseInt(cursor, 10);
      if (!Number.isFinite(offset) || offset < 0) {
        throw new Error('invalid pagination cursor');
      }
    }
    const start = Math.min(offset, rows.length);
    const end = Math.min(start + limit, rows.length);
    const hasMore = end < rows.length;
    return {
      rows: rows.slice(start, end),
      next_cursor: hasMore ? String(end) : null,
      has_more: hasMore,
      total_estimate: rows.length,
      type_mismatch_count: mismatchCount,
    };
  },
  countDataset: async (sourceId, datasetId, filter, _tzOffsetSecs) => {
    const source = requireDemoSource(sourceId);
    const allRows = source.rows.get(datasetId);
    if (!allRows) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    let count = allRows.length;
    if (filter && filter.trim().length > 0) {
      const schema = source.schemas.get(datasetId);
      if (!schema) {
        throw new Error(`dataset not found: ${datasetId}`);
      }
      const parsed = parseDemoFilter(filter, schema);
      if (!parsed.expr) {
        throw new Error(
          `invalid filter: ${parsed.validation.diagnostics.map((item) => item.message).join('; ')}`,
        );
      }
      count = filterDemoRows(allRows, schema, parsed.expr).rows.length;
    }
    return {
      exact: count,
      estimate: count,
      is_exact: true,
    };
  },
  validateFilter: async (expr, sourceId, datasetId) => {
    const source = requireDemoSource(sourceId);
    const schema = source.schemas.get(datasetId);
    if (!schema) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    return parseDemoFilter(expr, schema).validation;
  },
  cancelQuery: async (queryId) => {
    const q = demoQueries.get(queryId);
    if (q) {
      q.cancelled = true;
    }
  },
  decodeTimestampCandidates: async (value, tzOffsetSecs) =>
    demoGuessTimestampCandidates(value, tzOffsetSecs),
  decodeTimestampValue: async (value, epoch, tzOffsetSecs) => {
    const resolved = resolveDemoEpoch(epoch);
    if (!resolved) {
      throw new Error(`unknown timestamp epoch '${epoch}'`);
    }
    const decoded = decodeDemoTimestamp(value, resolved, tzOffsetSecs);
    return decoded ? decoded.formatted : null;
  },
  rawSize: async (target) => demoBytesForTarget(target).length,
  rawReadBinary: async (target, offset, len) => {
    const bytes = demoBytesForTarget(target);
    const start = Math.max(0, Math.trunc(offset));
    const end = Math.min(bytes.length, start + Math.max(0, Math.trunc(len)));
    return bytes.slice(start, end);
  },
  getSessionLog: async (sourceId) =>
    demoState.events
      .filter((event) => sourceId === null || event.source_id === sourceId)
      .map((event) => ({ ...event, meta: { ...event.meta } })),
  startByteSearch: async (target, mode) => demoApi.byteSearch(target, mode),
  searchStatus: async (searchId) => {
    const entry = demoState.searches.get(searchId);
    return {
      search_id: searchId,
      state: entry?.cancelled ? 'cancelled' : 'completed',
      hit_count: entry?.hits.length ?? 0,
      truncated: false,
      truncated_reason: null,
      scanned_bytes: 0,
      total_bytes: 0,
      error: null,
    };
  },
  byteSearch: async (target, mode) => {
    const bytes = demoBytesForTarget(target);
    const hits = demoFindHits(bytes, mode);
    demoState.searchCounter += 1;
    const searchId = `demo-search-${demoState.searchCounter}`;
    demoState.searches.set(searchId, { hits, cancelled: false });
    const sourceId =
      'SourceMain' in target
        ? target.SourceMain
        : 'SourceWal' in target
          ? target.SourceWal
          : null;
    pushEvent(sourceId, 'byte_search', {
      search_id: searchId,
      hits: String(hits.length),
    });
    return searchId;
  },
  searchHits: async (searchId, page, pageSize) => {
    if (pageSize === 0) {
      throw new Error('page_size must be greater than zero');
    }
    const session = demoState.searches.get(searchId);
    if (!session) {
      throw new Error(`search not found: ${searchId}`);
    }
    const total = session.hits.length;
    const start = Math.min(total, page * pageSize);
    const end = Math.min(total, start + pageSize);
    const hasMore = end < total;
    return {
      rows: session.hits.slice(start, end),
      next_cursor: hasMore ? String(page + 1) : null,
      has_more: hasMore,
      total_estimate: total,
      type_mismatch_count: 0,
    };
  },
  cancelSearch: async (searchId) => {
    const session = demoState.searches.get(searchId);
    if (!session) {
      throw new Error(`search not found: ${searchId}`);
    }
    session.cancelled = true;
  },
  exportDataset: async (sourceId, datasetId, filter, _tzOffsetSecs, format, options) => {
    const source = requireDemoSource(sourceId);
    const allRows = source.rows.get(datasetId);
    if (!allRows) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    const schema = source.schemas.get(datasetId);
    if (!schema) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    let rows = allRows;
    if (filter && filter.trim().length > 0) {
      const parsed = parseDemoFilter(filter, schema);
      if (!parsed.expr) {
        throw new Error(
          `invalid filter: ${parsed.validation.diagnostics.map((item) => item.message).join('; ')}`,
        );
      }
      rows = filterDemoRows(allRows, schema, parsed.expr).rows;
    }
    const outputPath = (options.output_path ?? '').trim();
    if (!outputPath) {
      throw new Error('export output path must not be empty');
    }
    const limitedRows =
      options.limit === null
        ? rows
        : rows.slice(0, Math.max(0, Math.trunc(options.limit)));
    const bytes = demoSerializeExport(source, schema, limitedRows, format, options);
    const metaPath = format === 'Csv' ? `${outputPath}.meta.json` : null;
    pushEvent(sourceId, 'export', {
      format: format === 'Csv' ? 'csv' : 'jsonl',
      path: outputPath,
      row_count: String(limitedRows.length),
      bytes_written: String(bytes.length),
    });
    return {
      path: outputPath,
      format,
      row_count: limitedRows.length,
      bytes_written: bytes.length,
      sha256: source.info.sha256,
      meta_path: metaPath,
    };
  },
  timestampEpochs: async () => [
    { id: 'unix_s', label_zh: 'Unix 秒 (1970)', description_zh: '自 1970-01-01 UTC 起的秒数' },
    { id: 'unix_ms', label_zh: 'Unix 毫秒 (1970)', description_zh: '自 1970-01-01 UTC 起的毫秒数' },
    { id: 'cocoa_s', label_zh: 'Apple Cocoa 秒 (2001)', description_zh: '自 2001-01-01 UTC 起的秒数' },
    { id: 'webkit_us', label_zh: 'Chrome/WebKit 微秒 (1601)', description_zh: '自 1601-01-01 UTC 起的微秒数' },
    { id: 'windows_filetime', label_zh: 'Windows FILETIME (1601, 100ns)', description_zh: '自 1601-01-01 UTC 起的 100ns 间隔' },
  ],
  listPages: async () => [],
  openSqlcipher: async () => {
    throw new Error('SQLCipher is only available in desktop mode');
  },
  executeSql: async () => ({ columns: [], rows: [], truncated: false, elapsed_ms: 0 }),
  locateOffset: async (_sourceId, offset) => ({
    offset,
    page: 1,
    page_size: 4096,
    kind: 'Demo',
    table: null,
    rowid: null,
    region: null,
    description: 'Demo mode',
  }),
  locateRow: async (_sourceId, datasetId, rowid) => ({
    offset: 4096 + rowid * 32,
    page: 2,
    page_size: 4096,
    kind: 'TableLeaf',
    table: datasetId,
    rowid,
    region: null,
    description: `Demo rowid=${rowid}`,
  }),
  decodeBlob: async () => [],
  capabilities: async () => ({ supports_sqlcipher: false }),
  recoverDeleted: async () => [],
  recoverDeletedReport: async () => ({
    pages_scanned: 0,
    total_pages: 0,
    freelist_trunks_scanned: 0,
    freelist_leaves_scanned: 0,
    wal_frames_total: 0,
    wal_frames_scanned: 0,
    wal_old_frames_scanned: 0,
    wal_truncated: false,
    truncated_pages: false,
    truncated_results: false,
    fragments: [],
  }),
  matchAppProfiles: async () => [],
  listPlugins: async () => [],
  callPlugin: async () => ({ events: [] }),
  searchLog: async () => ({
    total_matches: 0,
    lines_scanned: 0,
    truncated: false,
    matches: [],
  }),
  readLogWindow: async () => [],
  extractStrings: async () => [],
  pickFile: async () => {
    const selected = DEMO_PATHS[demoState.pickIndex % DEMO_PATHS.length];
    demoState.pickIndex += 1;
    return selected;
  },
};

export const api: ViewerApi = isElectronRuntime ? electronApi : demoApi;
