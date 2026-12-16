// Async UI API. In Tauri it forwards to thin Rust IPC commands; in a plain
// browser preview it uses a read-only synthetic demo adapter with the same API.

import { invoke } from '@tauri-apps/api/core';
import { open as openDialog } from '@tauri-apps/plugin-dialog';

import type {
  CellValue,
  CountResult,
  DatasetId,
  DatasetSchema,
  DatasetSummary,
  FieldSchema,
  HashState,
  PageResult,
  RawTarget,
  RowData,
  SessionEvent,
  SourceId,
  SourceInfo,
  TreeNode,
  VerifyReport,
  ViewMode,
} from './types';

export const isTauriRuntime =
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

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

async function call<T>(command: string, args: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    throw new Error(errorMessage(error));
  }
}

export interface ViewerApi {
  openSource(path: string, zeroCopy: boolean, copyDir: string | null): Promise<SourceInfo>;
  closeSource(sourceId: SourceId): Promise<VerifyReport>;
  verifySource(sourceId: SourceId): Promise<VerifyReport>;
  hashStatus(sourceId: SourceId): Promise<HashState>;
  listSources(): Promise<SourceInfo[]>;
  listDatasets(sourceId: SourceId): Promise<DatasetSummary[]>;
  getSchema(sourceId: SourceId, datasetId: DatasetId): Promise<DatasetSchema>;
  getTree(sourceId: SourceId, datasetId: DatasetId): Promise<TreeNode>;
  setViewMode(sourceId: SourceId, mode: ViewMode): Promise<SourceInfo>;
  queryPage(
    sourceId: SourceId,
    datasetId: DatasetId,
    cursor: string | null,
    limit: number,
  ): Promise<PageResult<RowData>>;
  countDataset(sourceId: SourceId, datasetId: DatasetId): Promise<CountResult>;
  rawSize(target: RawTarget): Promise<number>;
  rawReadBinary(target: RawTarget, offset: number, len: number): Promise<Uint8Array>;
  getSessionLog(sourceId: SourceId | null): Promise<SessionEvent[]>;
  pickFile(): Promise<string | null>;
}

// ---------------------------------------------------------------------------
// Tauri IPC adapter
// ---------------------------------------------------------------------------

async function invokeRawReadBinary(
  target: RawTarget,
  offset: number,
  len: number,
): Promise<Uint8Array> {
  try {
    const result = await invoke<ArrayBuffer | number[] | Uint8Array>('raw_read_binary', {
      target,
      offset,
      len,
    });
    if (result instanceof ArrayBuffer) {
      return new Uint8Array(result);
    }
    if (ArrayBuffer.isView(result)) {
      return new Uint8Array(result.buffer, result.byteOffset, result.byteLength);
    }
    if (Array.isArray(result)) {
      return Uint8Array.from(result);
    }
    return new Uint8Array(0);
  } catch (error) {
    throw new Error(errorMessage(error));
  }
}

const tauriApi: ViewerApi = {
  openSource: (path, zeroCopy, copyDir) =>
    call<SourceInfo>('open_source', {
      path,
      zero_copy: zeroCopy,
      copy_dir: copyDir,
    }),
  closeSource: (sourceId) => call<VerifyReport>('close_source', { source_id: sourceId }),
  verifySource: (sourceId) => call<VerifyReport>('verify_source', { source_id: sourceId }),
  hashStatus: (sourceId) => call<HashState>('hash_status', { source_id: sourceId }),
  listSources: () => call<SourceInfo[]>('list_sources', {}),
  listDatasets: (sourceId) => call<DatasetSummary[]>('list_datasets', { source_id: sourceId }),
  getSchema: (sourceId, datasetId) =>
    call<DatasetSchema>('get_schema', {
      source_id: sourceId,
      dataset_id: datasetId,
    }),
  getTree: (sourceId, datasetId) =>
    call<TreeNode>('get_tree', {
      source_id: sourceId,
      dataset_id: datasetId,
    }),
  setViewMode: (sourceId, mode) =>
    call<SourceInfo>('set_view_mode', { source_id: sourceId, mode }),
  queryPage: (sourceId, datasetId, cursor, limit) =>
    call<PageResult<RowData>>('query_page', {
      source_id: sourceId,
      dataset_id: datasetId,
      cursor,
      limit,
    }),
  countDataset: (sourceId, datasetId) =>
    call<CountResult>('count_dataset', {
      source_id: sourceId,
      dataset_id: datasetId,
    }),
  rawSize: (target) => call<number>('raw_size', { target }),
  rawReadBinary: invokeRawReadBinary,
  getSessionLog: (sourceId) =>
    call<SessionEvent[]>('get_session_log', {
      source_id: sourceId,
    }),
  pickFile: async () => {
    try {
      const selected = await openDialog({ multiple: false, directory: false });
      if (typeof selected === 'string') {
        return selected;
      }
      if (Array.isArray(selected) && typeof selected[0] === 'string') {
        return selected[0];
      }
      return null;
    } catch (error) {
      throw new Error(errorMessage(error));
    }
  },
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

const demoState = {
  counter: 0,
  sources: new Map<string, DemoSource>(),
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
): FieldSchema {
  return {
    name,
    declared_type: declaredType,
    storage_affinity: affinity,
    semantic: null,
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
      field('sent_at', 'INTEGER', 'INTEGER'),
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
  queryPage: async (sourceId, datasetId, cursor, limit) => {
    const source = requireDemoSource(sourceId);
    if (limit <= 0) {
      throw new Error('limit must be greater than zero');
    }
    const allRows = source.rows.get(datasetId);
    if (!allRows) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    let offset = 0;
    if (cursor !== null) {
      offset = Number.parseInt(cursor, 10);
      if (!Number.isFinite(offset) || offset < 0) {
        throw new Error('invalid pagination cursor');
      }
    }
    const start = Math.min(offset, allRows.length);
    const end = Math.min(start + limit, allRows.length);
    const hasMore = end < allRows.length;
    return {
      rows: allRows.slice(start, end),
      next_cursor: hasMore ? String(end) : null,
      has_more: hasMore,
      total_estimate: allRows.length,
    };
  },
  countDataset: async (sourceId, datasetId) => {
    const source = requireDemoSource(sourceId);
    const allRows = source.rows.get(datasetId);
    if (!allRows) {
      throw new Error(`dataset not found: ${datasetId}`);
    }
    return {
      exact: allRows.length,
      estimate: allRows.length,
      is_exact: true,
    };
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
  pickFile: async () => {
    const selected = DEMO_PATHS[demoState.pickIndex % DEMO_PATHS.length];
    demoState.pickIndex += 1;
    return selected;
  },
};

export const api: ViewerApi = isTauriRuntime ? tauriApi : demoApi;
