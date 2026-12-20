import { useEffect, useMemo, useRef, useState } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { CellValue, DatasetSchema, DecodeNode, FieldSchema, RowData, SortSpec } from '../types';

export interface CellSelection {
  rowIndex: number;
  colIndex: number;
  rowid: number | null;
  value: CellValue;
}

interface TableViewProps {
  schema: DatasetSchema | null;
  rows: RowData[];
  loading: boolean;
  hasMore: boolean;
  canPrev: boolean;
  canNext: boolean;
  pageNumber: number;
  countLabel: string;
  selected: CellSelection | null;
  onSelect: (selection: CellSelection) => void;
  onPrev: () => void;
  onNext: () => void;
  onLoadMore: () => void;
  tzOffsetSecs: number;
  sort?: SortSpec[];
  onSortChange?: (nextSort: SortSpec[]) => void;
  onJumpRowToHex?: (row: RowData, rawOffset: number | null) => void;
  onJumpRowToPage?: (row: RowData, rawOffset: number | null) => void;
  aliases?: Record<string, string>;
  onSetAlias?: (key: string, label: string) => void;
  onRemoveAlias?: (key: string) => void;
  onNotice?: (message: string) => void;
}

const EPOCH_NAMES = [
  'unix_s',
  'unix_ms',
  'unix_us',
  'unix_ns',
  'cocoa_s',
  'webkit_us',
  'windows_filetime',
  'dotnet_ticks',
  'hfs_plus_s',
];

function displayCell(value: CellValue): string {
  switch (value.kind) {
    case 'Null':
      return t('table.nullCell');
    case 'Int':
    case 'Float':
      return String(value.value);
    case 'Text':
      return value.value;
    case 'BlobRef':
      return t('table.blobCell', { len: value.value.len });
  }
}

function isNumericField(field: FieldSchema): boolean {
  const source = (
    field.storage_affinity.trim() !== '' ? field.storage_affinity : field.declared_type
  ).toUpperCase();
  return (
    source.includes('INT') ||
    source.includes('REAL') ||
    source.includes('FLOA') ||
    source.includes('DOUB')
  );
}

function isBlobField(field: FieldSchema): boolean {
  const source = (
    field.declared_type.trim() !== '' ? field.declared_type : field.storage_affinity
  ).toUpperCase();
  return source.includes('BLOB');
}

function formatBytesHuman(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return String(bytes);
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function extractBplistSummaryFromNodes(nodes: DecodeNode[]): string {
  let sizeStr: string | null = null;
  let mtimeStr: string | null = null;
  const walk = (items: DecodeNode[]) => {
    for (const item of items) {
      const label = item.label ?? '';
      const val = item.value ?? item.preview;
      if (val !== null) {
        if (!sizeStr && /^size$/i.test(label)) {
          const num = Number(val);
          sizeStr = Number.isFinite(num) ? formatBytesHuman(num) : val;
        }
        if (!mtimeStr && /^(lastmodified|modificationdate|mtime)$/i.test(label)) {
          const num = Number(val);
          if (Number.isFinite(num) && num > 946684800 && num < 4102444800) {
            mtimeStr = new Date(num * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
          } else {
            mtimeStr = val;
          }
        }
      }
      if (item.children.length > 0) {
        walk(item.children);
      }
    }
  };
  walk(nodes);
  const parts: string[] = [];
  if (sizeStr) parts.push(`Size: ${sizeStr}`);
  if (mtimeStr) parts.push(`Mod: ${mtimeStr}`);
  return parts.length > 0 ? parts.join(' · ') : '已解码 bplist';
}

async function computeSha1Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest('SHA-1', bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function findMatchingAlias(
  text: string,
  aliases: Record<string, string>,
): { key: string; label: string } | null {
  if (!text) return null;
  if (aliases[text] !== undefined) {
    return { key: text, label: aliases[text] };
  }
  const entries = Object.entries(aliases);
  for (const [key, label] of entries) {
    if (key.length >= 4 && text.includes(key)) {
      return { key, label };
    }
  }
  return null;
}

function semanticEpoch(field: FieldSchema): string | null {
  if (field.semantic && field.semantic.kind === 'timestamp' && field.semantic.epoch) {
    return field.semantic.epoch;
  }
  return null;
}

function effectiveEpoch(
  field: FieldSchema,
  overrides: Record<string, string>,
  hasRuntimeNumeric = false,
): string | null {
  const allowManual = isNumericField(field) || hasRuntimeNumeric || isBlobField(field);
  if (!allowManual) {
    return null;
  }
  const override = overrides[field.name];
  if (override !== undefined) {
    return override === '' ? null : override;
  }
  return semanticEpoch(field);
}

function decodeCacheKey(
  value: CellValue,
  epoch: string,
  tzOffsetSecs: number,
): string {
  if (value.kind === 'Int' || value.kind === 'Float') {
    return `${tzOffsetSecs}|${epoch}|${value.kind}:${value.value}`;
  }
  return `${tzOffsetSecs}|${epoch}|${value.kind}`;
}

export function TableView({
  schema,
  rows,
  loading,
  hasMore,
  canPrev,
  canNext,
  pageNumber,
  countLabel,
  selected,
  onSelect,
  onPrev,
  onNext,
  onLoadMore,
  tzOffsetSecs,
  sort = [],
  onSortChange,
  onJumpRowToHex,
  onJumpRowToPage,
  aliases = {},
  onSetAlias,
  onRemoveAlias,
  onNotice,
}: TableViewProps) {
  const fields = useMemo(
    () => (schema && Array.isArray(schema.fields) ? schema.fields : []),
    [schema],
  );
  const showRowid = schema?.rowid_column !== null && schema?.rowid_column !== undefined;
  const rawOffsetColIndex = fields.findIndex((f) => f.name === 'raw_offset');
  const datasetKey = schema ? `${schema.source_id}::${schema.dataset_id}` : '';
  const isAChangeTable = (schema?.dataset_id ?? '').toUpperCase() === 'ACHANGE';
  const manifestCols = useMemo(() => {
    const fileIdIdx = fields.findIndex((f) => f.name.toLowerCase() === 'fileid');
    const domainIdx = fields.findIndex((f) => f.name.toLowerCase() === 'domain');
    const relPathIdx = fields.findIndex((f) => f.name.toLowerCase() === 'relativepath');
    const fileBlobIdx = fields.findIndex((f) => f.name.toLowerCase() === 'file');
    const matched =
      (schema?.dataset_id ?? '').toLowerCase() === 'files' &&
      fileIdIdx >= 0 &&
      domainIdx >= 0 &&
      relPathIdx >= 0 &&
      fileBlobIdx >= 0;
    return matched ? { fileIdIdx, domainIdx, relPathIdx, fileBlobIdx } : null;
  }, [fields, schema?.dataset_id]);
  const bplistSummaryCacheRef = useRef<Map<string, string>>(new Map());
  const epochStoreRef = useRef<Map<string, Record<string, string>>>(new Map());
  const hiddenColsStoreRef = useRef<Map<string, Set<string>>>(new Map());
  const [epochOverrides, setEpochOverrides] = useState<Record<string, string>>({});
  const [hiddenCols, setHiddenCols] = useState<Set<string>>(new Set());
  const [colMenuOpen, setColMenuOpen] = useState(false);
  const [colSearch, setColSearch] = useState('');
  const [aliasDraft, setAliasDraft] = useState<{ key: string; label: string } | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    row: RowData;
    rawOffset: number | null;
    cellKey: string | null;
  } | null>(null);
  const decodeCacheRef = useRef<Map<string, string | null>>(new Map());
  const [, forceTick] = useState(0);

  // Detect columns that hold Int/Float runtime values even when declared as BLOB (e.g. ZTOMBSTONE3).
  const runtimeNumericCols = useMemo(() => {
    const set = new Set<number>();
    for (const row of rows) {
      for (let i = 0; i < fields.length; i += 1) {
        if (set.has(i)) continue;
        const cell = row.values[i];
        if (cell && (cell.kind === 'Int' || cell.kind === 'Float')) {
          set.add(i);
        }
      }
    }
    return set;
  }, [rows, fields]);

  const visibleCols = useMemo(
    () =>
      fields
        .map((field, colIndex) => ({ field, colIndex }))
        .filter(({ field }) => !hiddenCols.has(field.name)),
    [fields, hiddenCols],
  );

  const updateEpochOverrides = (updater: (prev: Record<string, string>) => Record<string, string>) => {
    setEpochOverrides((prev) => {
      const next = updater(prev);
      if (datasetKey) {
        epochStoreRef.current.set(datasetKey, next);
      }
      return next;
    });
  };

  const updateHiddenCols = (next: Set<string>) => {
    setHiddenCols(next);
    if (datasetKey) {
      hiddenColsStoreRef.current.set(datasetKey, new Set(next));
    }
  };

  const toggleColumnVisibility = (name: string) => {
    const next = new Set(hiddenCols);
    if (next.has(name)) {
      next.delete(name);
    } else {
      next.add(name);
    }
    updateHiddenCols(next);
  };

  const hideAllNullColumns = () => {
    if (rows.length === 0) return;
    const next = new Set<string>();
    for (let i = 0; i < fields.length; i += 1) {
      const hasNonNull = rows.some((r) => {
        const cell = r.values[i];
        return cell && cell.kind !== 'Null';
      });
      if (!hasNonNull) {
        next.add(fields[i].name);
      }
    }
    updateHiddenCols(next);
  };

  const handleToggleSort = (fieldName: string) => {
    if (!onSortChange) return;
    const current = sort.find((s) => s.field === fieldName);
    if (!current) {
      onSortChange([{ field: fieldName, dir: 'Asc' }]);
    } else if (current.dir === 'Asc') {
      onSortChange([{ field: fieldName, dir: 'Desc' }]);
    } else {
      onSortChange([]);
    }
  };

  useEffect(() => {
    if (!contextMenu) {
      return;
    }
    const close = () => setContextMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('click', close);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', close);
      window.removeEventListener('keydown', onKey);
    };
  }, [contextMenu]);

  const extractRowRawOffset = (row: RowData): number | null => {
    if (rawOffsetColIndex < 0) {
      return null;
    }
    const cell = row.values[rawOffsetColIndex];
    if (cell && cell.kind === 'Int' && cell.value >= 0) {
      return cell.value;
    }
    return null;
  };

  useEffect(() => {
    setEpochOverrides(datasetKey ? (epochStoreRef.current.get(datasetKey) ?? {}) : {});
    setHiddenCols(
      datasetKey ? new Set(hiddenColsStoreRef.current.get(datasetKey) ?? []) : new Set(),
    );
    setColMenuOpen(false);
    setColSearch('');
  }, [datasetKey]);

  useEffect(() => {
    let cancelled = false;
    const tasks = new Map<string, { value: CellValue; epoch: string }>();
    for (let colIndex = 0; colIndex < fields.length; colIndex += 1) {
      const field = fields[colIndex];
      const epoch = effectiveEpoch(field, epochOverrides, runtimeNumericCols.has(colIndex));
      if (!epoch) {
        continue;
      }
      for (const row of rows) {
        const value = row.values[colIndex];
        if (!value || (value.kind !== 'Int' && value.kind !== 'Float')) {
          continue;
        }
        const key = decodeCacheKey(value, epoch, tzOffsetSecs);
        if (!decodeCacheRef.current.has(key)) {
          tasks.set(key, { value, epoch });
        }
      }
    }
    if (tasks.size === 0) {
      return;
    }
    void Promise.all(
      Array.from(tasks.entries()).map(async ([key, task]) => {
        try {
          const formatted = await api.decodeTimestampValue(
            task.value,
            task.epoch,
            tzOffsetSecs,
          );
          if (!cancelled) {
            decodeCacheRef.current.set(key, formatted);
          }
        } catch {
          if (!cancelled) {
            decodeCacheRef.current.set(key, null);
          }
        }
      }),
    ).then(() => {
      if (!cancelled) {
        forceTick((value) => value + 1);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fields, rows, epochOverrides, runtimeNumericCols, tzOffsetSecs]);

  // Decode Manifest.db Files.file bplist summary lazily for visible page rows.
  useEffect(() => {
    if (!manifestCols || rows.length === 0) {
      return;
    }
    let cancelled = false;
    const blobIds: string[] = [];
    for (const row of rows) {
      const cell = row.values[manifestCols.fileBlobIdx];
      if (cell && cell.kind === 'BlobRef' && !bplistSummaryCacheRef.current.has(cell.value.id)) {
        blobIds.push(cell.value.id);
      }
    }
    if (blobIds.length === 0) {
      return;
    }
    void Promise.all(
      blobIds.map(async (blobId) => {
        try {
          const nodes = await api.decodeBlob({ Blob: blobId }, 4);
          if (!cancelled) {
            bplistSummaryCacheRef.current.set(
              blobId,
              nodes.length > 0 ? extractBplistSummaryFromNodes(nodes) : '非 bplist / 空',
            );
          }
        } catch {
          if (!cancelled) {
            bplistSummaryCacheRef.current.set(blobId, '解码失败');
          }
        }
      }),
    ).then(() => {
      if (!cancelled) {
        forceTick((v) => v + 1);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [manifestCols, rows]);

  const handleVerifyManifestSha1 = (row: RowData) => {
    if (!manifestCols) return;
    const fileIdCell = row.values[manifestCols.fileIdIdx];
    const domainCell = row.values[manifestCols.domainIdx];
    const relPathCell = row.values[manifestCols.relPathIdx];
    const fileId = fileIdCell?.kind === 'Text' ? fileIdCell.value : '';
    const domain = domainCell?.kind === 'Text' ? domainCell.value : '';
    const relPath = relPathCell?.kind === 'Text' ? relPathCell.value : '';
    void computeSha1Hex(`${domain}-${relPath}`).then((computed) => {
      const ok = computed.toLowerCase() === fileId.toLowerCase();
      onNotice?.(
        ok
          ? `Manifest SHA1 校验通过 ✓ (${domain}-${relPath} → ${computed})`
          : `Manifest SHA1 不匹配 ✗ 计算值 ${computed} ≠ fileID ${fileId}`,
      );
    });
  };

  const filteredMenuFields = useMemo(() => {
    const q = colSearch.trim().toLowerCase();
    if (!q) return fields;
    return fields.filter((f) => f.name.toLowerCase().includes(q));
  }, [fields, colSearch]);

  return (
    <div className="table-view">
      {fields.length > 0 ? (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            padding: '4px 12px',
            borderBottom: '1px solid var(--hairline)',
            background: 'rgba(232, 246, 255, 0.55)',
            position: 'relative',
            flexShrink: 0,
            fontSize: 12,
          }}
        >
          <button
            type="button"
            className={`btn-soft${colMenuOpen || hiddenCols.size > 0 ? ' active' : ''}`}
            style={{ padding: '3px 9px', fontSize: 11 }}
            onClick={() => setColMenuOpen((v) => !v)}
            title="手动勾选要显示的列（适合 100+ 列的宽表）"
          >
            列显示 ({visibleCols.length}/{fields.length})
          </button>
          {hiddenCols.size > 0 ? (
            <button
              type="button"
              className="btn-ghost"
              style={{ padding: '2px 7px', fontSize: 11 }}
              onClick={() => updateHiddenCols(new Set())}
            >
              恢复全部列
            </button>
          ) : null}
          {isAChangeTable ? (
            <span className="semantic-hint-pill">
              CoreData ACHANGE · ZCHANGETYPE: 0=Insert / 1=Update / 2=Delete · 点选行可在右侧对照 WAL 旧帧还原 ZTOMBSTONE*
            </span>
          ) : manifestCols ? (
            <span className="semantic-hint-pill">
              Manifest.db Files · 已启用 bplist 摘要列，右键可校验 SHA1(domain-relativePath) == fileID
            </span>
          ) : sort.length > 0 ? (
            <span className="mono" style={{ fontSize: 11, color: 'var(--accent)' }}>
              排序：{sort.map((s) => `${s.field} ${s.dir === 'Asc' ? '▲' : '▼'}`).join(', ')}
              <button
                type="button"
                className="btn-ghost"
                style={{ marginLeft: 4, padding: '1px 5px', fontSize: 11 }}
                onClick={() => onSortChange?.([])}
              >
                清除排序
              </button>
            </span>
          ) : (
            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              提示：点击列头可升降序排序；宽表可通过「列显示」隐藏无关列
            </span>
          )}
          {colMenuOpen ? (
            <div
              className="filter-popover"
              style={{
                top: 'calc(100% + 2px)',
                left: 12,
                right: 'auto',
                width: 340,
                maxHeight: 360,
                zIndex: 40,
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <input
                  type="text"
                  className="mono"
                  value={colSearch}
                  onChange={(e) => setColSearch(e.target.value)}
                  placeholder="搜索列名（如 DATE / NAME / UUID）"
                  style={{ flex: 1, padding: '4px 8px' }}
                  autoFocus
                />
                <button
                  type="button"
                  className="btn-soft"
                  style={{ padding: '3px 7px', fontSize: 11 }}
                  onClick={() => setColMenuOpen(false)}
                >
                  完成
                </button>
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn-soft"
                  style={{ padding: '2px 7px', fontSize: 11 }}
                  onClick={() => updateHiddenCols(new Set())}
                >
                  全选
                </button>
                <button
                  type="button"
                  className="btn-soft"
                  style={{ padding: '2px 7px', fontSize: 11 }}
                  onClick={() => updateHiddenCols(new Set(fields.map((f) => f.name)))}
                >
                  全不选
                </button>
                <button
                  type="button"
                  className="btn-accent"
                  style={{ padding: '2px 7px', fontSize: 11 }}
                  onClick={hideAllNullColumns}
                  title="隐藏当前页所有行均为 NULL 的列"
                >
                  仅看非空列
                </button>
              </div>
              <div
                style={{
                  overflow: 'auto',
                  maxHeight: 240,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 3,
                }}
              >
                {filteredMenuFields.map((field) => {
                  const checked = !hiddenCols.has(field.name);
                  return (
                    <label
                      key={field.name}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 6,
                        fontSize: 12,
                        cursor: 'pointer',
                        padding: '2px 4px',
                        borderRadius: 4,
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleColumnVisibility(field.name)}
                      />
                      <span className="mono" style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {field.name}
                      </span>
                      <span className="col-type">{field.declared_type}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
      <div className="table-scroll">
        {rows.length === 0 && !loading ? (
          <div className="empty-state">{t('table.empty')}</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                {showRowid ? <th className="rowid-col">{t('table.rowid')}</th> : null}
                {visibleCols.map(({ field, colIndex }) => {
                  const activeSort = sort.find((s) => s.field === field.name);
                  const isBlob = isBlobField(field);
                  const canShowEpoch =
                    isNumericField(field) || runtimeNumericCols.has(colIndex) || isBlob;
                  const upperName = field.name.toUpperCase();
                  const thTitle =
                    isAChangeTable && upperName.startsWith('ZTOMBSTONE')
                      ? `${field.name} (${field.declared_type}) · CoreData 墓碑槽位（可存 #PrimarySync / UUID / 浮点 Cocoa 时间戳，点选行查看检查器）`
                      : isAChangeTable && upperName === 'ZCHANGETYPE'
                        ? 'ZCHANGETYPE · 0=Insert / 1=Update / 2=Delete'
                        : isBlob
                          ? `${field.declared_type} (${field.storage_affinity}) · BLOB 列可手动按运行时数值批量套用时间纪元`
                          : `${field.declared_type} (${field.storage_affinity}) · 点击列名排序`;
                  return (
                    <th key={field.name} title={thTitle}>
                      <span
                        className="col-name"
                        style={{ cursor: onSortChange ? 'pointer' : 'default', userSelect: 'none' }}
                        onClick={() => handleToggleSort(field.name)}
                      >
                        {field.name}
                        {activeSort ? (
                          <span style={{ marginLeft: 4, color: 'var(--accent)' }}>
                            {activeSort.dir === 'Asc' ? '▲' : '▼'}
                          </span>
                        ) : null}
                      </span>
                      <span className="col-type">
                        {field.declared_type}
                        {isBlob && runtimeNumericCols.has(colIndex) ? ' · 含数值' : ''}
                      </span>
                      {canShowEpoch ? (
                        <select
                          className="col-epoch-select mono"
                          title={
                            isBlob
                              ? `为 BLOB 列 ${field.name} 批量按运行时数值套用时间纪元`
                              : t('table.epochSelectTitle', { field: field.name })
                          }
                          value={effectiveEpoch(field, epochOverrides, runtimeNumericCols.has(colIndex)) ?? ''}
                          onChange={(event) =>
                            updateEpochOverrides((previous) => ({
                              ...previous,
                              [field.name]: event.target.value,
                            }))
                          }
                        >
                          <option value="">{isBlob ? '原始 / 套用纪元…' : t('table.raw')}</option>
                          {EPOCH_NAMES.map((name) => (
                            <option key={name} value={name}>
                              {t(`epoch.${name}`)}
                            </option>
                          ))}
                        </select>
                      ) : null}
                    </th>
                  );
                })}
                {manifestCols ? (
                  <th title="自动解码 Files.file 中的 bplist00 (NSKeyedArchiver) 提取 Size / LastModified">
                    <span className="col-name">bplist 摘要</span>
                    <span className="col-type">DERIVED</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, rowIndex) => {
                const rowRawOffset = extractRowRawOffset(row);
                const canLocateRow = rowRawOffset !== null || row.rowid !== null;
                return (
                <tr
                  key={row.rowid ?? `row-${rowIndex}`}
                  onContextMenu={(event) => {
                    const hasRowActions =
                      (canLocateRow && (onJumpRowToHex || onJumpRowToPage)) ||
                      Boolean(manifestCols) ||
                      Boolean(onSetAlias);
                    if (!hasRowActions) {
                      return;
                    }
                    event.preventDefault();
                    setContextMenu({
                      x: event.clientX,
                      y: event.clientY,
                      row,
                      rawOffset: rowRawOffset,
                      cellKey: null,
                    });
                  }}
                >
                  {showRowid ? (
                    <td className="rowid-col mono">{row.rowid ?? t('common.none')}</td>
                  ) : null}
                  {visibleCols.map(({ field, colIndex }) => {
                    const value = row.values[colIndex] ?? { kind: 'Null' as const };
                    const isSelected =
                      selected !== null &&
                      selected.rowIndex === rowIndex &&
                      selected.colIndex === colIndex;
                    const rawText = displayCell(value);
                    const epoch = effectiveEpoch(field, epochOverrides, runtimeNumericCols.has(colIndex));
                    let cellText = rawText;
                    let decoded = false;
                    if (epoch && (value.kind === 'Int' || value.kind === 'Float')) {
                      const cached = decodeCacheRef.current.get(
                        decodeCacheKey(value, epoch, tzOffsetSecs),
                      );
                      if (cached !== undefined && cached !== null) {
                        cellText = cached;
                        decoded = true;
                      }
                    } else if (
                      isAChangeTable &&
                      field.name.toUpperCase() === 'ZCHANGETYPE' &&
                      value.kind === 'Int'
                    ) {
                      const label =
                        value.value === 0
                          ? '0 (Insert)'
                          : value.value === 1
                            ? '1 (Update)'
                            : value.value === 2
                              ? '2 (Delete)'
                              : String(value.value);
                      cellText = label;
                    }
                    const cellAliasKey =
                      value.kind === 'Text'
                        ? value.value
                        : value.kind === 'Int'
                          ? String(value.value)
                          : null;
                    const aliasMatch =
                      cellAliasKey !== null ? findMatchingAlias(cellAliasKey, aliases) : null;
                    return (
                      <td
                        key={field.name}
                        title={aliasMatch ? `${rawText}\n别名: ${aliasMatch.label} (${aliasMatch.key})` : rawText}
                        className={`cell cell-${value.kind}${decoded ? ' cell-decoded' : ''}${aliasMatch ? ' cell-aliased' : ''}${isSelected ? ' cell-selected' : ''}`}
                        onClick={() =>
                          onSelect({
                            rowIndex,
                            colIndex,
                            rowid: row.rowid,
                            value,
                          })
                        }
                        onContextMenu={(event) => {
                          if (!onSetAlias && !manifestCols && !canLocateRow) {
                            return;
                          }
                          event.preventDefault();
                          event.stopPropagation();
                          setContextMenu({
                            x: event.clientX,
                            y: event.clientY,
                            row,
                            rawOffset: rowRawOffset,
                            cellKey: cellAliasKey,
                          });
                        }}
                      >
                        {cellText}
                        {aliasMatch ? (
                          <span className="cell-alias-tag" title={`别名映射: ${aliasMatch.key} → ${aliasMatch.label}`}>
                            {aliasMatch.label}
                          </span>
                        ) : null}
                      </td>
                    );
                  })}
                  {manifestCols ? (
                    <td className="cell mono cell-bplist-summary">
                      {(() => {
                        const cell = row.values[manifestCols.fileBlobIdx];
                        if (!cell || cell.kind !== 'BlobRef') return '-';
                        return bplistSummaryCacheRef.current.get(cell.value.id) ?? '解析中…';
                      })()}
                    </td>
                  ) : null}
                </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {loading ? <div className="loading-overlay">{t('table.loading')}</div> : null}
      </div>
      {contextMenu ? (
        <div
          className="row-context-menu"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          onClick={(event) => event.stopPropagation()}
        >
          {onJumpRowToHex && (contextMenu.rawOffset !== null || contextMenu.row.rowid !== null) ? (
            <button
              type="button"
              onClick={() => {
                const { row, rawOffset } = contextMenu;
                setContextMenu(null);
                onJumpRowToHex(row, rawOffset);
              }}
            >
              在 Hex 视图中定位
              {contextMenu.rawOffset !== null
                ? ` (0x${contextMenu.rawOffset.toString(16)})`
                : contextMenu.row.rowid !== null
                  ? ` (rowid=${contextMenu.row.rowid})`
                  : ''}
            </button>
          ) : null}
          {onJumpRowToPage && (contextMenu.rawOffset !== null || contextMenu.row.rowid !== null) ? (
            <button
              type="button"
              onClick={() => {
                const { row, rawOffset } = contextMenu;
                setContextMenu(null);
                onJumpRowToPage(row, rawOffset);
              }}
            >
              在页结构中查看
            </button>
          ) : null}
          {manifestCols ? (
            <button
              type="button"
              onClick={() => {
                const { row } = contextMenu;
                setContextMenu(null);
                handleVerifyManifestSha1(row);
              }}
            >
              校验 SHA1(domain-relativePath) == fileID
            </button>
          ) : null}
          {onSetAlias && contextMenu.cellKey ? (
            <button
              type="button"
              onClick={() => {
                const key = contextMenu.cellKey!;
                setContextMenu(null);
                setAliasDraft({ key, label: aliases[key] ?? '' });
              }}
            >
              标记别名（跨库高亮）
            </button>
          ) : null}
          {onRemoveAlias && contextMenu.cellKey && aliases[contextMenu.cellKey] !== undefined ? (
            <button
              type="button"
              onClick={() => {
                const key = contextMenu.cellKey!;
                setContextMenu(null);
                onRemoveAlias(key);
              }}
            >
              清除该值别名
            </button>
          ) : null}
        </div>
      ) : null}
      {aliasDraft ? (
        <div
          className="modal-backdrop"
          onClick={() => setAliasDraft(null)}
          role="presentation"
        >
          <form
            className="modal alias-quick-modal"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              const label = aliasDraft.label.trim();
              if (label) {
                onSetAlias?.(aliasDraft.key, label);
              }
              setAliasDraft(null);
            }}
          >
            <div className="panel-title">标记跨库别名</div>
            <div className="mono alias-quick-key">{aliasDraft.key}</div>
            <input
              type="text"
              value={aliasDraft.label}
              onChange={(e) => setAliasDraft({ ...aliasDraft, label: e.target.value })}
              placeholder="输入别名（如 张三 / 嫌疑人手机）"
              autoFocus
            />
            <div className="form-actions">
              <button type="button" className="btn-soft" onClick={() => setAliasDraft(null)}>
                取消
              </button>
              <button type="submit" className="btn-accent" disabled={!aliasDraft.label.trim()}>
                保存（仅当前窗口）
              </button>
            </div>
          </form>
        </div>
      ) : null}
      <div className="pagination-bar">
        <div className="pagination-info">
          <span>{countLabel}</span>
          <span>{t('table.pageInfo', { page: pageNumber, rows: rows.length })}</span>
        </div>
        <div className="pagination-actions">
          <button type="button" onClick={onPrev} disabled={!canPrev || loading}>
            {t('table.prev')}
          </button>
          <button type="button" onClick={onNext} disabled={!canNext || loading}>
            {t('table.next')}
          </button>
          <button type="button" onClick={onLoadMore} disabled={!hasMore || loading}>
            {t('table.loadMore')}
          </button>
        </div>
      </div>
    </div>
  );
}
