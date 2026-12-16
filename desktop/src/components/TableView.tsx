import { useEffect, useRef, useState } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { CellValue, DatasetSchema, FieldSchema, RowData } from '../types';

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
  onJumpRowToHex?: (row: RowData, rawOffset: number | null) => void;
  onJumpRowToPage?: (row: RowData, rawOffset: number | null) => void;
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

function semanticEpoch(field: FieldSchema): string | null {
  if (field.semantic && field.semantic.kind === 'timestamp' && field.semantic.epoch) {
    return field.semantic.epoch;
  }
  return null;
}

function effectiveEpoch(
  field: FieldSchema,
  overrides: Record<string, string>,
): string | null {
  if (!isNumericField(field)) {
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
  onJumpRowToHex,
  onJumpRowToPage,
}: TableViewProps) {
  const fields = schema?.fields ?? [];
  const showRowid = schema?.rowid_column !== null && schema?.rowid_column !== undefined;
  const rawOffsetColIndex = fields.findIndex((f) => f.name === 'raw_offset');
  const [epochOverrides, setEpochOverrides] = useState<Record<string, string>>({});
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    row: RowData;
    rawOffset: number | null;
  } | null>(null);
  const decodeCacheRef = useRef<Map<string, string | null>>(new Map());
  const [, forceTick] = useState(0);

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
    setEpochOverrides({});
  }, [schema?.source_id, schema?.dataset_id]);

  useEffect(() => {
    let cancelled = false;
    const tasks = new Map<string, { value: CellValue; epoch: string }>();
    const activeFields = schema?.fields ?? [];
    for (let colIndex = 0; colIndex < activeFields.length; colIndex += 1) {
      const field = activeFields[colIndex];
      const epoch = effectiveEpoch(field, epochOverrides);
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
  }, [schema, rows, epochOverrides, tzOffsetSecs]);

  return (
    <div className="table-view">
      <div className="table-scroll">
        {rows.length === 0 && !loading ? (
          <div className="empty-state">{t('table.empty')}</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                {showRowid ? <th className="rowid-col">{t('table.rowid')}</th> : null}
                {fields.map((field) => (
                  <th key={field.name} title={`${field.declared_type} (${field.storage_affinity})`}>
                    <span className="col-name">{field.name}</span>
                    <span className="col-type">{field.declared_type}</span>
                    {isNumericField(field) ? (
                      <select
                        className="col-epoch-select mono"
                        title={t('table.epochSelectTitle', { field: field.name })}
                        value={effectiveEpoch(field, epochOverrides) ?? ''}
                        onChange={(event) =>
                          setEpochOverrides((previous) => ({
                            ...previous,
                            [field.name]: event.target.value,
                          }))
                        }
                      >
                        <option value="">{t('table.raw')}</option>
                        {EPOCH_NAMES.map((name) => (
                          <option key={name} value={name}>
                            {t(`epoch.${name}`)}
                          </option>
                        ))}
                      </select>
                    ) : null}
                  </th>
                ))}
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
                    if (!canLocateRow || (!onJumpRowToHex && !onJumpRowToPage)) {
                      return;
                    }
                    event.preventDefault();
                    setContextMenu({
                      x: event.clientX,
                      y: event.clientY,
                      row,
                      rawOffset: rowRawOffset,
                    });
                  }}
                >
                  {showRowid ? (
                    <td className="rowid-col mono">{row.rowid ?? t('common.none')}</td>
                  ) : null}
                  {fields.map((field, colIndex) => {
                    const value = row.values[colIndex] ?? { kind: 'Null' as const };
                    const isSelected =
                      selected !== null &&
                      selected.rowIndex === rowIndex &&
                      selected.colIndex === colIndex;
                    const rawText = displayCell(value);
                    const epoch = effectiveEpoch(field, epochOverrides);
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
                    }
                    return (
                      <td
                        key={field.name}
                        title={rawText}
                        className={`cell cell-${value.kind}${decoded ? ' cell-decoded' : ''}${isSelected ? ' cell-selected' : ''}`}
                        onClick={() =>
                          onSelect({
                            rowIndex,
                            colIndex,
                            rowid: row.rowid,
                            value,
                          })
                        }
                      >
                        {cellText}
                      </td>
                    );
                  })}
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
          {onJumpRowToHex ? (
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
          {onJumpRowToPage ? (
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
