import { useEffect, useState } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type {
  CellValue,
  DecodeNode,
  EpochInfo,
  FieldSchema,
  RecoveredRecord,
  TimestampCandidateDto,
} from '../types';

export interface TombstoneContext {
  sourceId: string;
  entityId: number | null;
  entityPk: number;
  changeType: number | null;
  tombstoneValues: Array<{ name: string; value: string }>;
}

export interface InspectorSelection {
  rowid: number | null;
  column: FieldSchema;
  value: CellValue;
  tombstoneContext?: TombstoneContext | null;
}

interface InspectorPanelProps {
  selection: InspectorSelection | null;
  onViewBlob: (blobId: string) => void;
  width: number;
  tzOffsetSecs: number;
}

function bytesToHex(bytes: Uint8Array, limit = 32): string {
  const slice = bytes.slice(0, limit);
  let output = '';
  for (const byte of slice) {
    output += byte.toString(16).padStart(2, '0');
  }
  return output;
}

function littleEndianHex(view: DataView): string {
  let output = '';
  for (let index = 0; index < view.byteLength; index += 1) {
    output += view.getUint8(index).toString(16).padStart(2, '0');
  }
  return output;
}

interface CellSummary {
  storageLabel: string;
  rawValue: string;
  byteLength: number;
  hexPreview: string;
  blobId: string | null;
}

function summarize(value: CellValue): CellSummary {
  const storageLabel = t(`inspector.storage.${value.kind}`);
  switch (value.kind) {
    case 'Null':
      return {
        storageLabel,
        rawValue: t('table.nullCell'),
        byteLength: 0,
        hexPreview: '',
        blobId: null,
      };
    case 'Int': {
      const buffer = new ArrayBuffer(8);
      const view = new DataView(buffer);
      const asBigInt =
        typeof value.value === 'bigint' ? value.value : BigInt(Math.trunc(value.value));
      view.setBigInt64(0, asBigInt, true);
      return {
        storageLabel,
        rawValue: String(value.value),
        byteLength: 8,
        hexPreview: littleEndianHex(view),
        blobId: null,
      };
    }
    case 'Float': {
      const buffer = new ArrayBuffer(8);
      const view = new DataView(buffer);
      view.setFloat64(0, value.value, true);
      return {
        storageLabel,
        rawValue: String(value.value),
        byteLength: 8,
        hexPreview: littleEndianHex(view),
        blobId: null,
      };
    }
    case 'Text': {
      const encoded = new TextEncoder().encode(value.value);
      return {
        storageLabel,
        rawValue: value.value,
        byteLength: encoded.length,
        hexPreview: bytesToHex(encoded),
        blobId: null,
      };
    }
    case 'BlobRef':
      return {
        storageLabel,
        rawValue: `${value.value.id} (${value.value.len} B)`,
        byteLength: value.value.len,
        hexPreview: value.value.preview_hex,
        blobId: value.value.id,
      };
  }
}

function timezoneLabel(offsetSecs: number): string {
  switch (offsetSecs) {
    case 28800:
      return t('status.tz.utc8');
    case 0:
      return t('status.tz.utc');
    case 32400:
      return t('status.tz.utc9');
    case -18000:
      return t('status.tz.utc5');
    default: {
      const sign = offsetSecs >= 0 ? '+' : '-';
      const abs = Math.abs(offsetSecs);
      const hours = Math.floor(abs / 3600);
      const minutes = Math.floor((abs % 3600) / 60);
      return `UTC${sign}${String(hours).padStart(2, '0')}:${String(minutes).padStart(2, '0')}`;
    }
  }
}

function errorMessage(error: unknown): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function InspectorPanel({
  selection,
  onViewBlob,
  width,
  tzOffsetSecs,
}: InspectorPanelProps) {
  const numericValue: CellValue | null =
    selection && (selection.value.kind === 'Int' || selection.value.kind === 'Float')
      ? selection.value
      : null;
  const numericKey = numericValue
    ? `${numericValue.kind}:${numericValue.value}`
    : null;

  const [candidates, setCandidates] = useState<TimestampCandidateDto[]>([]);
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [candidatesError, setCandidatesError] = useState<string | null>(null);
  const [epochs, setEpochs] = useState<EpochInfo[]>([]);
  const [manualEpoch, setManualEpoch] = useState<string>('auto');
  const [manualDecoded, setManualDecoded] = useState<string | null>(null);
  const [tombstoneLoading, setTombstoneLoading] = useState(false);
  const [tombstoneError, setTombstoneError] = useState<string | null>(null);
  const [tombstoneMatches, setTombstoneMatches] = useState<RecoveredRecord[]>([]);

  const tombstoneCtx = selection?.tombstoneContext ?? null;
  useEffect(() => {
    setTombstoneMatches([]);
    setTombstoneError(null);
  }, [tombstoneCtx?.sourceId, tombstoneCtx?.entityPk, tombstoneCtx?.entityId]);

  const handleRestoreTombstone = async () => {
    if (!tombstoneCtx) return;
    setTombstoneLoading(true);
    setTombstoneError(null);
    try {
      // Pick the most distinctive non-trivial tombstone token (e.g. UUID) as server-side query.
      const bestToken =
        tombstoneCtx.tombstoneValues
          .map((item) => item.value.split('#')[0].trim())
          .find((v) => v.length >= 8 && !/^\d+(\.\d+)?$/.test(v)) ?? String(tombstoneCtx.entityPk);
      const report = await api.recoverDeletedReport(tombstoneCtx.sourceId, 4096, 500, bestToken);
      const records = (report.records ?? []).filter((r) => r.rowid === tombstoneCtx.entityPk);
      setTombstoneMatches(records.length > 0 ? records : (report.records ?? []).slice(0, 10));
    } catch (err) {
      setTombstoneError(err instanceof Error ? err.message : String(err));
    } finally {
      setTombstoneLoading(false);
    }
  };
  const [blobChain, setBlobChain] = useState<DecodeNode[] | null>(null);
  const [blobChainLoading, setBlobChainLoading] = useState(false);

  const blobIdKey =
    selection && selection.value.kind === 'BlobRef' ? selection.value.value.id : null;
  useEffect(() => {
    setBlobChain(null);
    setBlobChainLoading(false);
  }, [blobIdKey]);

  const handleDecodeBlob = async (blobId: string) => {
    setBlobChainLoading(true);
    try {
      const nodes = await api.decodeBlob({ Blob: blobId }, 4);
      setBlobChain(nodes);
    } catch {
      setBlobChain([]);
    } finally {
      setBlobChainLoading(false);
    }
  };

  const renderDecodeNodes = (nodes: DecodeNode[], depth = 0) => (
    <ul style={{ listStyle: 'none', paddingLeft: depth === 0 ? 0 : 12, margin: '4px 0', fontSize: 12 }}>
      {nodes.map((node, idx) => (
        <li key={`${node.kind}-${idx}`} style={{ marginBottom: 4 }}>
          <div className="mono" style={{ fontWeight: 600 }}>
            [{node.kind}] {node.label}
          </div>
          {node.preview ? (
            <div className="mono" style={{ opacity: 0.85, wordBreak: 'break-all' }}>
              {node.preview}
            </div>
          ) : null}
          {node.children.length > 0 ? renderDecodeNodes(node.children, depth + 1) : null}
        </li>
      ))}
    </ul>
  );

  useEffect(() => {
    let cancelled = false;
    api
      .timestampEpochs()
      .then((list) => {
        if (!cancelled) {
          setEpochs(list);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setEpochs([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!numericValue || manualEpoch === 'auto') {
      setManualDecoded(null);
      return;
    }
    let cancelled = false;
    api
      .decodeTimestampValue(numericValue, manualEpoch, tzOffsetSecs)
      .then((formatted) => {
        if (!cancelled) {
          setManualDecoded(formatted);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setManualDecoded(null);
        }
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [numericKey, manualEpoch, tzOffsetSecs]);

  useEffect(() => {
    if (!numericValue || numericKey === null) {
      setCandidates([]);
      setCandidatesLoading(false);
      setCandidatesError(null);
      return;
    }
    let cancelled = false;
    setCandidatesLoading(true);
    setCandidatesError(null);
    api
      .decodeTimestampCandidates(numericValue, tzOffsetSecs)
      .then((result) => {
        if (!cancelled) {
          setCandidates(result);
          setCandidatesLoading(false);
        }
      })
      .catch((error) => {
        if (!cancelled) {
          setCandidates([]);
          setCandidatesError(errorMessage(error));
          setCandidatesLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
    // `numericKey` captures the stable value identity for the effect.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [numericKey, tzOffsetSecs]);

  if (!selection) {
    return (
      <aside className="inspector glass-panel" style={{ width }}>
        <div className="panel-header-row">
          <div className="panel-title">{t('inspector.title')}</div>
        </div>
        <div className="empty-state">{t('inspector.empty')}</div>
      </aside>
    );
  }

  const summary = summarize(selection.value);

  return (
    <aside className="inspector glass-panel" style={{ width }}>
      <div className="panel-header-row">
        <div className="panel-title">{t('inspector.title')}</div>
      </div>
      <dl className="inspector-grid">
        <dt>{t('inspector.column')}</dt>
        <dd className="mono">{selection.column.name}</dd>
        <dt>{t('inspector.declaredType')}</dt>
        <dd className="mono">{selection.column.declared_type || t('common.none')}</dd>
        <dt>{t('inspector.storageType')}</dt>
        <dd>{summary.storageLabel}</dd>
        {selection.rowid !== null ? (
          <>
            <dt>{t('inspector.rowid')}</dt>
            <dd className="mono">{selection.rowid}</dd>
          </>
        ) : null}
        <dt>{t('inspector.byteLength')}</dt>
        <dd className="mono">{t('inspector.bytes', { count: summary.byteLength })}</dd>
        <dt>{t('inspector.rawValue')}</dt>
        <dd className="mono raw-value">{summary.rawValue}</dd>
        <dt>{t('inspector.hexPreview')}</dt>
        <dd className="mono hex-preview">{summary.hexPreview || t('common.none')}</dd>
      </dl>
      {summary.blobId !== null ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <button
            type="button"
            className="primary-action"
            onClick={() => {
              if (summary.blobId !== null) {
                onViewBlob(summary.blobId);
              }
            }}
          >
            {t('inspector.viewBlobHex')}
          </button>
          <button
            type="button"
            className="btn-soft"
            disabled={blobChainLoading}
            onClick={() => {
              if (summary.blobId !== null) {
                void handleDecodeBlob(summary.blobId);
              }
            }}
          >
            {blobChainLoading ? '正在逐层解码…' : '逐层解码 BLOB (Gzip/Protobuf/JSON)'}
          </button>
          {blobChain !== null ? (
            <section className="inspector-section">
              <div className="inspector-section-title">BLOB 解码链</div>
              {blobChain.length === 0 ? (
                <div className="timestamp-empty">未识别出嵌套压缩或结构化编码</div>
              ) : (
                renderDecodeNodes(blobChain)
              )}
            </section>
          ) : null}
        </div>
      ) : null}
      {numericValue ? (
        <section className="inspector-section">
          <div className="inspector-section-title">
            {t('inspector.timestampCandidates')}
          </div>
          <div className="timestamp-tz">
            {t('inspector.timestampTimezone', { tz: timezoneLabel(tzOffsetSecs) })}
          </div>
          <div style={{ margin: '6px 0 8px' }}>
            <label
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
                fontSize: 12,
              }}
            >
              <span>手动选择时间纪元</span>
              <select
                value={manualEpoch}
                onChange={(e) => setManualEpoch(e.target.value)}
                style={{
                  padding: '4px 6px',
                  borderRadius: 6,
                  border: '1px solid var(--border-subtle, #cddbe0)',
                  background: 'var(--bg-surface, #fff)',
                  color: 'inherit',
                  fontSize: 12,
                }}
              >
                <option value="auto">自动识别（按置信度排序）</option>
                {epochs.map((ep) => (
                  <option key={ep.id} value={ep.id} title={ep.description_zh}>
                    {ep.label_zh}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {manualEpoch !== 'auto' ? (
            <div className="timestamp-item" style={{ marginBottom: 8 }}>
              <span className="timestamp-epoch mono">手动指定 · {manualEpoch}</span>
              <span className="timestamp-value mono">
                {manualDecoded ?? '该数值无法按所选纪元解码'}
              </span>
            </div>
          ) : null}
          {candidatesLoading ? (
            <div className="timestamp-empty">{t('inspector.timestampLoading')}</div>
          ) : candidatesError ? (
            <div className="timestamp-error">
              {t('inspector.timestampError', { message: candidatesError })}
            </div>
          ) : candidates.length === 0 ? (
            <div className="timestamp-empty">{t('inspector.timestampNoCandidates')}</div>
          ) : (
            <ul className="timestamp-list">
              {candidates.map((candidate) => (
                <li key={candidate.epoch} className="timestamp-item">
                  <span className="timestamp-epoch mono">
                    {candidate.label_zh ?? t(`epoch.${candidate.epoch}`)} · {candidate.epoch}
                    {typeof candidate.confidence === 'number'
                      ? ` (${Math.round(candidate.confidence * 100)}%)`
                      : ''}
                  </span>
                  <span className="timestamp-value mono">{candidate.formatted}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : null}

      {tombstoneCtx ? (
        <section
          className="inspector-section"
          style={{
            marginTop: 12,
            paddingTop: 10,
            borderTop: '1px solid var(--hairline-strong)',
          }}
        >
          <div className="panel-title" style={{ marginBottom: 6 }}>
            墓碑原行还原对照（ZENTITYPK={tombstoneCtx.entityPk}）
          </div>
          <button
            type="button"
            className="primary-action"
            style={{ marginTop: 0, marginBottom: 8 }}
            disabled={tombstoneLoading}
            onClick={() => void handleRestoreTombstone()}
          >
            {tombstoneLoading ? '正在检索 WAL 历史旧帧…' : '从 WAL 历史帧还原原行对照'}
          </button>
          {tombstoneError ? (
            <div className="timestamp-error">{tombstoneError}</div>
          ) : null}
          {tombstoneMatches.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {tombstoneMatches.slice(0, 5).map((rec, idx) => {
                const mappings = tombstoneCtx.tombstoneValues
                  .map((tv) => {
                    const cleanTv = tv.value.split('#')[0];
                    const matchedCols = rec.fields
                      .filter(
                        (f) =>
                          f.value === tv.value ||
                          (cleanTv.length >= 6 && f.value === cleanTv),
                      )
                      .map((f) => f.name);
                    return { ...tv, matchedCols };
                  })
                  .filter((m) => m.matchedCols.length > 0);
                return (
                  <div
                    key={`${rec.page_number}-${rec.wal_frame_index ?? 0}-${idx}`}
                    style={{
                      padding: 8,
                      borderRadius: 8,
                      background: 'rgba(255, 255, 255, 0.78)',
                      borderLeft: '3px solid #d97706',
                      fontSize: 11,
                    }}
                  >
                    <div className="mono" style={{ fontWeight: 600, marginBottom: 4 }}>
                      {rec.table_name ?? `P#${rec.page_number}`} · rowid={rec.rowid}
                      {rec.wal_frame_index ? ` · WAL帧#${rec.wal_frame_index}` : ''}
                    </div>
                    {mappings.length > 0 ? (
                      <div style={{ marginBottom: 6 }}>
                        <div style={{ fontWeight: 600, color: 'var(--status-ok)', marginBottom: 2 }}>
                          自动匹配墓碑槽位：
                        </div>
                        {mappings.map((m) => (
                          <div key={m.name} className="mono" style={{ wordBreak: 'break-all' }}>
                            {m.name} → <strong>{m.matchedCols.join(' / ')}</strong> ({m.value})
                          </div>
                        ))}
                      </div>
                    ) : null}
                    <div style={{ maxHeight: 160, overflow: 'auto', display: 'flex', flexDirection: 'column', gap: 2 }}>
                      {rec.fields
                        .filter((f) => f.value !== 'NULL')
                        .map((f) => (
                          <div key={f.name} className="mono" style={{ wordBreak: 'break-all' }}>
                            <span style={{ color: 'var(--text-muted)' }}>{f.name}:</span> {f.value}
                          </div>
                        ))}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}
        </section>
      ) : null}
    </aside>
  );
}
