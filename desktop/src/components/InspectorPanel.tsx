import { useEffect, useState } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { CellValue, DecodeNode, EpochInfo, FieldSchema, TimestampCandidateDto } from '../types';

export interface InspectorSelection {
  rowid: number | null;
  column: FieldSchema;
  value: CellValue;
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
      view.setBigInt64(0, BigInt(Math.trunc(value.value)), true);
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
    </aside>
  );
}
