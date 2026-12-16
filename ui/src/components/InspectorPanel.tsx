import { useEffect, useState } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { CellValue, FieldSchema, TimestampCandidateDto } from '../types';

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
      ) : null}
      {numericValue ? (
        <section className="inspector-section">
          <div className="inspector-section-title">
            {t('inspector.timestampCandidates')}
          </div>
          <div className="timestamp-tz">
            {t('inspector.timestampTimezone', { tz: timezoneLabel(tzOffsetSecs) })}
          </div>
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
                    {t(`epoch.${candidate.epoch}`)} · {candidate.epoch}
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
