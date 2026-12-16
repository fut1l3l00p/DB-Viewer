import { t } from '../i18n';
import type { CellValue, FieldSchema } from '../types';

export interface InspectorSelection {
  rowid: number | null;
  column: FieldSchema;
  value: CellValue;
}

interface InspectorPanelProps {
  selection: InspectorSelection | null;
  onViewBlob: (blobId: string) => void;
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
      return { storageLabel, rawValue: t('table.nullCell'), byteLength: 0, hexPreview: '', blobId: null };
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

export function InspectorPanel({ selection, onViewBlob }: InspectorPanelProps) {
  if (!selection) {
    return (
      <aside className="inspector">
        <div className="panel-title">{t('inspector.title')}</div>
        <div className="empty-state">{t('inspector.empty')}</div>
      </aside>
    );
  }

  const summary = summarize(selection.value);

  return (
    <aside className="inspector">
      <div className="panel-title">{t('inspector.title')}</div>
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
    </aside>
  );
}
