import { useState, type FormEvent } from 'react';

import { api, isTauriRuntime } from '../api';
import { t } from '../i18n';
import type { BlobExportMode, ExportFormat, ExportResult } from '../types';

interface ExportModalProps {
  sourceId: string;
  datasetId: string;
  datasetName: string;
  filter: string | null;
  tzOffsetSecs: number;
  onClose: () => void;
}

const BLOB_MODE_KEYS: Record<BlobExportMode, string> = {
  Hex: 'export.blobHex',
  Base64: 'export.blobBase64',
  Skip: 'export.blobSkip',
};

function errorMessage(error: unknown): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

function formatTimezone(offsetSecs: number): string {
  const sign = offsetSecs >= 0 ? '+' : '-';
  const abs = Math.abs(Math.trunc(offsetSecs));
  const hours = Math.floor(abs / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  return minutes === 0
    ? `UTC${sign}${hours}`
    : `UTC${sign}${hours}:${String(minutes).padStart(2, '0')}`;
}

function defaultExportPath(datasetName: string, format: ExportFormat): string {
  return `${datasetName}.${format === 'Csv' ? 'csv' : 'jsonl'}`;
}

export function ExportModal({
  sourceId,
  datasetId,
  datasetName,
  filter,
  tzOffsetSecs,
  onClose,
}: ExportModalProps) {
  const [format, setFormat] = useState<ExportFormat>('Csv');
  const [blobMode, setBlobMode] = useState<BlobExportMode>('Hex');
  const [outputPath, setOutputPath] = useState(() => defaultExportPath(datasetName, 'Csv'));
  const [pathTouched, setPathTouched] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ExportResult | null>(null);

  const handleFormatChange = (next: ExportFormat) => {
    setFormat(next);
    if (!pathTouched) {
      setOutputPath(defaultExportPath(datasetName, next));
    }
    setError(null);
    setResult(null);
  };

  const handleExport = async (event?: FormEvent) => {
    event?.preventDefault();
    const trimmedPath = outputPath.trim();
    if (exporting || trimmedPath.length === 0) {
      return;
    }
    setExporting(true);
    setError(null);
    setResult(null);
    try {
      const exported = await api.exportDataset(
        sourceId,
        datasetId,
        filter,
        tzOffsetSecs,
        format,
        {
          output_path: trimmedPath,
          include_metadata_header: true,
          include_decoded_timestamps: true,
          timezone: formatTimezone(tzOffsetSecs),
          blob_mode: blobMode,
          limit: null,
        },
      );
      setResult(exported);
    } catch (exportError) {
      setError(t('export.error', { message: errorMessage(exportError) }));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal form-modal export-modal"
        onClick={(event) => event.stopPropagation()}
        role="dialog"
        aria-label={t('export.title')}
      >
        <div className="modal-header">
          <div className="panel-title">{t('export.title')}</div>
          <div className="modal-controls">
            <button type="button" className="btn-soft" onClick={onClose}>
              {t('common.dismiss')}
            </button>
          </div>
        </div>
        <form className="form-modal-body" onSubmit={(event) => void handleExport(event)}>
          <div className="form-field">
            <span className="form-field-label">{t('export.format')}</span>
            <div className="segmented">
              <button
                type="button"
                className={format === 'Csv' ? 'active' : ''}
                onClick={() => handleFormatChange('Csv')}
                disabled={exporting}
              >
                {t('export.formatCsv')}
              </button>
              <button
                type="button"
                className={format === 'JsonLines' ? 'active' : ''}
                onClick={() => handleFormatChange('JsonLines')}
                disabled={exporting}
              >
                {t('export.formatJsonl')}
              </button>
            </div>
          </div>

          <div className="form-field">
            <span className="form-field-label">{t('export.blobMode')}</span>
            <div className="segmented">
              {(['Hex', 'Base64', 'Skip'] as BlobExportMode[]).map((item) => (
                <button
                  key={item}
                  type="button"
                  className={blobMode === item ? 'active' : ''}
                  onClick={() => setBlobMode(item)}
                  disabled={exporting}
                >
                  {t(BLOB_MODE_KEYS[item])}
                </button>
              ))}
            </div>
          </div>

          <label className="form-field">
            <span className="form-field-label">{t('export.outputPath')}</span>
            <input
              type="text"
              className="mono"
              value={outputPath}
              onChange={(event) => {
                setOutputPath(event.target.value);
                setPathTouched(true);
              }}
              placeholder={t('export.pathPlaceholder')}
              disabled={exporting}
            />
          </label>

          {error ? <div className="modal-result-banner err">{error}</div> : null}
          {result ? (
            <div className="modal-result-banner ok">
              <div>
                {t('export.success', {
                  rows: result.row_count,
                  path: result.path,
                  bytes: result.bytes_written,
                })}
              </div>
              {result.meta_path ? (
                <div className="mono">{t('export.metaNote', { meta: result.meta_path })}</div>
              ) : null}
              {!isTauriRuntime ? (
                <div>{t('export.browserDemo', { rows: result.row_count })}</div>
              ) : null}
            </div>
          ) : null}

          <div className="form-actions">
            <button
              type="submit"
              className="btn-accent"
              disabled={exporting || outputPath.trim().length === 0}
            >
              {exporting ? t('export.exporting') : t('export.run')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
