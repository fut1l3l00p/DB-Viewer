import { useRef, useState, type FormEvent } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { SourceInfo, SqlCipherParams } from '../types';

interface SqlCipherModalProps {
  initialPath: string;
  supportsSqlcipher: boolean;
  onOpened: (info: SourceInfo) => void;
  onClose: () => void;
}

interface PresetOption {
  id: string;
  labelKey: string;
  compat: string;
  pageSize: string;
  kdfIter: string;
  rawHex: boolean;
}

const PRESETS: PresetOption[] = [
  { id: 'sqlcipher4', labelKey: 'sqlcipher.preset4', compat: '4', pageSize: '4096', kdfIter: '256000', rawHex: false },
  { id: 'sqlcipher3', labelKey: 'sqlcipher.preset3', compat: '3', pageSize: '1024', kdfIter: '64000', rawHex: false },
  { id: 'wechat_android', labelKey: 'sqlcipher.presetWechatAndroid', compat: '3', pageSize: '1024', kdfIter: '64000', rawHex: false },
  { id: 'wechat_pc_raw', labelKey: 'sqlcipher.presetWechatPcRaw', compat: '3', pageSize: '4096', kdfIter: '64000', rawHex: true },
];

function parseOptionalStrictInt(raw: string): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (trimmed === '') {
    return { ok: true, value: null };
  }
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed)) {
    return { ok: false };
  }
  return { ok: true, value: parsed };
}

function isPowerOfTwo(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

export function SqlCipherModal({
  initialPath,
  supportsSqlcipher,
  onOpened,
  onClose,
}: SqlCipherModalProps) {
  const [filePath, setFilePath] = useState(initialPath);
  const [presetId, setPresetId] = useState('sqlcipher4');
  const [key, setKey] = useState('');
  const [rawHex, setRawHex] = useState(false);
  const [compat, setCompat] = useState('4');
  const [pageSize, setPageSize] = useState('4096');
  const [kdfIter, setKdfIter] = useState('256000');
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const compatRef = useRef<HTMLInputElement | null>(null);
  const pageSizeRef = useRef<HTMLInputElement | null>(null);
  const kdfIterRef = useRef<HTMLInputElement | null>(null);

  const applyPreset = (id: string) => {
    setPresetId(id);
    const found = PRESETS.find((p) => p.id === id);
    if (found) {
      setCompat(found.compat);
      setPageSize(found.pageSize);
      setKdfIter(found.kdfIter);
      setRawHex(found.rawHex);
    }
  };

  const handlePick = async () => {
    const picked = await api.pickFile();
    if (picked) {
      setFilePath(picked);
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!supportsSqlcipher) {
      setError(t('sqlcipher.unsupportedBanner'));
      return;
    }
    if (!filePath.trim() || !key.trim()) {
      setError(t('sqlcipher.errRequired'));
      return;
    }

    const parsedCompat = parseOptionalStrictInt(compat);
    if (
      !parsedCompat.ok ||
      (parsedCompat.value !== null && (parsedCompat.value < 1 || parsedCompat.value > 4))
    ) {
      setError(t('sqlcipher.errCompat'));
      compatRef.current?.focus();
      return;
    }

    const parsedPageSize = parseOptionalStrictInt(pageSize);
    if (
      !parsedPageSize.ok ||
      (parsedPageSize.value !== null &&
        (parsedPageSize.value < 512 ||
          parsedPageSize.value > 65536 ||
          !isPowerOfTwo(parsedPageSize.value)))
    ) {
      setError(t('sqlcipher.errPageSize'));
      pageSizeRef.current?.focus();
      return;
    }

    const parsedKdfIter = parseOptionalStrictInt(kdfIter);
    if (
      !parsedKdfIter.ok ||
      (parsedKdfIter.value !== null &&
        (parsedKdfIter.value < 1 || parsedKdfIter.value > 10_000_000))
    ) {
      setError(t('sqlcipher.errKdfIter'));
      kdfIterRef.current?.focus();
      return;
    }

    setOpening(true);
    setError(null);
    const params: SqlCipherParams = {
      // Preserve leading/trailing spaces in passphrase keys; only trim raw hex input.
      key: rawHex ? key.trim() : key,
      key_is_raw_hex: rawHex,
      cipher_compatibility: parsedCompat.value,
      cipher_page_size: parsedPageSize.value,
      kdf_iter: parsedKdfIter.value,
    };
    try {
      const info = await api.openSqlcipher(filePath.trim(), false, null, params);
      onOpened(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setOpening(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal glass-panel"
        style={{ width: 'min(560px, 94vw)' }}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label={t('sqlcipher.ariaLabel')}
      >
        <div className="modal-header">
          <div className="panel-title">{t('sqlcipher.title')}</div>
          <button type="button" className="btn-soft" onClick={onClose}>
            {t('common.dismiss')}
          </button>
        </div>

        <form className="appearance-body" onSubmit={(e) => void handleSubmit(e)}>
          {!supportsSqlcipher ? (
            <div className="appearance-status err">{t('sqlcipher.unsupportedBanner')}</div>
          ) : null}

          <div className="appearance-row">
            <span className="appearance-label">{t('sqlcipher.dbPath')}</span>
            <div className="modal-controls" style={{ flex: 1 }}>
              <input
                type="text"
                className="mono"
                style={{ flex: 1 }}
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder={t('sqlcipher.dbPathPlaceholder')}
              />
              <button type="button" className="btn-soft" onClick={() => void handlePick()}>
                {t('sqlcipher.browse')}
              </button>
            </div>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('sqlcipher.preset')}</span>
            <select
              className="compact-dataset-select"
              value={presetId}
              onChange={(e) => applyPreset(e.target.value)}
            >
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {t(p.labelKey)}
                </option>
              ))}
            </select>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('sqlcipher.key')}</span>
            <input
              type="password"
              className="mono"
              style={{ flex: 1 }}
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder={
                rawHex ? t('sqlcipher.keyPlaceholderHex') : t('sqlcipher.keyPlaceholderPass')
              }
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('sqlcipher.rawHex')}</span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                type="checkbox"
                checked={rawHex}
                onChange={(e) => setRawHex(e.target.checked)}
              />
              <span>{t('sqlcipher.rawHexHint')}</span>
            </label>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('sqlcipher.paramsLabel')}</span>
            <div className="modal-controls">
              <input
                ref={compatRef}
                type="text"
                className="mono"
                style={{ width: 52 }}
                value={compat}
                onChange={(e) => setCompat(e.target.value)}
                title="cipher_compatibility"
              />
              <input
                ref={pageSizeRef}
                type="text"
                className="mono"
                style={{ width: 72 }}
                value={pageSize}
                onChange={(e) => setPageSize(e.target.value)}
                title="cipher_page_size"
              />
              <input
                ref={kdfIterRef}
                type="text"
                className="mono"
                style={{ width: 88 }}
                value={kdfIter}
                onChange={(e) => setKdfIter(e.target.value)}
                title="kdf_iter"
              />
            </div>
          </div>

          {error ? <div className="appearance-status err">{error}</div> : null}

          <div className="modal-controls" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
            <button type="button" className="btn-ghost" onClick={onClose}>
              {t('search.cancel')}
            </button>
            <button
              type="submit"
              className="btn-accent"
              disabled={opening || !supportsSqlcipher}
            >
              {opening ? t('sqlcipher.submitting') : t('sqlcipher.submit')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
