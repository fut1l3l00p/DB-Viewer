import { useState, type FormEvent } from 'react';

import { api } from '../api';
import type { SourceInfo, SqlCipherParams } from '../types';

interface SqlCipherModalProps {
  initialPath: string;
  supportsSqlcipher: boolean;
  onOpened: (info: SourceInfo) => void;
  onClose: () => void;
}

interface PresetOption {
  id: string;
  label: string;
  compat: string;
  pageSize: string;
  kdfIter: string;
  rawHex: boolean;
}

const PRESETS: PresetOption[] = [
  { id: 'sqlcipher4', label: 'SQLCipher 4 默认', compat: '4', pageSize: '4096', kdfIter: '256000', rawHex: false },
  { id: 'sqlcipher3', label: 'SQLCipher 3 兼容', compat: '3', pageSize: '1024', kdfIter: '64000', rawHex: false },
  { id: 'wechat_android', label: '微信 Android (EnMicroMsg.db)', compat: '3', pageSize: '1024', kdfIter: '64000', rawHex: false },
  { id: 'wechat_pc_raw', label: '微信 PC / 原始 32B Hex 密钥', compat: '3', pageSize: '4096', kdfIter: '64000', rawHex: true },
];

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
    if (!filePath.trim() || !key.trim()) {
      setError('请填写加密数据库路径与解密密钥');
      return;
    }
    setOpening(true);
    setError(null);
    const params: SqlCipherParams = {
      key: key.trim(),
      key_is_raw_hex: rawHex,
      cipher_compatibility: compat.trim() ? Number.parseInt(compat, 10) : null,
      cipher_page_size: pageSize.trim() ? Number.parseInt(pageSize, 10) : null,
      kdf_iter: kdfIter.trim() ? Number.parseInt(kdfIter, 10) : null,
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
        aria-label="打开 SQLCipher 加密数据库"
      >
        <div className="modal-header">
          <div className="panel-title">打开 SQLCipher 加密数据库（只读）</div>
          <button type="button" className="btn-soft" onClick={onClose}>
            关闭
          </button>
        </div>

        <form className="appearance-body" onSubmit={(e) => void handleSubmit(e)}>
          {!supportsSqlcipher ? (
            <div className="appearance-status err">
              当前构建未启用 <code>sqlcipher</code> 编译特性；请使用带 SQLCipher 的 Release 构建或先通过密钥辅助插件解密。
            </div>
          ) : null}

          <div className="appearance-row">
            <span className="appearance-label">数据库路径</span>
            <div className="modal-controls" style={{ flex: 1 }}>
              <input
                type="text"
                className="mono"
                style={{ flex: 1 }}
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder="选择或输入加密 .db 路径"
              />
              <button type="button" className="btn-soft" onClick={() => void handlePick()}>
                浏览
              </button>
            </div>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">参数预设</span>
            <select
              className="compact-dataset-select"
              value={presetId}
              onChange={(e) => applyPreset(e.target.value)}
            >
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">解密密钥</span>
            <input
              type="password"
              className="mono"
              style={{ flex: 1 }}
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder={rawHex ? '64 位十六进制 raw key' : '口令或 7 位 MD5 密钥'}
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">Raw Hex 密钥</span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                type="checkbox"
                checked={rawHex}
                onChange={(e) => setRawHex(e.target.checked)}
              />
              <span>按原始十六进制密钥传递（x&apos;...&apos;）</span>
            </label>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">兼容版本 / 页大小 / KDF</span>
            <div className="modal-controls">
              <input
                type="text"
                className="mono"
                style={{ width: 52 }}
                value={compat}
                onChange={(e) => setCompat(e.target.value)}
                title="cipher_compatibility"
              />
              <input
                type="text"
                className="mono"
                style={{ width: 72 }}
                value={pageSize}
                onChange={(e) => setPageSize(e.target.value)}
                title="cipher_page_size"
              />
              <input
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
              取消
            </button>
            <button type="submit" className="btn-accent" disabled={opening}>
              {opening ? '正在只读解密打开…' : '只读解密打开'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
