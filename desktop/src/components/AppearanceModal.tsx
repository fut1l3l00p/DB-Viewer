import { useRef, useState, type ChangeEvent } from 'react';

import { t } from '../i18n';
import {
  ACCENT_SWATCHES,
  DEFAULT_THEME,
  THEME_PRESETS,
  parseThemeJson,
  type DensityMode,
  type ThemeDefinition,
} from '../theme';

interface AppearanceModalProps {
  theme: ThemeDefinition;
  onChange: (next: ThemeDefinition) => void;
  onClose: () => void;
}

function readImageAsCompressedDataUrl(file: File, maxDim = 1920): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('无法读取所选图片文件'));
    reader.onload = () => {
      const rawUrl = typeof reader.result === 'string' ? reader.result : '';
      if (!rawUrl) {
        reject(new Error('图片读取结果为空'));
        return;
      }
      const img = new Image();
      img.onerror = () => reject(new Error('图片解码失败'));
      img.onload = () => {
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height, 1));
        const width = Math.max(1, Math.round(img.width * scale));
        const height = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          resolve(rawUrl);
          return;
        }
        ctx.drawImage(img, 0, 0, width, height);
        resolve(canvas.toDataURL('image/jpeg', 0.88));
      };
      img.src = rawUrl;
    };
    reader.readAsDataURL(file);
  });
}

export function AppearanceModal({ theme, onChange, onClose }: AppearanceModalProps) {
  const [jsonText, setJsonText] = useState(() => JSON.stringify(theme, null, 2));
  const [jsonOpen, setJsonOpen] = useState(false);
  const [jsonStatus, setJsonStatus] = useState<string | null>(null);
  const [jsonError, setJsonError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const applyNext = (next: ThemeDefinition) => {
    onChange(next);
    setJsonText(JSON.stringify(next, null, 2));
  };

  const updateTokens = (patch: Partial<ThemeDefinition['tokens']>) => {
    applyNext({
      ...theme,
      tokens: {
        ...theme.tokens,
        ...patch,
      },
    });
  };

  const handleBackgroundFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) {
      return;
    }
    setJsonError(null);
    try {
      const dataUrl = await readImageAsCompressedDataUrl(file);
      updateTokens({ backgroundImage: dataUrl });
      setJsonStatus(`已应用自定义背景图：${file.name}`);
    } catch (err) {
      setJsonError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportJson = () => {
    setJsonError(null);
    setJsonStatus(null);
    try {
      const imported = parseThemeJson(jsonText);
      applyNext(imported);
      setJsonStatus(t('appearance.importSuccess'));
    } catch (err) {
      setJsonError(
        t('appearance.importError', {
          message: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  };

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(theme, null, 2));
      setJsonStatus(t('appearance.copied'));
      setJsonError(null);
    } catch {
      setJsonOpen(true);
    }
  };

  const handleReset = () => {
    applyNext(DEFAULT_THEME);
    setJsonError(null);
    setJsonStatus(t('appearance.resetDone'));
  };

  const bgBlur = theme.tokens.backgroundBlur ?? 1;
  const bgTint = Math.round((theme.tokens.backgroundTintOpacity ?? 0.12) * 100);
  const bgMode = theme.tokens.backgroundImage ?? '';

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal appearance-modal"
        onClick={(event) => event.stopPropagation()}
        role="dialog"
        aria-label={t('appearance.title')}
      >
        <div className="modal-header">
          <div className="panel-title">{t('appearance.title')}</div>
          <div className="modal-controls">
            <button type="button" className="btn-ghost" onClick={handleReset}>
              {t('appearance.reset')}
            </button>
            <button type="button" className="btn-soft" onClick={onClose}>
              {t('session.close')}
            </button>
          </div>
        </div>

        <div className="appearance-body">
          <div className="appearance-row">
            <span className="appearance-label">主题预设</span>
            <div className="segmented">
              {THEME_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  className={theme.id === preset.id ? 'active' : ''}
                  onClick={() => applyNext(preset)}
                >
                  {preset.name.split(' ')[0]}
                </button>
              ))}
            </div>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('appearance.accent')}</span>
            <div className="swatch-group">
              {ACCENT_SWATCHES.map((hex) => (
                <button
                  key={hex}
                  type="button"
                  className={`swatch-btn${theme.tokens.accent.toLowerCase() === hex ? ' active' : ''}`}
                  style={{ backgroundColor: hex }}
                  title={hex}
                  onClick={() => updateTokens({ accent: hex })}
                />
              ))}
              <input
                type="color"
                className="color-picker"
                value={theme.tokens.accent}
                onChange={(event) => updateTokens({ accent: event.target.value })}
                aria-label={t('appearance.accent')}
              />
            </div>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">
              {t('appearance.opacity', {
                value: Math.round(theme.tokens.panelOpacity * 100),
              })}
            </span>
            <input
              type="range"
              min={8}
              max={95}
              value={Math.round(theme.tokens.panelOpacity * 100)}
              onChange={(event) =>
                updateTokens({ panelOpacity: Number(event.target.value) / 100 })
              }
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">自定义背景图</span>
            <div className="modal-controls">
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                style={{ display: 'none' }}
                onChange={(event) => void handleBackgroundFile(event)}
              />
              <button
                type="button"
                className="btn-soft"
                onClick={() => fileInputRef.current?.click()}
              >
                选择本地图片
              </button>
              {bgMode !== 'auto-local' ? (
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => updateTokens({ backgroundImage: 'auto-local' })}
                >
                  恢复默认图
                </button>
              ) : null}
              {bgMode !== '' ? (
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => updateTokens({ backgroundImage: '' })}
                >
                  清除背景
                </button>
              ) : null}
            </div>
          </div>

          <div className="appearance-row">
            <span className="appearance-label">背景模糊度：{bgBlur}px</span>
            <input
              type="range"
              min={0}
              max={16}
              value={bgBlur}
              onChange={(event) => updateTokens({ backgroundBlur: Number(event.target.value) })}
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">浅蓝滤镜遮罩：{bgTint}%</span>
            <input
              type="range"
              min={0}
              max={60}
              value={bgTint}
              onChange={(event) =>
                updateTokens({ backgroundTintOpacity: Number(event.target.value) / 100 })
              }
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">
              {t('appearance.radius', { value: theme.tokens.radiusPanel })}
            </span>
            <input
              type="range"
              min={6}
              max={20}
              value={theme.tokens.radiusPanel}
              onChange={(event) => {
                const panel = Number(event.target.value);
                updateTokens({
                  radiusPanel: panel,
                  radiusControl: Math.max(5, Math.round(panel * 0.65)),
                });
              }}
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">
              {t('appearance.fontSize', { value: theme.tokens.fontSize })}
            </span>
            <input
              type="range"
              min={11}
              max={15}
              value={theme.tokens.fontSize}
              onChange={(event) => updateTokens({ fontSize: Number(event.target.value) })}
            />
          </div>

          <div className="appearance-row">
            <span className="appearance-label">{t('appearance.density')}</span>
            <div className="segmented">
              {(['compact', 'standard', 'comfortable'] as DensityMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  className={theme.tokens.density === mode ? 'active' : ''}
                  onClick={() => updateTokens({ density: mode })}
                >
                  {t(`appearance.density.${mode}`)}
                </button>
              ))}
            </div>
          </div>

          <div className="appearance-plugin-bar">
            <span className="appearance-hint">{t('appearance.pluginHint')}</span>
            <div className="modal-controls">
              <button type="button" className="btn-soft" onClick={() => void handleCopyJson()}>
                {t('appearance.exportJson')}
              </button>
              <button
                type="button"
                className="btn-soft"
                onClick={() => setJsonOpen((prev) => !prev)}
              >
                {t('appearance.toggleJson')}
              </button>
            </div>
          </div>

          {jsonOpen ? (
            <div className="theme-json-box">
              <textarea
                className="mono theme-json-input"
                rows={8}
                value={jsonText}
                onChange={(event) => setJsonText(event.target.value)}
              />
              <div className="theme-json-actions">
                <button type="button" className="btn-accent" onClick={handleImportJson}>
                  {t('appearance.applyJson')}
                </button>
              </div>
            </div>
          ) : null}

          {jsonStatus ? <div className="appearance-status ok">{jsonStatus}</div> : null}
          {jsonError ? <div className="appearance-status err">{jsonError}</div> : null}
        </div>
      </div>
    </div>
  );
}
