import { useState } from 'react';

import { t } from '../i18n';
import {
  ACCENT_SWATCHES,
  DEFAULT_THEME,
  parseThemeJson,
  type DensityMode,
  type ThemeDefinition,
} from '../theme';

interface AppearanceModalProps {
  theme: ThemeDefinition;
  onChange: (next: ThemeDefinition) => void;
  onClose: () => void;
}

export function AppearanceModal({ theme, onChange, onClose }: AppearanceModalProps) {
  const [jsonText, setJsonText] = useState(() => JSON.stringify(theme, null, 2));
  const [jsonOpen, setJsonOpen] = useState(false);
  const [jsonStatus, setJsonStatus] = useState<string | null>(null);
  const [jsonError, setJsonError] = useState<string | null>(null);

  const updateTokens = (patch: Partial<ThemeDefinition['tokens']>) => {
    const next: ThemeDefinition = {
      ...theme,
      tokens: {
        ...theme.tokens,
        ...patch,
      },
    };
    onChange(next);
    setJsonText(JSON.stringify(next, null, 2));
  };

  const handleImportJson = () => {
    setJsonError(null);
    setJsonStatus(null);
    try {
      const imported = parseThemeJson(jsonText);
      onChange(imported);
      setJsonText(JSON.stringify(imported, null, 2));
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
    onChange(DEFAULT_THEME);
    setJsonText(JSON.stringify(DEFAULT_THEME, null, 2));
    setJsonError(null);
    setJsonStatus(t('appearance.resetDone'));
  };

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
              min={40}
              max={96}
              value={Math.round(theme.tokens.panelOpacity * 100)}
              onChange={(event) =>
                updateTokens({ panelOpacity: Number(event.target.value) / 100 })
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
