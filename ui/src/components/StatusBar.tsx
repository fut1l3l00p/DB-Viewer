import { t } from '../i18n';
import type { HashState, SourceInfo } from '../types';

interface StatusBarProps {
  source: SourceInfo | null;
  tzOffsetSecs: number;
  onTzOffsetChange: (offsetSecs: number) => void;
  typeMismatchCount: number;
}

const TIMEZONE_OPTIONS: { value: number; key: string }[] = [
  { value: 28800, key: 'status.tz.utc8' },
  { value: 0, key: 'status.tz.utc' },
  { value: 32400, key: 'status.tz.utc9' },
  { value: -18000, key: 'status.tz.utc5' },
];

function hashLabel(state: HashState): string {
  if (state === 'Pending') {
    return t('status.hashPending');
  }
  if ('Computing' in state) {
    return t('status.hashComputing', {
      progress: Math.round(state.Computing.progress * 100),
    });
  }
  if ('Ready' in state) {
    return t('status.hashReady');
  }
  return `${t('status.hashFailed')}: ${state.Failed.error}`;
}

export function StatusBar({
  source,
  tzOffsetSecs,
  onTzOffsetChange,
  typeMismatchCount,
}: StatusBarProps) {
  const timezoneSelect = (
    <label className="status-tz-label">
      <span className="status-label">{t('status.timezoneLabel')}</span>
      <select
        className="status-tz-select mono"
        value={String(tzOffsetSecs)}
        onChange={(event) => onTzOffsetChange(Number.parseInt(event.target.value, 10))}
        aria-label={t('status.timezoneLabel')}
      >
        {TIMEZONE_OPTIONS.map((option) => (
          <option key={option.value} value={String(option.value)}>
            {t(option.key)}
          </option>
        ))}
      </select>
    </label>
  );

  const mismatchBadge =
    typeMismatchCount > 0 ? (
      <span className="status-badge warn" title={t('status.typeMismatchTitle')}>
        {t('status.typeMismatch', { count: typeMismatchCount })}
      </span>
    ) : null;

  if (!source) {
    return (
      <footer className="status-bar glass-panel">
        <span className="status-item">{t('status.noSource')}</span>
        <span className="status-spacer" />
        {mismatchBadge}
        {timezoneSelect}
        <span className="status-badge readonly">{t('status.readonly')}</span>
      </footer>
    );
  }

  const sha =
    source.sha256 ??
    (typeof source.hash_state === 'object' && 'Ready' in source.hash_state
      ? source.hash_state.Ready.sha256
      : null);

  return (
    <footer className="status-bar glass-panel">
      <span className="status-item status-path" title={source.path}>
        <span className="status-label">{t('status.path')}:</span>{' '}
        <span className="mono">{source.path}</span>
      </span>
      <span className="status-item">
        <span className="status-label">{t('status.format')}:</span>{' '}
        <span className="mono">{source.format}</span>
      </span>
      <span className="status-item">
        <span className="status-label">{t('status.size')}:</span>{' '}
        <span className="mono">{source.size_bytes.toLocaleString()} B</span>
      </span>
      <span className="status-item" title={sha ?? undefined}>
        <span className="status-label">{t('status.sha256')}:</span>{' '}
        <span className="mono">
          {sha ? `${sha.slice(0, 16)}…` : hashLabel(source.hash_state)}
        </span>
      </span>
      <span className="status-item">
        <span className="status-label">{t('status.viewMode')}:</span>{' '}
        {t(`status.view.${source.view_mode}`)}
      </span>
      <span className="status-spacer" />
      {mismatchBadge}
      {timezoneSelect}
      <span className="status-badge readonly">{t('status.readonly')}</span>
    </footer>
  );
}
