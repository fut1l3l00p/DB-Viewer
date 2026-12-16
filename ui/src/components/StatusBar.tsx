import { t } from '../i18n';
import type { HashState, SourceInfo } from '../types';

interface StatusBarProps {
  source: SourceInfo | null;
}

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

export function StatusBar({ source }: StatusBarProps) {
  if (!source) {
    return (
      <footer className="status-bar">
        <span className="status-item">{t('status.noSource')}</span>
        <span className="status-spacer" />
        <span className="status-badge mono">{t('status.timezone')}</span>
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
    <footer className="status-bar">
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
      <span className="status-badge mono">{t('status.timezone')}</span>
      <span className="status-badge readonly">{t('status.readonly')}</span>
    </footer>
  );
}
