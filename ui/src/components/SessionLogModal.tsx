import { t } from '../i18n';
import type { SessionEvent } from '../types';

interface SessionLogModalProps {
  events: SessionEvent[];
  loading: boolean;
  activeSourceId: string | null;
  scope: 'current' | 'all';
  onScopeChange: (scope: 'current' | 'all') => void;
  onClose: () => void;
}

export function SessionLogModal({
  events,
  loading,
  activeSourceId,
  scope,
  onScopeChange,
  onClose,
}: SessionLogModalProps) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(event) => event.stopPropagation()}>
        <div className="modal-header">
          <span className="panel-title">{t('session.title')}</span>
          <div className="modal-controls">
            {activeSourceId !== null ? (
              <>
                <button
                  type="button"
                  className={scope === 'current' ? 'active' : ''}
                  onClick={() => onScopeChange('current')}
                >
                  {t('session.currentSource')}
                </button>
                <button
                  type="button"
                  className={scope === 'all' ? 'active' : ''}
                  onClick={() => onScopeChange('all')}
                >
                  {t('session.allSources')}
                </button>
              </>
            ) : null}
            <button type="button" onClick={onClose}>
              {t('session.close')}
            </button>
          </div>
        </div>
        <div className="modal-body">
          {loading ? (
            <div className="empty-state">{t('table.loading')}</div>
          ) : events.length === 0 ? (
            <div className="empty-state">{t('session.empty')}</div>
          ) : (
            <table className="data-table session-table">
              <thead>
                <tr>
                  <th>{t('session.time')}</th>
                  <th>{t('session.source')}</th>
                  <th>{t('session.kind')}</th>
                  <th>{t('session.meta')}</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event, index) => (
                  <tr key={`${event.ts_utc}-${event.kind}-${index}`}>
                    <td className="mono">{event.ts_utc}</td>
                    <td className="mono">{event.source_id ?? t('common.none')}</td>
                    <td className="mono">{event.kind}</td>
                    <td className="mono">
                      {Object.entries(event.meta)
                        .map(([key, value]) => `${key}=${value}`)
                        .join('; ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
