import { useEffect, useState } from 'react';

import { api } from '../api';

interface PluginManifestDto {
  id: string;
  name: string;
  version: string;
  kind: string;
  license: string;
  description_zh: string;
}

interface TimelineEventDto {
  timestamp?: string;
  source?: string;
  category?: string;
  peer?: string;
  summary?: string;
  meta?: string;
}

interface PluginModalProps {
  activePath: string | null;
  onClose: () => void;
}

export function PluginModal({ activePath, onClose }: PluginModalProps) {
  const [plugins, setPlugins] = useState<PluginManifestDto[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [useParentDir, setUseParentDir] = useState<boolean>(false);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [events, setEvents] = useState<TimelineEventDto[] | null>(null);
  const [metaNotice, setMetaNotice] = useState<string | null>(null);

  useEffect(() => {
    api
      .listPlugins()
      .then((list) => {
        setPlugins(list);
        if (list.length > 0) {
          setSelectedId(list[0].id);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  const handleRun = async () => {
    if (!selectedId || !activePath) {
      return;
    }
    setRunning(true);
    setError(null);
    setMetaNotice(null);
    let targetPath = activePath;
    if (useParentDir) {
      const idx = Math.max(activePath.lastIndexOf('\\'), activePath.lastIndexOf('/'));
      if (idx > 0) {
        targetPath = activePath.slice(0, idx);
      }
    }
    const selectedPlugin = plugins.find((p) => p.id === selectedId);
    const rpcMethod =
      selectedPlugin?.kind === 'format'
        ? 'format.read_rows'
        : selectedPlugin?.kind === 'key_helper'
          ? 'plugin.info'
          : 'timeline.extract';
    try {
      const res = await api.callPlugin(selectedId, rpcMethod, {
        path: targetPath,
        limit: 1000,
      });
      if (Array.isArray(res.events)) {
        setEvents(res.events as TimelineEventDto[]);
      } else if (Array.isArray(res.rows)) {
        setEvents(
          (res.rows as Array<Record<string, unknown>>).map((row, idx) => ({
            timestamp: '',
            source: String(row.source_file ?? targetPath),
            category: String(row.container ?? selectedPlugin?.kind ?? 'format'),
            peer: String(row.key ?? idx + 1),
            summary: JSON.stringify(row.values ?? row).slice(0, 260),
            meta: String(row.format ?? ''),
          })),
        );
      } else {
        setEvents([]);
        setMetaNotice(
          selectedPlugin?.kind === 'key_helper'
            ? `密钥辅助插件（敏感输出，请通过 CLI 传参推导）: ${JSON.stringify(res)}`
            : `插件返回: ${JSON.stringify(res).slice(0, 300)}`,
        );
      }
      if (typeof res.message === 'string') {
        setMetaNotice(res.message);
      }
    } catch (err) {
      setEvents(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const selected = plugins.find((p) => p.id === selectedId) ?? null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal glass-panel"
        style={{ width: 'min(980px, 94vw)', maxHeight: '86vh', display: 'flex', flexDirection: 'column', gap: 12 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <strong>插件与时间线扩展（独立进程 JSON-RPC）</strong>
          <button type="button" className="btn-soft" onClick={onClose}>
            关闭
          </button>
        </div>

        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            style={{ padding: '6px 8px', borderRadius: 6, minWidth: 260 }}
          >
            {plugins.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.version} · {p.license})
              </option>
            ))}
          </select>
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              checked={useParentDir}
              onChange={(e) => setUseParentDir(e.target.checked)}
            />
            <span>扫描当前文件所在同软件目录（多库关联）</span>
          </label>
          <button
            type="button"
            className="primary-action"
            disabled={!selectedId || !activePath || running}
            onClick={() => void handleRun()}
          >
            {running ? '插件运行中…' : '运行插件'}
          </button>
        </div>

        {selected ? (
          <div style={{ fontSize: 12, opacity: 0.85 }}>{selected.description_zh}</div>
        ) : null}

        {error ? (
          <div className="banner error-banner" style={{ margin: 0 }}>
            <span>{error}</span>
          </div>
        ) : null}
        {metaNotice ? (
          <div className="banner notice-banner" style={{ margin: 0 }}>
            <span>{metaNotice}</span>
          </div>
        ) : null}

        {events !== null ? (
          <div style={{ overflow: 'auto', flex: 1, border: '1px solid var(--border-subtle, #cddbe0)', borderRadius: 8 }}>
            <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>时间 (UTC+8)</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>类别</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>对象/偏移</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>内容摘要</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>来源</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ padding: '5px 8px', whiteSpace: 'nowrap' }}>{ev.timestamp || '-'}</td>
                    <td style={{ padding: '5px 8px', whiteSpace: 'nowrap' }}>{ev.category || '-'}</td>
                    <td className="mono" style={{ padding: '5px 8px', maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ev.peer}>{ev.peer || '-'}</td>
                    <td style={{ padding: '5px 8px', maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ev.summary}>{ev.summary || '-'}</td>
                    <td className="mono" style={{ padding: '5px 8px', whiteSpace: 'nowrap' }}>{ev.source || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </div>
    </div>
  );
}
