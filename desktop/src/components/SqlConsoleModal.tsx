import { useState, type FormEvent } from 'react';

import { api } from '../api';
import type { CellValue, SqlQueryResult } from '../types';

interface SqlConsoleModalProps {
  sourceId: string;
  sourceName: string;
  onClose: () => void;
}

function formatCell(cell: CellValue): string {
  switch (cell.kind) {
    case 'Null':
      return 'NULL';
    case 'Int':
    case 'Float':
      return String(cell.value);
    case 'Text':
      return cell.value;
    case 'BlobRef':
      return `BLOB(${cell.value.len} B) ${cell.value.preview_hex.slice(0, 24)}`;
  }
}

export function SqlConsoleModal({ sourceId, sourceName, onClose }: SqlConsoleModalProps) {
  const [sql, setSql] = useState(
    "SELECT name, type, rootpage FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
  );
  const [limit, setLimit] = useState(500);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SqlQueryResult | null>(null);

  const runQuery = async (event?: FormEvent) => {
    event?.preventDefault();
    if (!sql.trim()) {
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const res = await api.executeSql(sourceId, sql, limit);
      setResult(res);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal glass-panel"
        style={{ width: 'min(960px, 92vw)', maxHeight: '86vh', display: 'flex', flexDirection: 'column', gap: 12 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div>
            <strong>只读 SQL 控制台</strong>
            <span style={{ marginLeft: 10, fontSize: 12, opacity: 0.75 }}>{sourceName}</span>
          </div>
          <button type="button" className="btn-soft" onClick={onClose}>
            关闭
          </button>
        </div>

        <form onSubmit={(e) => void runQuery(e)} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <textarea
            className="mono"
            rows={4}
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                e.preventDefault();
                void runQuery();
              }
            }}
            placeholder="输入只读 SELECT 查询（Ctrl+Enter 执行，任何写操作会被只读 Authorizer 拦截）"
            style={{
              width: '100%',
              padding: 10,
              borderRadius: 8,
              border: '1px solid var(--border-subtle, #cddbe0)',
              background: 'var(--bg-surface, #fff)',
              color: 'inherit',
              fontSize: 13,
              resize: 'vertical',
            }}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <button type="submit" className="primary-action" disabled={running}>
              {running ? '执行中…' : '执行只读 SQL (Ctrl+Enter)'}
            </button>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
              <span>最大行数</span>
              <input
                type="number"
                min={1}
                max={50000}
                value={limit}
                onChange={(e) => setLimit(Number(e.target.value) || 500)}
                style={{ width: 84, padding: '4px 6px', borderRadius: 6 }}
              />
            </label>
            <button
              type="button"
              className="btn-soft"
              onClick={() =>
                setSql("SELECT name, type, rootpage, sql FROM sqlite_master ORDER BY type, name")
              }
            >
              查看 Schema
            </button>
            {result ? (
              <span style={{ marginLeft: 'auto', fontSize: 12, opacity: 0.8 }}>
                返回 {result.rows.length} 行{result.truncated ? '（已截断）' : ''} · {result.elapsed_ms} ms
              </span>
            ) : null}
          </div>
        </form>

        {error ? (
          <div className="banner error-banner" style={{ margin: 0 }}>
            <span>{error}</span>
          </div>
        ) : null}

        {result ? (
          <div style={{ overflow: 'auto', flex: 1, border: '1px solid var(--border-subtle, #cddbe0)', borderRadius: 8 }}>
            <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  {result.columns.map((col, idx) => (
                    <th key={`${col}-${idx}`} style={{ textAlign: 'left', padding: '6px 10px' }}>
                      {col}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {result.rows.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {row.values.map((cell, cIdx) => (
                      <td
                        key={cIdx}
                        className="mono"
                        style={{
                          padding: '5px 10px',
                          maxWidth: 320,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                        title={formatCell(cell)}
                      >
                        {formatCell(cell)}
                      </td>
                    ))}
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
