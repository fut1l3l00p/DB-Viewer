import { useEffect, useState, type FormEvent } from 'react';

import { api } from '../api';
import type { LocateResult, PageSummary, RawTarget, RecoveryReport } from '../types';

interface PageExplorerModalProps {
  sourceId: string;
  sourceName: string;
  initialOffset?: number | null;
  onJumpToHex: (target: RawTarget, offset: number) => void;
  onClose: () => void;
}

export function PageExplorerModal({
  sourceId,
  sourceName,
  initialOffset = null,
  onJumpToHex,
  onClose,
}: PageExplorerModalProps) {
  const [startPage, setStartPage] = useState(1);
  const [pages, setPages] = useState<PageSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [offsetInput, setOffsetInput] = useState(
    initialOffset !== null ? `0x${initialOffset.toString(16)}` : '0x0',
  );
  const [locateResult, setLocateResult] = useState<LocateResult | null>(null);
  const [locateError, setLocateError] = useState<string | null>(null);
  const [recoveryReport, setRecoveryReport] = useState<RecoveryReport | null>(null);
  const [recovering, setRecovering] = useState(false);
  const [recoveryQuery, setRecoveryQuery] = useState('');
  const [regionFilter, setRegionFilter] = useState<'all' | 'wal' | 'deleted'>('all');
  const [recoveryTab, setRecoveryTab] = useState<'records' | 'fragments'>('records');

  const handleRecoverDeleted = async (
    maxPages = 4096,
    maxResults = 2000,
    serverQuery: string | null = recoveryQuery.trim() || null,
  ) => {
    setRecovering(true);
    setError(null);
    try {
      const report = await api.recoverDeletedReport(sourceId, maxPages, maxResults, serverQuery);
      setRecoveryReport(report);
      if ((report.records?.length ?? 0) > 0) {
        setRecoveryTab('records');
      } else {
        setRecoveryTab('fragments');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRecovering(false);
    }
  };

  const filteredRecords = (recoveryReport?.records ?? []).filter((rec) => {
    const q = recoveryQuery.trim().toLowerCase();
    if (!q) {
      return true;
    }
    return (
      (rec.table_name ?? '').toLowerCase().includes(q) ||
      String(rec.rowid).includes(q) ||
      `p#${rec.page_number}`.includes(q) ||
      rec.fields.some(
        (f) => f.name.toLowerCase().includes(q) || f.value.toLowerCase().includes(q),
      )
    );
  });

  const filteredFragments = (recoveryReport?.fragments ?? []).filter((f) => {
    if (regionFilter === 'wal' && f.region_kind !== 'WalOldFrame') {
      return false;
    }
    if (regionFilter === 'deleted' && f.region_kind === 'WalOldFrame') {
      return false;
    }
    const q = recoveryQuery.trim().toLowerCase();
    if (!q) {
      return true;
    }
    return (
      f.text_preview.toLowerCase().includes(q) ||
      (f.table_name ?? '').toLowerCase().includes(q) ||
      f.region_kind.toLowerCase().includes(q) ||
      `p#${f.page_number}`.includes(q) ||
      `0x${f.file_offset.toString(16)}`.includes(q)
    );
  });

  useEffect(() => {
    if (initialOffset === null || initialOffset < 0) {
      return;
    }
    let cancelled = false;
    setOffsetInput(`0x${initialOffset.toString(16)}`);
    setLocateError(null);
    api
      .locateOffset(sourceId, initialOffset)
      .then((res) => {
        if (!cancelled) {
          setLocateResult(res);
          setStartPage(Math.max(1, res.page));
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setLocateResult(null);
          setLocateError(err instanceof Error ? err.message : String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [sourceId, initialOffset]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .listPages(sourceId, startPage, 50)
      .then((list) => {
        if (!cancelled) {
          setPages(list);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [sourceId, startPage]);

  const handleLocate = async (event: FormEvent) => {
    event.preventDefault();
    setLocateError(null);
    const trimmed = offsetInput.trim();
    const parsed = trimmed.toLowerCase().startsWith('0x')
      ? Number.parseInt(trimmed.slice(2), 16)
      : Number.parseInt(trimmed, 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      setLocateError('请输入有效的十进制或十六进制（0x...）字节偏移');
      return;
    }
    try {
      const res = await api.locateOffset(sourceId, parsed);
      setLocateResult(res);
    } catch (err) {
      setLocateResult(null);
      setLocateError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal glass-panel"
        style={{
          width: 'min(960px, 94vw)',
          maxHeight: '88vh',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
          background: 'rgba(242, 250, 255, 0.93)',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div>
            <strong>SQLite 页结构与偏移反查</strong>
            <span style={{ marginLeft: 10, fontSize: 12, opacity: 0.75 }}>{sourceName}</span>
          </div>
          <button type="button" className="btn-soft" onClick={onClose}>
            关闭
          </button>
        </div>

        <form onSubmit={(e) => void handleLocate(e)} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12 }}>字节偏移反查：</span>
          <input
            type="text"
            className="mono"
            value={offsetInput}
            onChange={(e) => setOffsetInput(e.target.value)}
            placeholder="例如 0x1000 或 4096"
            style={{ width: 180, padding: '5px 8px', borderRadius: 6 }}
          />
          <button type="submit" className="btn-accent" style={{ flexShrink: 0 }}>
            定位所属页/表
          </button>
          {locateResult ? (
            <button
              type="button"
              className="btn-soft"
              onClick={() => {
                onJumpToHex({ SourceMain: sourceId }, locateResult.offset);
                onClose();
              }}
            >
              在 Hex 中查看 (0x{locateResult.offset.toString(16)})
            </button>
          ) : null}
        </form>

        {locateError ? (
          <div className="banner error-banner" style={{ margin: 0 }}>
            <span>{locateError}</span>
          </div>
        ) : null}
        {locateResult ? (
          <div className="banner notice-banner" style={{ margin: 0 }}>
            <span>{locateResult.description ?? `第 ${locateResult.page} 页 (${locateResult.kind})`}</span>
          </div>
        ) : null}

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            type="button"
            className="btn-soft"
            disabled={startPage <= 1}
            onClick={() => setStartPage((p) => Math.max(1, p - 50))}
          >
            上一批 50 页
          </button>
          <span style={{ fontSize: 12 }}>起始页：{startPage}</span>
          <button
            type="button"
            className="btn-soft"
            disabled={pages.length < 50}
            onClick={() => setStartPage((p) => p + 50)}
          >
            下一批 50 页
          </button>
          <button
            type="button"
            className="btn-accent"
            style={{ marginLeft: 'auto', flexShrink: 0 }}
            disabled={recovering}
            onClick={() => void handleRecoverDeleted(4096, 2000)}
          >
            {recovering ? '正在扫描未分配/Freelist/WAL…' : '扫描删除/未分配残留记录'}
          </button>
          {recoveryReport &&
          (recoveryReport.truncated_pages ||
            recoveryReport.wal_truncated ||
            recoveryReport.truncated_results) ? (
            <button
              type="button"
              className="btn-soft"
              style={{ flexShrink: 0 }}
              disabled={recovering}
              onClick={() => void handleRecoverDeleted(20000, 5000)}
              title="提高页预算与结果上限做全库深度扫描"
            >
              深度全量扫描
            </button>
          ) : null}
        </div>

        {recoveryReport !== null ? (
          <div
            style={{
              maxHeight: 340,
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              border: '1px solid var(--hairline-strong)',
              borderRadius: 8,
              padding: 10,
              background: 'rgba(255, 255, 255, 0.78)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div className="segmented" style={{ flexShrink: 0 }}>
                <button
                  type="button"
                  className={recoveryTab === 'records' ? 'active' : ''}
                  onClick={() => setRecoveryTab('records')}
                >
                  结构化旧帧记录 ({filteredRecords.length})
                </button>
                <button
                  type="button"
                  className={recoveryTab === 'fragments' ? 'active' : ''}
                  onClick={() => setRecoveryTab('fragments')}
                >
                  原始文本片段 ({filteredFragments.length})
                </button>
              </div>
              <input
                type="text"
                className="mono"
                value={recoveryQuery}
                onChange={(e) => setRecoveryQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void handleRecoverDeleted(4096, 2000, recoveryQuery.trim() || null);
                  }
                }}
                placeholder="输入关键字（如 IMG_0001 / 318970 / 5C28BFF1）按回车做服务端全量检索"
                style={{ flex: 1, minWidth: 220, padding: '4px 9px', borderRadius: 6 }}
              />
              <button
                type="button"
                className="btn-accent"
                style={{ flexShrink: 0 }}
                disabled={recovering}
                onClick={() => void handleRecoverDeleted(4096, 2000, recoveryQuery.trim() || null)}
                title="在 Rust 后端全量扫描所有页与 WAL 旧帧并按关键字过滤，不受截断影响"
              >
                {recovering ? '检索中…' : '服务端全量检索'}
              </button>
              {recoveryTab === 'fragments' ? (
                <div className="segmented" style={{ flexShrink: 0 }}>
                  <button
                    type="button"
                    className={regionFilter === 'all' ? 'active' : ''}
                    onClick={() => setRegionFilter('all')}
                  >
                    全部
                  </button>
                  <button
                    type="button"
                    className={regionFilter === 'wal' ? 'active' : ''}
                    onClick={() => setRegionFilter('wal')}
                  >
                    WAL 旧帧
                  </button>
                  <button
                    type="button"
                    className={regionFilter === 'deleted' ? 'active' : ''}
                    onClick={() => setRegionFilter('deleted')}
                  >
                    主库删除残留
                  </button>
                </div>
              ) : null}
              {recoveryQuery ? (
                <button
                  type="button"
                  className="btn-soft"
                  onClick={() => {
                    setRecoveryQuery('');
                    void handleRecoverDeleted(4096, 2000, null);
                  }}
                >
                  清除
                </button>
              ) : null}
            </div>
            <div className="mono" style={{ fontSize: 11, opacity: 0.82 }}>
              页覆盖：{recoveryReport.pages_scanned}/{recoveryReport.total_pages}
              {recoveryReport.truncated_pages ? ' [页预算截断]' : ''}
              {' · '}Freelist：{recoveryReport.freelist_trunks_scanned} trunk / {recoveryReport.freelist_leaves_scanned} leaf
              {' · '}WAL：{recoveryReport.wal_frames_scanned}/{recoveryReport.wal_frames_total} 帧（旧帧 {recoveryReport.wal_old_frames_scanned}）
              {recoveryReport.wal_truncated ? ' [WAL 截断]' : ''}
              {recoveryReport.truncated_results ? ' · [结果数已达上限，请输入关键字点击「服务端全量检索」突破截断]' : ''}
            </div>
            <div style={{ overflow: 'auto', flex: 1, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {recoveryTab === 'records' ? (
                filteredRecords.length === 0 ? (
                  <div style={{ fontSize: 12, opacity: 0.75, padding: '6px 2px' }}>
                    {recoveryQuery
                      ? `未找到匹配 "${recoveryQuery}" 的结构化旧帧记录（可点击「服务端全量检索」扫全库）。`
                      : '未在历史 WAL 叶表页中解析到结构化记录。'}
                  </div>
                ) : (
                  filteredRecords.slice(0, 200).map((rec, idx) => (
                    <div
                      key={`${rec.page_number}-${rec.wal_frame_index ?? 0}-${rec.rowid}-${idx}`}
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 4,
                        fontSize: 12,
                        padding: '6px 8px',
                        borderRadius: 6,
                        borderLeft: '3px solid #d97706',
                        background: 'rgba(245, 158, 11, 0.08)',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <strong className="mono" style={{ color: 'var(--accent)' }}>
                          {rec.table_name ?? `未知表(P#${rec.page_number})`}
                        </strong>
                        <span className="mono">rowid={rec.rowid}</span>
                        {rec.wal_frame_index ? (
                          <span
                            className="mono"
                            style={{
                              fontSize: 11,
                              padding: '1px 5px',
                              borderRadius: 4,
                              color: 'var(--status-warn)',
                              background: 'var(--status-warn-bg)',
                            }}
                          >
                            WAL帧#{rec.wal_frame_index}
                          </span>
                        ) : null}
                        <span className="mono" style={{ fontSize: 11, opacity: 0.75 }}>
                          P#{rec.page_number} · 0x{rec.file_offset.toString(16)}
                        </span>
                        <button
                          type="button"
                          className="btn-soft"
                          style={{ marginLeft: 'auto', flexShrink: 0, padding: '2px 7px', fontSize: 11 }}
                          onClick={() => {
                            const jumpTarget: RawTarget =
                              rec.region_kind === 'WalOldFrame'
                                ? { SourceWal: sourceId }
                                : { SourceMain: sourceId };
                            onJumpToHex(jumpTarget, rec.file_offset);
                            onClose();
                          }}
                        >
                          Hex
                        </button>
                      </div>
                      <div
                        className="mono"
                        style={{
                          display: 'flex',
                          flexWrap: 'wrap',
                          gap: '4px 10px',
                          fontSize: 11,
                          lineHeight: 1.4,
                        }}
                      >
                        {rec.fields
                          .filter((f) => f.value !== 'NULL')
                          .map((f, fIdx) => (
                            <span
                              key={`${f.name}-${fIdx}`}
                              style={{
                                background: 'rgba(255, 255, 255, 0.72)',
                                padding: '1px 6px',
                                borderRadius: 4,
                                wordBreak: 'break-all',
                              }}
                            >
                              <span style={{ color: 'var(--text-muted)' }}>{f.name}=</span>
                              <strong>{f.value}</strong>
                            </span>
                          ))}
                      </div>
                    </div>
                  ))
                )
              ) : filteredFragments.length === 0 ? (
                <div style={{ fontSize: 12, opacity: 0.75, padding: '6px 2px' }}>
                  {recoveryReport.fragments.length === 0
                    ? '未在扫描预算内的未分配/Freeblock/Freelist/历史 WAL 区域发现可读残留文本。'
                    : `没有匹配 "${recoveryQuery}" 的残留片段（可点击「服务端全量检索」扫全库）。`}
                </div>
              ) : (
                filteredFragments.slice(0, 300).map((f, idx) => {
                  const isWal = f.region_kind === 'WalOldFrame';
                  return (
                    <div
                      key={`${f.file_offset}-${idx}`}
                      style={{
                        display: 'flex',
                        gap: 8,
                        alignItems: 'center',
                        fontSize: 12,
                        padding: '3px 6px',
                        borderRadius: 6,
                        borderLeft: `3px solid ${isWal ? '#d97706' : '#dc2626'}`,
                        background: isWal ? 'rgba(245, 158, 11, 0.10)' : 'rgba(239, 68, 68, 0.08)',
                      }}
                    >
                      <span className="mono">P#{f.page_number}</span>
                      {f.wal_frame_index ? (
                        <span className="mono" style={{ fontSize: 11, opacity: 0.8 }}>
                          F#{f.wal_frame_index}
                        </span>
                      ) : null}
                      {f.table_name ? (
                        <span className="mono" style={{ fontSize: 11, color: 'var(--accent)' }}>
                          {f.table_name}
                        </span>
                      ) : null}
                      <span className="mono">0x{f.file_offset.toString(16)}</span>
                      <span
                        className="mono"
                        style={{
                          fontSize: 11,
                          padding: '1px 5px',
                          borderRadius: 4,
                          color: isWal ? 'var(--status-warn)' : 'var(--status-danger)',
                          background: isWal ? 'var(--status-warn-bg)' : 'var(--status-danger-bg)',
                          flexShrink: 0,
                        }}
                      >
                        {isWal ? 'WAL旧帧' : f.region_kind}
                      </span>
                      <span
                        className="mono"
                        style={{
                          flex: 1,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                        title={f.text_preview}
                      >
                        {f.text_preview}
                      </span>
                      <button
                        type="button"
                        className="btn-soft"
                        style={{ flexShrink: 0 }}
                        onClick={() => {
                          const jumpTarget: RawTarget = isWal
                            ? { SourceWal: sourceId }
                            : { SourceMain: sourceId };
                          onJumpToHex(jumpTarget, f.file_offset);
                          onClose();
                        }}
                      >
                        Hex
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        ) : null}

        {error ? (
          <div className="banner error-banner" style={{ margin: 0 }}>
            <span>{error}</span>
          </div>
        ) : null}

        <div style={{ overflow: 'auto', flex: 1, border: '1px solid var(--border-subtle, #cddbe0)', borderRadius: 8 }}>
          {loading ? (
            <div className="empty-state">正在读取页头信息…</div>
          ) : (
            <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>页号</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>文件偏移</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>页类型</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>Cell 数</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>空闲/未分配字节</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>备注</th>
                  <th style={{ textAlign: 'left', padding: '6px 10px' }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {pages.map((p) => (
                  <tr key={p.page_number}>
                    <td className="mono" style={{ padding: '5px 10px' }}>#{p.page_number}</td>
                    <td className="mono" style={{ padding: '5px 10px' }}>0x{p.offset.toString(16).padStart(8, '0')}</td>
                    <td className="mono" style={{ padding: '5px 10px' }}>{p.page_kind}</td>
                    <td className="mono" style={{ padding: '5px 10px' }}>{p.cell_count ?? '-'}</td>
                    <td className="mono" style={{ padding: '5px 10px' }}>{p.freebytes ?? '-'}</td>
                    <td style={{ padding: '5px 10px', fontSize: 12 }}>{p.label ?? ''}</td>
                    <td style={{ padding: '5px 10px' }}>
                      <button
                        type="button"
                        className="btn-soft"
                        onClick={() => {
                          onJumpToHex({ SourceMain: sourceId }, p.offset);
                          onClose();
                        }}
                      >
                        跳至 Hex
                      </button>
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
