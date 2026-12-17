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

  const handleRecoverDeleted = async () => {
    setRecovering(true);
    setError(null);
    try {
      const report = await api.recoverDeletedReport(sourceId, 512, 300);
      setRecoveryReport(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRecovering(false);
    }
  };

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
        style={{ width: 'min(920px, 92vw)', maxHeight: '86vh', display: 'flex', flexDirection: 'column', gap: 12 }}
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
          <button type="submit" className="primary-action">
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
            className="primary-action"
            style={{ marginLeft: 'auto' }}
            disabled={recovering}
            onClick={() => void handleRecoverDeleted()}
          >
            {recovering ? '正在扫描未分配/Freelist…' : '扫描删除/未分配残留记录'}
          </button>
        </div>

        {recoveryReport !== null ? (
          <div style={{ maxHeight: 210, overflow: 'auto', border: '1px solid var(--border-subtle, #cddbe0)', borderRadius: 8, padding: 8 }}>
            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
              删除/未分配区扫描结果：{recoveryReport.fragments.length} 条可读残留片段
            </div>
            <div className="mono" style={{ fontSize: 11, opacity: 0.85, marginBottom: 6 }}>
              页覆盖：{recoveryReport.pages_scanned}/{recoveryReport.total_pages}
              {recoveryReport.truncated_pages ? ' [页预算截断]' : ''}
              {' · '}Freelist：{recoveryReport.freelist_trunks_scanned} trunk / {recoveryReport.freelist_leaves_scanned} leaf
              {' · '}WAL：{recoveryReport.wal_frames_scanned}/{recoveryReport.wal_frames_total} 帧（旧帧 {recoveryReport.wal_old_frames_scanned}）
              {recoveryReport.wal_truncated ? ' [WAL 截断]' : ''}
              {recoveryReport.truncated_results ? ' · [结果数已达上限截断]' : ''}
            </div>
            {recoveryReport.fragments.length === 0 ? (
              <div style={{ fontSize: 12, opacity: 0.75 }}>未在扫描预算内的未分配/Freeblock/Freelist/历史 WAL 区域发现可读残留文本。</div>
            ) : (
              recoveryReport.fragments.slice(0, 100).map((f, idx) => (
                <div
                  key={`${f.file_offset}-${idx}`}
                  style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12, marginBottom: 4 }}
                >
                  <span className="mono">P#{f.page_number}</span>
                  <span className="mono">0x{f.file_offset.toString(16)}</span>
                  <span className="mono" style={{ opacity: 0.8 }}>[{f.region_kind}]</span>
                  <span className="mono" style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={f.text_preview}>
                    {f.text_preview}
                  </span>
                  <button
                    type="button"
                    className="btn-soft"
                    onClick={() => {
                      const jumpTarget: RawTarget =
                        f.region_kind === 'WalOldFrame'
                          ? { SourceWal: sourceId }
                          : { SourceMain: sourceId };
                      onJumpToHex(jumpTarget, f.file_offset);
                      onClose();
                    }}
                  >
                    Hex
                  </button>
                </div>
              ))
            )}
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
