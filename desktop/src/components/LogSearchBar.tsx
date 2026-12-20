import { useState, type FormEvent } from 'react';

import { api } from '../api';
import type { LogSearchMatch, LogSearchResult, RawTarget } from '../types';

interface LogSearchBarProps {
  sourceId: string;
  sourceName: string;
  onJumpToHex?: (target: RawTarget, offset: number) => void;
  onNotice?: (message: string) => void;
}

function formatOffset(offset: number): string {
  return `0x${Math.max(0, Math.trunc(offset)).toString(16).padStart(8, '0')}`;
}

export function LogSearchBar({
  sourceId,
  sourceName,
  onJumpToHex,
  onNotice,
}: LogSearchBarProps) {
  const [query, setQuery] = useState('');
  const [isRegex, setIsRegex] = useState(false);
  const [ignoreCase, setIgnoreCase] = useState(true);
  const [stripAnsi, setStripAnsi] = useState(true);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<LogSearchResult | null>(null);
  const [listExpanded, setListExpanded] = useState(true);

  const [windowOpen, setWindowOpen] = useState(false);
  const [windowLoading, setWindowLoading] = useState(false);
  const [windowTitle, setWindowTitle] = useState('');
  const [windowLines, setWindowLines] = useState<LogSearchMatch[]>([]);
  const [windowTargetLine, setWindowTargetLine] = useState<number | null>(null);
  const [windowJumpOffset, setWindowJumpOffset] = useState<number | null>(null);
  const [quickLineQuery, setQuickLineQuery] = useState('');

  const handleRun = async (event?: FormEvent) => {
    event?.preventDefault();
    const trimmed = query.trim();
    if (!trimmed || searching) {
      return;
    }
    setSearching(true);
    setError(null);
    setListExpanded(true);
    try {
      const res = await api.searchLog(sourceId, trimmed, isRegex, ignoreCase, stripAnsi, 5000);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setResult(null);
    } finally {
      setSearching(false);
    }
  };

  const openWindow = async (match: LogSearchMatch) => {
    setWindowOpen(true);
    setWindowLoading(true);
    setWindowTitle(`${sourceName} · 第 ${match.line_no} 行 (${formatOffset(match.byte_offset)})`);
    setWindowTargetLine(match.line_no);
    setWindowJumpOffset(match.byte_offset);
    setWindowLines([]);
    try {
      const lines = await api.readLogWindow(sourceId, match.byte_offset, match.line_no, 50, stripAnsi);
      setWindowLines(lines);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWindowLoading(false);
    }
  };

  const copyText = (text: string) => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => onNotice?.('已复制到剪贴板'))
      .catch(() => {});
  };

  const filteredMatches = (() => {
    if (!result) return [];
    const q = quickLineQuery.trim().toLowerCase();
    if (!q) return result.matches;
    return result.matches.filter(
      (m) => String(m.line_no).includes(q) || m.preview.toLowerCase().includes(q),
    );
  })();

  return (
    <div className="log-search-bar">
      <form className="log-search-controls" onSubmit={(e) => void handleRun(e)}>
        <span className="log-search-badge">日志流式检索</span>
        <input
          type="text"
          className="mono log-search-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="输入关键字或正则（后端流式扫描 370MB+ 日志，统计全量命中数）"
          disabled={searching}
        />
        <label className="checkbox-label" title="使用正则表达式匹配">
          <input
            type="checkbox"
            checked={isRegex}
            onChange={(e) => setIsRegex(e.target.checked)}
            disabled={searching}
          />
          <span>正则</span>
        </label>
        <label className="checkbox-label" title="忽略大小写">
          <input
            type="checkbox"
            checked={ignoreCase}
            onChange={(e) => setIgnoreCase(e.target.checked)}
            disabled={searching}
          />
          <span>忽略大小写</span>
        </label>
        <label className="checkbox-label" title="匹配与预览时过滤 ANSI 终端颜色转义码（如 Kali script 会话日志）">
          <input
            type="checkbox"
            checked={stripAnsi}
            onChange={(e) => setStripAnsi(e.target.checked)}
            disabled={searching}
          />
          <span>去 ANSI</span>
        </label>
        <button type="submit" className="btn-accent" disabled={searching || query.trim().length === 0}>
          {searching ? '检索中…' : '检索全量'}
        </button>
        {result ? (
          <button
            type="button"
            className="btn-soft"
            onClick={() => setListExpanded((v) => !v)}
          >
            {listExpanded ? '收起列表' : '展开列表'}
          </button>
        ) : null}
        {result ? (
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              setResult(null);
              setError(null);
              setQuickLineQuery('');
            }}
          >
            清空
          </button>
        ) : null}
      </form>

      {error ? <div className="log-search-error">{error}</div> : null}

      {result ? (
        <div className="log-search-summary mono">
          <span>
            全量命中 <strong>{result.total_matches.toLocaleString()}</strong> 次
          </span>
          <span>已扫 {result.lines_scanned.toLocaleString()} 行</span>
          {result.truncated ? (
            <span className="warn-text">
              列表仅展示前 {result.matches.length.toLocaleString()} 条（总计仍为真实全量）
            </span>
          ) : null}
          {(result.truncated_lines ?? 0) > 0 ? (
            <span className="warn-text">
              其中 {(result.truncated_lines ?? 0).toLocaleString()} 条超长行被截断
            </span>
          ) : null}
          {result.matches.length > 0 ? (
            <input
              type="text"
              className="mono log-search-subfilter"
              value={quickLineQuery}
              onChange={(e) => setQuickLineQuery(e.target.value)}
              placeholder="按行号/文本二次过滤命中列表…"
            />
          ) : null}
        </div>
      ) : null}

      {result && listExpanded ? (
        <div className="log-search-results">
          {filteredMatches.length === 0 ? (
            <div className="log-search-empty">没有匹配的日志行</div>
          ) : (
            filteredMatches.map((match) => (
              <div
                key={`${match.line_no}-${match.byte_offset}`}
                className="log-match-row"
                onClick={() => void openWindow(match)}
                title="点击读取该行及后续上下文"
              >
                <span className="log-match-line mono">L{match.line_no}</span>
                <span className="log-match-offset mono">{formatOffset(match.byte_offset)}</span>
                <span className="log-match-preview mono">{match.preview}</span>
                <div className="log-match-actions">
                  <button
                    type="button"
                    className="btn-ghost mini-btn"
                    onClick={(e) => {
                      e.stopPropagation();
                      copyText(match.preview);
                    }}
                  >
                    复制
                  </button>
                  {onJumpToHex ? (
                    <button
                      type="button"
                      className="btn-soft mini-btn"
                      onClick={(e) => {
                        e.stopPropagation();
                        onJumpToHex({ SourceMain: sourceId }, match.byte_offset);
                      }}
                    >
                      Hex
                    </button>
                  ) : null}
                </div>
              </div>
            ))
          )}
        </div>
      ) : null}

      {windowOpen ? (
        <div
          className="modal-backdrop"
          onClick={() => setWindowOpen(false)}
          role="presentation"
        >
          <div
            className="modal log-window-modal"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="日志行上下文预览"
          >
            <div className="modal-header">
              <div className="panel-title mono">{windowTitle}</div>
              <div className="modal-controls">
                {onJumpToHex && windowJumpOffset !== null ? (
                  <button
                    type="button"
                    className="btn-soft"
                    onClick={() => {
                      setWindowOpen(false);
                      onJumpToHex({ SourceMain: sourceId }, windowJumpOffset);
                    }}
                  >
                    在 Hex 中定位
                  </button>
                ) : null}
                <button
                  type="button"
                  className="btn-soft"
                  onClick={() =>
                    copyText(windowLines.map((l) => `L${l.line_no}: ${l.preview}`).join('\n'))
                  }
                  disabled={windowLines.length === 0}
                >
                  复制窗口
                </button>
                <button type="button" className="btn-soft" onClick={() => setWindowOpen(false)}>
                  关闭
                </button>
              </div>
            </div>
            <div className="log-window-body mono">
              {windowLoading ? (
                <div className="empty-state">读取日志窗口中…</div>
              ) : windowLines.length === 0 ? (
                <div className="empty-state">未读取到内容</div>
              ) : (
                windowLines.map((line) => (
                  <div
                    key={`${line.line_no}-${line.byte_offset}`}
                    className={`log-window-line${line.line_no === windowTargetLine ? ' active' : ''}`}
                  >
                    <span className="log-window-lineno">{line.line_no}</span>
                    <span className="log-window-text">{line.preview}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
