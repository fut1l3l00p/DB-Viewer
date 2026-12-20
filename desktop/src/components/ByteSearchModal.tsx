import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { ByteSearchHit, ByteSearchMode, HexHighlight, RawTarget } from '../types';

interface ByteSearchModalProps {
  sourceId: string;
  onClose: () => void;
  onJumpToHex: (target: RawTarget, offset: number, highlights?: HexHighlight[]) => void;
}

type TargetKind = 'main' | 'wal';
type SearchModeKind = 'text' | 'hex' | 'regex';

const ENCODING_OPTIONS = [
  'utf-8',
  'ascii',
  'utf-16le',
  'utf-16be',
  'latin-1',
  'gb18030',
  'big5',
  'shift-jis',
];
const HITS_PAGE_SIZE = 200;

const MODE_KEYS: Record<SearchModeKind, string> = {
  text: 'search.modeText',
  hex: 'search.modeHex',
  regex: 'search.modeRegex',
};

function errorMessage(error: unknown): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

function formatOffset(offset: number): string {
  const safe = Math.max(0, Math.trunc(offset));
  return `0x${safe.toString(16).padStart(8, '0')}`;
}

export function ByteSearchModal({ sourceId, onClose, onJumpToHex }: ByteSearchModalProps) {
  const [targetKind, setTargetKind] = useState<TargetKind>('main');
  const [mode, setMode] = useState<SearchModeKind>('text');
  const [pattern, setPattern] = useState('');
  const [encodings, setEncodings] = useState<string[]>(['utf-8']);
  const [ignoreCase, setIgnoreCase] = useState(false);
  const [maxMatchLen, setMaxMatchLen] = useState('4096');
  const [searching, setSearching] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hits, setHits] = useState<ByteSearchHit[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [truncated, setTruncated] = useState(false);
  const [truncatedReason, setTruncatedReason] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<{
    scanned: number;
    total: number;
    hits: number;
  } | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [nextPage, setNextPage] = useState<number | null>(null);
  const [resultTarget, setResultTarget] = useState<RawTarget | null>(null);
  const runTokenRef = useRef(0);
  const activeSearchIdRef = useRef<string | null>(null);

  const target: RawTarget =
    targetKind === 'main' ? { SourceMain: sourceId } : { SourceWal: sourceId };

  const toggleEncoding = (encoding: string, checked: boolean) => {
    setEncodings((previous) => {
      if (checked) {
        return previous.includes(encoding) ? previous : [...previous, encoding];
      }
      return previous.filter((item) => item !== encoding);
    });
  };

  const buildMode = (): ByteSearchMode => {
    if (mode === 'text') {
      return {
        Text: {
          pattern,
          encodings,
          ascii_case_insensitive: ignoreCase,
        },
      };
    }
    if (mode === 'hex') {
      return { HexPattern: { pattern: pattern.trim() } };
    }
    const parsedMax = Number.parseInt(maxMatchLen, 10);
    const maxLen = Number.isFinite(parsedMax) && parsedMax > 0 ? parsedMax : 4096;
    return { ByteRegex: { pattern, max_match_len: maxLen } };
  };

  const handleCancel = useCallback(() => {
    runTokenRef.current += 1;
    const searchId = activeSearchIdRef.current;
    activeSearchIdRef.current = null;
    if (searchId) {
      void api.cancelSearch(searchId).catch(() => {});
    }
    setSearching(false);
    setLoadingMore(false);
  }, []);

  const handleClose = useCallback(() => {
    handleCancel();
    onClose();
  }, [handleCancel, onClose]);

  useEffect(() => {
    return () => {
      runTokenRef.current += 1;
      const searchId = activeSearchIdRef.current;
      activeSearchIdRef.current = null;
      if (searchId) {
        void api.cancelSearch(searchId).catch(() => {});
      }
    };
  }, []);

  const handleRun = async (event?: FormEvent) => {
    event?.preventDefault();
    if (searching || pattern.trim().length === 0) {
      return;
    }
    const token = runTokenRef.current + 1;
    runTokenRef.current = token;
    activeSearchIdRef.current = null;
    setSearching(true);
    setLoadingMore(false);
    setError(null);
    setHits([]);
    setTotal(null);
    setTruncated(false);
    setTruncatedReason(null);
    setScanProgress(null);
    setHasMore(false);
    setNextPage(null);
    setResultTarget(null);
    try {
      const searchId = await api.startByteSearch(target, buildMode());
      if (runTokenRef.current !== token) {
        void api.cancelSearch(searchId).catch(() => {});
        return;
      }
      activeSearchIdRef.current = searchId;

      // Poll async background search status until completed/cancelled/failed.
      while (runTokenRef.current === token) {
        const st = await api.searchStatus(searchId);
        if (runTokenRef.current !== token) {
          void api.cancelSearch(searchId).catch(() => {});
          return;
        }
        setScanProgress({
          scanned: st.scanned_bytes ?? 0,
          total: st.total_bytes ?? 0,
          hits: st.hit_count ?? 0,
        });
        if (st.state === 'completed') {
          setTruncated(Boolean(st.truncated));
          setTruncatedReason(st.truncated_reason ?? null);
          break;
        }
        if (st.state === 'cancelled') {
          return;
        }
        if (st.state === 'failed') {
          throw new Error(st.error || '字节搜索失败');
        }
        await new Promise((resolve) => window.setTimeout(resolve, 100));
      }

      const page = await api.searchHits(searchId, 0, HITS_PAGE_SIZE);
      if (runTokenRef.current !== token) {
        return;
      }
      setResultTarget(target);
      setHits(page.rows);
      setTotal(page.total_estimate ?? page.rows.length);
      setHasMore(page.has_more);
      setNextPage(page.has_more ? 1 : null);
    } catch (searchError) {
      if (runTokenRef.current === token) {
        setError(t('search.error', { message: errorMessage(searchError) }));
      }
    } finally {
      if (runTokenRef.current === token) {
        setSearching(false);
      }
    }
  };

  const handleLoadMore = async () => {
    const searchId = activeSearchIdRef.current;
    if (!searchId || nextPage === null || loadingMore) {
      return;
    }
    const token = runTokenRef.current;
    setLoadingMore(true);
    try {
      const page = await api.searchHits(searchId, nextPage, HITS_PAGE_SIZE);
      if (runTokenRef.current !== token) {
        return;
      }
      setHits((previous) => [...previous, ...page.rows]);
      if (page.total_estimate !== null) {
        setTotal(page.total_estimate);
      }
      setHasMore(page.has_more);
      setNextPage(page.has_more ? nextPage + 1 : null);
    } catch (searchError) {
      if (runTokenRef.current === token) {
        setError(t('search.error', { message: errorMessage(searchError) }));
      }
    } finally {
      if (runTokenRef.current === token) {
        setLoadingMore(false);
      }
    }
  };

  const jumpTarget = resultTarget ?? target;

  return (
    <div className="modal-backdrop" onClick={handleClose} role="presentation">
      <div
        className="modal form-modal search-modal"
        onClick={(event) => event.stopPropagation()}
        role="dialog"
        aria-label={t('search.title')}
      >
        <div className="modal-header">
          <div className="panel-title">{t('search.title')}</div>
          <div className="modal-controls">
            <button type="button" className="btn-soft" onClick={handleClose}>
              {t('common.dismiss')}
            </button>
          </div>
        </div>
        <form className="form-modal-body" onSubmit={(event) => void handleRun(event)}>
          <div className="form-row">
            <label className="form-field">
              <span className="form-field-label">{t('search.target')}</span>
              <select
                value={targetKind}
                onChange={(event) => setTargetKind(event.target.value as TargetKind)}
                disabled={searching}
              >
                <option value="main">{t('search.targetMain')}</option>
                <option value="wal">{t('search.targetWal')}</option>
              </select>
            </label>
            <div className="form-field">
              <span className="form-field-label">{t('search.mode')}</span>
              <div className="segmented" role="tablist">
                {(['text', 'hex', 'regex'] as SearchModeKind[]).map((item) => (
                  <button
                    key={item}
                    type="button"
                    role="tab"
                    aria-selected={mode === item}
                    className={mode === item ? 'active' : ''}
                    onClick={() => setMode(item)}
                    disabled={searching}
                  >
                    {t(MODE_KEYS[item])}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <label className="form-field">
            <span className="form-field-label">{t(MODE_KEYS[mode])}</span>
            <input
              type="text"
              className="mono"
              value={pattern}
              onChange={(event) => setPattern(event.target.value)}
              placeholder={t('search.patternPlaceholder')}
              disabled={searching}
              autoFocus
            />
          </label>

          {mode === 'text' ? (
            <div className="form-section">
              <span className="form-field-label">{t('search.encodings')}</span>
              <div className="form-inline-checks">
                {ENCODING_OPTIONS.map((encoding) => (
                  <label key={encoding} className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={encodings.includes(encoding)}
                      onChange={(event) => toggleEncoding(encoding, event.target.checked)}
                      disabled={searching}
                    />
                    <span className="mono">{encoding}</span>
                  </label>
                ))}
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={ignoreCase}
                    onChange={(event) => setIgnoreCase(event.target.checked)}
                    disabled={searching}
                  />
                  <span>{t('search.ignoreCase')}</span>
                </label>
              </div>
            </div>
          ) : null}

          {mode === 'regex' ? (
            <label className="form-field">
              <span className="form-field-label">{t('search.maxMatchLen')}</span>
              <input
                type="number"
                min={1}
                max={65536}
                className="mono"
                value={maxMatchLen}
                onChange={(event) => setMaxMatchLen(event.target.value)}
                disabled={searching}
              />
            </label>
          ) : null}

          <div className="form-actions">
            <button
              type="button"
              className="btn-soft"
              onClick={handleCancel}
              disabled={!searching && !loadingMore}
            >
              {t('search.cancel')}
            </button>
            <button
              type="submit"
              className="btn-accent"
              disabled={searching || pattern.trim().length === 0}
            >
              {searching ? t('search.searching') : t('search.run')}
            </button>
          </div>

          {error ? <div className="modal-result-banner err">{error}</div> : null}

          <div className="search-summary">
            {searching && scanProgress ? (
              <span className="form-hint mono">
                {t('search.progress', {
                  scanned: scanProgress.scanned,
                  total: scanProgress.total,
                  percent:
                    scanProgress.total > 0
                      ? Math.min(100, Math.round((scanProgress.scanned / scanProgress.total) * 100))
                      : 0,
                  hits: scanProgress.hits,
                })}
              </span>
            ) : null}
            {total !== null ? (
              <span className="form-hint">{t('search.hitsCount', { count: total })}</span>
            ) : null}
            {hits.length > 0 ? (
              <button
                type="button"
                className="btn-accent mini-btn"
                onClick={() => {
                  const highlights: HexHighlight[] = hits.map((h) => ({
                    offset: h.offset,
                    len: Math.max(1, h.len),
                    label: h.encoding ?? undefined,
                  }));
                  onJumpToHex(jumpTarget, hits[0].offset, highlights);
                }}
                title="跳转到首条命中并在 Hex 视图高亮全部已加载命中偏移"
              >
                在 Hex 中高亮全部（{hits.length}）
              </button>
            ) : null}
            {truncated ? (
              <span className="form-hint" style={{ color: 'var(--warn, #b45309)' }}>
                {truncatedReason === 'max_hits'
                  ? t('search.truncatedMaxHits')
                  : truncatedReason === 'preview_budget'
                    ? t('search.truncatedPreviewBudget')
                    : t('search.truncatedGeneric', { reason: truncatedReason ?? 'limit' })}
              </span>
            ) : null}
          </div>

          <div className="search-results">
            {hits.length === 0 ? (
              <div className="empty-state">
                {searching ? t('search.searching') : t('search.empty')}
              </div>
            ) : (
              <table className="data-table search-table">
                <thead>
                  <tr>
                    <th>{t('search.offset')}</th>
                    {hits.some((h) => h.wal_frame != null || h.page_number != null || h.table_name) ? (
                      <th>WAL 帧 / 页 / 表</th>
                    ) : null}
                    <th>{t('search.length')}</th>
                    <th>{t('search.encoding')}</th>
                    <th>{t('search.preview')}</th>
                    <th>{t('search.jumpHex')}</th>
                  </tr>
                </thead>
                <tbody>
                  {hits.map((hit, index) => {
                    const showWalCol = hits.some(
                      (h) => h.wal_frame != null || h.page_number != null || h.table_name,
                    );
                    const walParts: string[] = [];
                    if (hit.wal_frame != null) walParts.push(`帧#${hit.wal_frame}`);
                    if (hit.page_number != null) walParts.push(`P#${hit.page_number}`);
                    if (hit.table_name) walParts.push(hit.table_name);
                    return (
                      <tr
                        key={`${hit.offset}-${hit.encoding ?? 'none'}-${index}`}
                        className="search-hit-row"
                        onClick={() => onJumpToHex(jumpTarget, hit.offset)}
                      >
                        <td className="mono">{formatOffset(hit.offset)}</td>
                        {showWalCol ? (
                          <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                            {walParts.length > 0 ? walParts.join(' · ') : '-'}
                          </td>
                        ) : null}
                        <td className="mono">{hit.len}</td>
                        <td className="mono">{hit.encoding ?? t('common.none')}</td>
                        <td className="mono search-preview-cell">{hit.preview_hex}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-soft"
                            onClick={(event) => {
                              event.stopPropagation();
                              onJumpToHex(jumpTarget, hit.offset);
                            }}
                          >
                            {t('search.jumpHex')}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {hasMore ? (
            <div className="form-actions">
              <button
                type="button"
                className="btn-soft"
                onClick={() => void handleLoadMore()}
                disabled={loadingMore}
              >
                {loadingMore ? t('table.loading') : t('table.loadMore')}
              </button>
            </div>
          ) : null}
        </form>
      </div>
    </div>
  );
}
