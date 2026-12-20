import { useEffect, useMemo, useState, type FormEvent } from 'react';

import { api } from '../api';
import { t } from '../i18n';
import type { ExtractedString, HexHighlight, RawTarget } from '../types';

export const HEX_PAGE_SIZE = 256;
const BYTES_PER_ROW = 16;

interface HexViewProps {
  target: RawTarget | null;
  targetLabel: string;
  size: number;
  offset: number;
  bytes: Uint8Array;
  loading: boolean;
  highlights?: HexHighlight[];
  onClearHighlights?: () => void;
  onJump: (offset: number) => void;
  onPrev: () => void;
  onNext: () => void;
  onSetHighlight?: (highlight: HexHighlight) => void;
}

function toHexByte(byte: number): string {
  return byte.toString(16).padStart(2, '0');
}

function toAscii(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
}

function parseOffset(input: string): number | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }
  const value = trimmed.toLowerCase().startsWith('0x')
    ? Number.parseInt(trimmed.slice(2), 16)
    : Number.parseInt(trimmed, 10);
  if (!Number.isFinite(value) || value < 0) {
    return null;
  }
  return Math.trunc(value);
}

function formatOffset(offset: number): string {
  return `0x${Math.max(0, Math.trunc(offset)).toString(16).padStart(8, '0')}`;
}

export function HexView({
  target,
  targetLabel,
  size,
  offset,
  bytes,
  loading,
  highlights = [],
  onClearHighlights,
  onJump,
  onPrev,
  onNext,
  onSetHighlight,
}: HexViewProps) {
  const [jumpInput, setJumpInput] = useState('');
  const [stringsOpen, setStringsOpen] = useState(true);
  const [strEncoding, setStrEncoding] = useState<'ascii' | 'utf-8' | 'utf-16le'>('utf-16le');
  const [strMinLen, setStrMinLen] = useState('4');
  const [strScanFromCurrent, setStrScanFromCurrent] = useState(false);
  const [strings, setStrings] = useState<ExtractedString[]>([]);
  const [strLoading, setStrLoading] = useState(false);
  const [strError, setStrError] = useState<string | null>(null);
  const [strFilter, setStrFilter] = useState('');
  const [strLoaded, setStrLoaded] = useState(false);

  const handleJump = (event: FormEvent) => {
    event.preventDefault();
    const parsed = parseOffset(jumpInput);
    if (parsed !== null) {
      onJump(parsed);
    }
  };

  const handleExtractStrings = async () => {
    if (!target || strLoading) {
      return;
    }
    const parsedMin = Number.parseInt(strMinLen, 10);
    const minLen = Number.isFinite(parsedMin) ? Math.max(2, Math.min(256, parsedMin)) : 4;
    const startOffset = strScanFromCurrent ? offset : 0;
    setStrLoading(true);
    setStrError(null);
    try {
      const items = await api.extractStrings(
        target,
        strEncoding,
        minLen,
        800,
        startOffset,
        4 * 1024 * 1024,
      );
      setStrings(items);
      setStrLoaded(true);
    } catch (err) {
      setStrError(err instanceof Error ? err.message : String(err));
      setStrings([]);
    } finally {
      setStrLoading(false);
    }
  };

  // Clear extracted strings when target changes so stale offsets never mislead.
  useEffect(() => {
    setStrings([]);
    setStrLoaded(false);
    setStrError(null);
  }, [target ? JSON.stringify(target) : '']);

  // Build quick lookup set of highlighted byte positions inside the current page.
  const highlightedBytes = useMemo(() => {
    const set = new Set<number>();
    if (highlights.length === 0 || bytes.length === 0) {
      return set;
    }
    const pageStart = offset;
    const pageEnd = offset + bytes.length;
    for (const h of highlights) {
      const hStart = h.offset;
      const hEnd = h.offset + Math.max(1, h.len);
      if (hEnd <= pageStart || hStart >= pageEnd) {
        continue;
      }
      const start = Math.max(pageStart, hStart);
      const end = Math.min(pageEnd, hEnd);
      for (let pos = start; pos < end; pos += 1) {
        set.add(pos - pageStart);
      }
    }
    return set;
  }, [highlights, offset, bytes.length]);

  const filteredStrings = useMemo(() => {
    const q = strFilter.trim().toLowerCase();
    if (!q) return strings;
    return strings.filter((item) => item.text.toLowerCase().includes(q));
  }, [strings, strFilter]);

  const rowCount = Math.ceil(bytes.length / BYTES_PER_ROW);
  const canPrev = offset > 0;
  const canNext = offset + HEX_PAGE_SIZE < size;

  return (
    <div className="hex-layout">
      <div className="hex-view">
        <div className="hex-toolbar">
          <span className="hex-target mono">{targetLabel}</span>
          <span className="hex-size mono">{t('hex.size', { size })}</span>
          <form className="hex-jump" onSubmit={handleJump}>
            <input
              type="text"
              value={jumpInput}
              onChange={(event) => setJumpInput(event.target.value)}
              placeholder={t('hex.offsetPlaceholder')}
              className="mono"
            />
            <button type="submit">{t('hex.jump')}</button>
          </form>
          {highlights.length > 0 ? (
            <span className="hex-highlight-pill mono">
              已高亮 {highlights.length} 处
              {onClearHighlights ? (
                <button
                  type="button"
                  className="btn-ghost mini-btn"
                  onClick={onClearHighlights}
                  style={{ marginLeft: 4 }}
                >
                  清除
                </button>
              ) : null}
            </span>
          ) : null}
          <div className="hex-nav">
            <button type="button" onClick={onPrev} disabled={!canPrev}>
              {t('hex.prev')}
            </button>
            <button type="button" onClick={onNext} disabled={!canNext}>
              {t('hex.next')}
            </button>
            <button
              type="button"
              className={stringsOpen ? 'btn-accent' : 'btn-soft'}
              onClick={() => setStringsOpen((v) => !v)}
              title="切换右侧 ASCII / UTF-8 / UTF-16LE 字符串提取预览侧栏"
            >
              字符串预览
            </button>
          </div>
        </div>
        <div className="hex-header mono">
          <span className="hex-offset">{t('hex.offset')}</span>
          <span className="hex-bytes">{t('hex.hexColumn')}</span>
          <span className="hex-ascii">{t('hex.asciiColumn')}</span>
        </div>
        <div className="hex-scroll">
          {loading ? (
            <div className="empty-state">{t('table.loading')}</div>
          ) : rowCount === 0 ? (
            <div className="empty-state">{t('hex.empty')}</div>
          ) : (
            Array.from({ length: rowCount }, (_, rowIndex) => {
              const rowStart = rowIndex * BYTES_PER_ROW;
              const rowBytes = bytes.slice(rowStart, rowStart + BYTES_PER_ROW);
              return (
                <div className="hex-row mono" key={rowStart}>
                  <span className="hex-offset">
                    {(offset + rowStart).toString(16).padStart(8, '0')}
                  </span>
                  <span className="hex-bytes">
                    {Array.from({ length: BYTES_PER_ROW }, (_, index) => {
                      if (index >= rowBytes.length) {
                        return (
                          <span key={index} className="hex-byte-pad">
                            {'  '}
                          </span>
                        );
                      }
                      const localPos = rowStart + index;
                      const isHit = highlightedBytes.has(localPos);
                      return (
                        <span
                          key={index}
                          className={`hex-byte${isHit ? ' hex-byte-hit' : ''}`}
                        >
                          {toHexByte(rowBytes[index])}
                        </span>
                      );
                    })}
                  </span>
                  <span className="hex-ascii">
                    {Array.from({ length: rowBytes.length }, (_, index) => {
                      const localPos = rowStart + index;
                      const isHit = highlightedBytes.has(localPos);
                      return (
                        <span
                          key={index}
                          className={isHit ? 'hex-ascii-hit' : undefined}
                        >
                          {toAscii(rowBytes[index])}
                        </span>
                      );
                    })}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>

      {stringsOpen ? (
        <aside className="hex-strings-panel">
          <div className="hex-strings-header">
            <span className="panel-title">字符串提取预览</span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {strLoaded ? `${filteredStrings.length} 条` : ''}
            </span>
          </div>
          <div className="hex-strings-controls">
            <select
              className="mono"
              value={strEncoding}
              onChange={(e) => setStrEncoding(e.target.value as 'ascii' | 'utf-8' | 'utf-16le')}
              title="提取编码"
            >
              <option value="utf-16le">UTF-16LE</option>
              <option value="utf-8">UTF-8</option>
              <option value="ascii">ASCII</option>
            </select>
            <label className="hex-minlen-label">
              <span>最短</span>
              <input
                type="number"
                min={2}
                max={256}
                className="mono"
                value={strMinLen}
                onChange={(e) => setStrMinLen(e.target.value)}
              />
            </label>
            <button
              type="button"
              className="btn-accent"
              onClick={() => void handleExtractStrings()}
              disabled={!target || strLoading}
            >
              {strLoading ? '提取中…' : '提取'}
            </button>
          </div>
          <label className="checkbox-label" style={{ padding: '0 10px 6px', fontSize: 11 }}>
            <input
              type="checkbox"
              checked={strScanFromCurrent}
              onChange={(e) => setStrScanFromCurrent(e.target.checked)}
            />
            <span>从当前偏移 {formatOffset(offset)} 开始扫（最多 4 MB）</span>
          </label>
          {strings.length > 0 ? (
            <div style={{ padding: '0 10px 6px' }}>
              <input
                type="text"
                className="mono"
                style={{ width: '100%', padding: '4px 8px', fontSize: 11 }}
                value={strFilter}
                onChange={(e) => setStrFilter(e.target.value)}
                placeholder="筛选提取到的文本…"
              />
            </div>
          ) : null}
          {strError ? <div className="hex-strings-error">{strError}</div> : null}
          <div className="hex-strings-list">
            {!strLoaded && !strLoading ? (
              <div className="empty-state" style={{ fontSize: 11, padding: '18px 10px' }}>
                点击「提取」盲看未知二进制里的可读文本（如 Win11 记事本 TabState/*.bin、Defender MPLog 的 UTF-16LE 内容）。
              </div>
            ) : filteredStrings.length === 0 && !strLoading ? (
              <div className="empty-state" style={{ fontSize: 11 }}>
                未提取到符合条件的字符串
              </div>
            ) : (
              filteredStrings.map((item, idx) => (
                <button
                  key={`${item.offset}-${idx}`}
                  type="button"
                  className="hex-string-item"
                  onClick={() => {
                    onJump(item.offset);
                    onSetHighlight?.({ offset: item.offset, len: item.len, label: item.text });
                  }}
                  title={`偏移 ${formatOffset(item.offset)} · ${item.len} 字节 (${item.encoding})\n点击跳转并高亮`}
                >
                  <span className="hex-string-offset mono">
                    {formatOffset(item.offset)} · {item.len}B
                  </span>
                  <span className="hex-string-text mono">{item.text}</span>
                </button>
              ))
            )}
          </div>
        </aside>
      ) : null}
    </div>
  );
}
