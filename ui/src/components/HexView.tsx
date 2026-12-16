import { useState, type FormEvent } from 'react';

import { t } from '../i18n';

export const HEX_PAGE_SIZE = 256;
const BYTES_PER_ROW = 16;

interface HexViewProps {
  targetLabel: string;
  size: number;
  offset: number;
  bytes: Uint8Array;
  loading: boolean;
  onJump: (offset: number) => void;
  onPrev: () => void;
  onNext: () => void;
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

export function HexView({
  targetLabel,
  size,
  offset,
  bytes,
  loading,
  onJump,
  onPrev,
  onNext,
}: HexViewProps) {
  const [jumpInput, setJumpInput] = useState('');

  const handleJump = (event: FormEvent) => {
    event.preventDefault();
    const parsed = parseOffset(jumpInput);
    if (parsed !== null) {
      onJump(parsed);
    }
  };

  const rowCount = Math.ceil(bytes.length / BYTES_PER_ROW);
  const canPrev = offset > 0;
  const canNext = offset + HEX_PAGE_SIZE < size;

  return (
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
        <div className="hex-nav">
          <button type="button" onClick={onPrev} disabled={!canPrev}>
            {t('hex.prev')}
          </button>
          <button type="button" onClick={onNext} disabled={!canNext}>
            {t('hex.next')}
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
            const hexParts: string[] = [];
            let ascii = '';
            for (let index = 0; index < BYTES_PER_ROW; index += 1) {
              if (index < rowBytes.length) {
                const byte = rowBytes[index];
                hexParts.push(toHexByte(byte));
                ascii += toAscii(byte);
              } else {
                hexParts.push('  ');
              }
            }
            return (
              <div className="hex-row mono" key={rowStart}>
                <span className="hex-offset">
                  {(offset + rowStart).toString(16).padStart(8, '0')}
                </span>
                <span className="hex-bytes">{hexParts.join(' ')}</span>
                <span className="hex-ascii">{ascii}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
