'use strict';

const path = require('path');
const { fileURLToPath } = require('url');

function normalizeFsPath(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Only allow local loopback dev servers when running unpacked (development mode).
 */
function isAllowedDevUrl(rawUrl, isPackaged) {
  if (!rawUrl || isPackaged) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    );
  } catch {
    return false;
  }
}

/**
 * Verify that `rawUrl` is strictly either the application's own `dist/index.html`
 * file URL or an allowed local dev server URL (when not packaged).
 * Rejects arbitrary `file://` URLs and all external origins.
 */
function isTrustedAppUrl(rawUrl, distIndexPath, isPackaged) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return false;
  }
  if (isAllowedDevUrl(rawUrl, isPackaged)) {
    return true;
  }
  if (!rawUrl.startsWith('file://')) {
    return false;
  }
  try {
    const urlObj = new URL(rawUrl);
    const fsPath = fileURLToPath(urlObj);
    return normalizeFsPath(fsPath) === normalizeFsPath(distIndexPath);
  } catch {
    return false;
  }
}

module.exports = {
  isAllowedDevUrl,
  isTrustedAppUrl,
};
