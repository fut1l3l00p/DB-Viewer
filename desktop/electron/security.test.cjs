'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const { isAllowedDevUrl, isTrustedAppUrl } = require('./security.cjs');

const APP_INDEX = path.resolve(__dirname, '..', 'dist', 'index.html');
const APP_INDEX_URL = pathToFileURL(APP_INDEX).href;

test('accepts exact packaged app dist/index.html file URL', () => {
  assert.equal(isTrustedAppUrl(APP_INDEX_URL, APP_INDEX, true), true);
  assert.equal(isTrustedAppUrl(`${APP_INDEX_URL}#section`, APP_INDEX, true), true);
});

test('rejects arbitrary other file:// URLs even when packaged', () => {
  const otherFile = pathToFileURL(path.resolve(__dirname, 'main.cjs')).href;
  assert.equal(isTrustedAppUrl(otherFile, APP_INDEX, true), false);
  assert.equal(isTrustedAppUrl('file:///etc/passwd', APP_INDEX, true), false);
  assert.equal(isTrustedAppUrl('file:///C:/Windows/win.ini', APP_INDEX, true), false);
});

test('rejects external http/https origins in both dev and packaged modes', () => {
  assert.equal(isTrustedAppUrl('https://example.com/', APP_INDEX, false), false);
  assert.equal(isTrustedAppUrl('http://evil.local:5173/', APP_INDEX, false), false);
  assert.equal(isAllowedDevUrl('https://127.0.0.1:5173/', false), false);
});

test('allows localhost dev URL only when unpacked and blocks it when packaged', () => {
  assert.equal(isTrustedAppUrl('http://127.0.0.1:5173/', APP_INDEX, false), true);
  assert.equal(isTrustedAppUrl('http://localhost:5173/index.html', APP_INDEX, false), true);
  assert.equal(isTrustedAppUrl('http://127.0.0.1:5173/', APP_INDEX, true), false);
  assert.equal(isTrustedAppUrl('http://localhost:5173/', APP_INDEX, true), false);
});
