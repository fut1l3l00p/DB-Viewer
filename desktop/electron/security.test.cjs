'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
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

test('all IPC handlers in main.cjs route through handleSafe and enable single-instance lock', () => {
  const mainSrc = fs.readFileSync(path.join(__dirname, 'main.cjs'), 'utf8');
  const rawHandles = mainSrc.match(/ipcMain\.handle\s*\(/g) || [];
  assert.equal(
    rawHandles.length,
    1,
    'expected exactly one ipcMain.handle call inside handleSafe wrapper',
  );
  assert.ok(
    mainSrc.includes('app.requestSingleInstanceLock()'),
    'main.cjs must request Electron single-instance lock',
  );
});

test('preload ALLOWED_CHANNELS matches all handleSafe fdbv:* channels in main.cjs', () => {
  const mainSrc = fs.readFileSync(path.join(__dirname, 'main.cjs'), 'utf8');
  const preloadSrc = fs.readFileSync(path.join(__dirname, 'preload.cjs'), 'utf8');

  const mainChannels = new Set();
  for (const m of mainSrc.matchAll(/handleSafe\(\s*'fdbv:([^']+)'/g)) {
    mainChannels.add(m[1]);
  }
  const preloadChannels = new Set();
  const blockMatch = preloadSrc.match(/ALLOWED_CHANNELS\s*=\s*new Set\(\[([\s\S]*?)\]\)/);
  assert.ok(blockMatch, 'preload.cjs must define ALLOWED_CHANNELS');
  for (const m of blockMatch[1].matchAll(/'([^']+)'/g)) {
    preloadChannels.add(m[1]);
  }

  for (const ch of mainChannels) {
    assert.ok(preloadChannels.has(ch), `channel '${ch}' registered in main.cjs is missing from preload.cjs`);
  }
  for (const ch of preloadChannels) {
    assert.ok(mainChannels.has(ch), `channel '${ch}' in preload.cjs has no handler in main.cjs`);
  }
});

test('V3-02/R2-06: App.tsx delegates pagination & view loads to createQueryController (no legacy api.queryPage)', () => {
  const appSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'App.tsx'), 'utf8');
  assert.ok(
    !appSrc.includes('api.queryPage('),
    'App.tsx must not call legacy non-cancellable api.queryPage()',
  );
  assert.ok(
    appSrc.includes('createQueryController(api)'),
    'App.tsx must use createQueryController(api)',
  );
});

test('R2-06 behavior: queryController cancels superseded pagination and drops stale responses on dataset switch / unmount', async () => {
  const modUrl = pathToFileURL(path.resolve(__dirname, '..', 'src', 'queryController.mjs')).href;
  const { createQueryController } = await import(modUrl);

  const cancelledIds = [];
  let seq = 0;
  const deferredPages = new Map();
  const deferredCounts = new Map();

  const makeDeferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };

  const fakeApi = {
    async startQuery(_sid, datasetId, _filter, _tz, pageSize) {
      seq += 1;
      return `q-${datasetId}-${pageSize === null ? 'count' : 'page'}-${seq}`;
    },
    fetchQueryPage(qid) {
      const d = makeDeferred();
      deferredPages.set(qid, d);
      return d.promise;
    },
    countQuery(qid) {
      const d = makeDeferred();
      deferredCounts.set(qid, d);
      return d.promise;
    },
    async cancelQuery(qid) {
      cancelledIds.push(qid);
    },
  };

  const controller = createQueryController(fakeApi);
  const appliedPages = [];
  const appliedCounts = [];
  let finallyCalls = 0;

  // 1. Start pagination on dataset A (pending).
  const pageAPromise = controller.fetchPage(
    { sourceId: 's1', datasetId: 'tableA', cursor: 'c1', filter: null, tzOffsetSecs: 0, limit: 50 },
    {
      onPage: (p) => appliedPages.push(p),
      onError: () => assert.fail('stale A error must not surface'),
      onFinally: () => {
        finallyCalls += 1;
      },
    },
  );
  await new Promise((r) => setImmediate(r));
  const qidA = [...deferredPages.keys()][0];
  assert.ok(qidA && qidA.includes('tableA'));

  // 2. Before A resolves, switch view to dataset B!
  const loadBPromise = controller.loadView(
    { sourceId: 's1', datasetId: 'tableB', filter: null, tzOffsetSecs: 0, limit: 50 },
    {
      onPage: (p) => appliedPages.push(p),
      onCount: (c) => appliedCounts.push(c),
      onError: () => assert.fail('B should not fail'),
    },
  );
  await new Promise((r) => setImmediate(r));

  // Switching to B must have cancelled A's QueryId.
  assert.ok(cancelledIds.includes(qidA), `expected ${qidA} in cancelledIds=${cancelledIds}`);

  const qidBPage = [...deferredPages.keys()].find((k) => k.includes('tableB'));
  assert.ok(qidBPage);

  // 3. Resolve B first, then resolve stale A afterwards.
  deferredPages.get(qidBPage).resolve({ rows: [{ dataset: 'B' }], next_cursor: null, has_more: false });
  await loadBPromise;
  deferredPages.get(qidA).resolve({ rows: [{ dataset: 'STALE_A' }], next_cursor: 'stale', has_more: true });
  await pageAPromise;

  // Only B's page must have been applied; stale A must be completely dropped (including its onFinally).
  assert.equal(appliedPages.length, 1);
  assert.equal(appliedPages[0].rows[0].dataset, 'B');
  assert.equal(finallyCalls, 0);

  // 4. Unmount (dispose) while B's background count is still pending -> count query cancelled & dropped.
  const qidBCount = [...deferredCounts.keys()][0];
  assert.ok(qidBCount && qidBCount.includes('count'));
  controller.dispose();
  assert.ok(cancelledIds.includes(qidBCount), 'dispose must cancel pending background count query');
  deferredCounts.get(qidBCount).resolve({ exact: 999, estimate: 999, is_exact: true });
  await new Promise((r) => setImmediate(r));
  assert.equal(appliedCounts.length, 0, 'stale count after dispose must not be applied');
});

test('V3-10: ByteSearchModal cancels on close/unmount and displays progress & truncation', () => {
  const src = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'components', 'ByteSearchModal.tsx'),
    'utf8',
  );
  assert.ok(src.includes('useEffect('), 'ByteSearchModal must register unmount cleanup effect');
  assert.ok(src.includes('handleClose'), 'ByteSearchModal must route close actions through handleClose');
  assert.ok(src.includes('st.truncated_reason'), 'ByteSearchModal must handle truncated_reason');
  assert.ok(src.includes('st.scanned_bytes'), 'ByteSearchModal must display scanned_bytes progress');
});

test('V3-10: SqlCipherModal preserves passphrase spaces, validates integers, disables when unsupported, and uses zh-CN locales', () => {
  const modalSrc = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'components', 'SqlCipherModal.tsx'),
    'utf8',
  );
  const locales = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'locales', 'zh-CN.json'), 'utf8'),
  );
  assert.ok(
    modalSrc.includes('key: rawHex ? key.trim() : key'),
    'SqlCipherModal must preserve leading/trailing spaces in non-raw passphrase keys',
  );
  assert.ok(
    modalSrc.includes('disabled={opening || !supportsSqlcipher}'),
    'SqlCipherModal must disable submit when supportsSqlcipher is false',
  );
  assert.ok(
    modalSrc.includes('isPowerOfTwo'),
    'SqlCipherModal must validate cipher_page_size as power of two',
  );
  for (const m of modalSrc.matchAll(/t\('(sqlcipher\.[^']+)'\)/g)) {
    const key = m[1];
    assert.ok(
      typeof locales[key] === 'string' && locales[key].length > 0,
      `missing locale key '${key}' in desktop/locales/zh-CN.json`,
    );
  }
});
