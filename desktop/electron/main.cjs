'use strict';

const path = require('node:path');
const fs = require('node:fs');
const { app, BrowserWindow, dialog, ipcMain, Menu } = require('electron');

function loadNativeAddon() {
  const candidates = [
    path.join(__dirname, '..', 'native', 'forensic-db-napi.node'),
    path.join(process.resourcesPath || '', 'app.asar.unpacked', 'native', 'forensic-db-napi.node'),
  ];
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      return require(candidate);
    }
  }
  throw new Error(
    `无法加载 Rust 原生扩展 forensic-db-napi.node，请先运行 build:native。已检查路径: ${candidates.join(', ')}`
  );
}

let service = null;
let mainWindow = null;

function getService() {
  if (!service) {
    const { NativeViewerService } = loadNativeAddon();
    const workRoot = path.join(app.getPath('userData'), 'work');
    fs.mkdirSync(workRoot, { recursive: true });
    service = new NativeViewerService(workRoot);
  }
  return service;
}

const { isAllowedDevUrl, isTrustedAppUrl } = require('./security.cjs');

const DIST_INDEX_PATH = path.join(__dirname, '..', 'dist', 'index.html');

function assertTrustedSender(event) {
  const url = event?.senderFrame?.url || '';
  if (isTrustedAppUrl(url, DIST_INDEX_PATH, app.isPackaged)) {
    return;
  }
  throw new Error(`Rejected IPC call from untrusted origin: ${url}`);
}

function registerIpcHandlers() {
  const svc = getService();
  const handleSafe = (channel, handler) => {
    ipcMain.handle(channel, async (event, payload) => {
      assertTrustedSender(event);
      const res = await handler(event, payload ?? {});
      // napi-rs v2 async bindings may resolve an Error instance instead of rejecting;
      // re-throw so Electron IPC always rejects cleanly and never passes Error objects as data.
      if (res instanceof Error) {
        throw res;
      }
      return res;
    });
  };

  handleSafe('fdbv:open_source', (_e, { path: filePath, zeroCopy, copyDir, autoLinkCompanions }) =>
    svc.openSource(filePath, Boolean(zeroCopy), copyDir ?? null, autoLinkCompanions ?? true)
  );
  handleSafe('fdbv:close_source', (_e, { sourceId }) => svc.closeSource(sourceId));
  handleSafe('fdbv:verify_source', (_e, { sourceId }) => svc.verifySource(sourceId));
  handleSafe('fdbv:hash_status', (_e, { sourceId }) => svc.hashStatus(sourceId));
  handleSafe('fdbv:list_sources', () => svc.listSources());
  handleSafe('fdbv:list_datasets', (_e, { sourceId }) => svc.listDatasets(sourceId));
  handleSafe('fdbv:get_schema', (_e, { sourceId, datasetId }) =>
    svc.getSchema(sourceId, datasetId)
  );
  handleSafe('fdbv:get_tree', (_e, { sourceId, datasetId }) =>
    svc.getTree(sourceId, datasetId)
  );
  handleSafe('fdbv:set_view_mode', (_e, { sourceId, mode }) =>
    svc.setViewMode(sourceId, mode)
  );
  handleSafe(
    'fdbv:start_query',
    (_e, { sourceId, datasetId, filter, tzOffsetSecs, pageSize, sort }) =>
      svc.startQuery(
        sourceId,
        datasetId,
        filter ?? null,
        tzOffsetSecs ?? null,
        pageSize ?? null,
        sort ?? null
      )
  );
  handleSafe('fdbv:fetch_query_page', (_e, { queryId, cursor, limit }) =>
    svc.fetchQueryPage(queryId, cursor ?? null, limit)
  );
  handleSafe('fdbv:count_query', (_e, { queryId }) => svc.countQuery(queryId));
  handleSafe(
    'fdbv:query_page',
    (_e, { sourceId, datasetId, cursor, limit, filter, tzOffsetSecs }) =>
      svc.queryPage(
        sourceId,
        datasetId,
        cursor ?? null,
        limit,
        filter ?? null,
        tzOffsetSecs ?? null
      )
  );
  handleSafe('fdbv:count_dataset', (_e, { sourceId, datasetId, filter, tzOffsetSecs }) =>
    svc.countDataset(sourceId, datasetId, filter ?? null, tzOffsetSecs ?? null)
  );
  handleSafe('fdbv:validate_filter', (_e, { expr, sourceId, datasetId }) =>
    svc.validateFilter(expr, sourceId, datasetId)
  );
  handleSafe('fdbv:cancel_query', (_e, { queryId }) => svc.cancelQuery(queryId));
  handleSafe('fdbv:timestamp_epochs', () => svc.timestampEpochs());
  handleSafe(
    'fdbv:interpret_timestamp',
    (_e, { value, fieldHint, formatHint, manualEpoch, tzOffsetSecs }) =>
      svc.interpretTimestamp(
        value,
        fieldHint ?? null,
        formatHint ?? null,
        manualEpoch ?? null,
        tzOffsetSecs
      )
  );
  handleSafe('fdbv:decode_timestamp_candidates', (_e, { value, tzOffsetSecs }) =>
    svc.decodeTimestampCandidates(value, tzOffsetSecs)
  );
  handleSafe('fdbv:decode_timestamp_value', (_e, { value, epoch, tzOffsetSecs }) =>
    svc.decodeTimestampValue(value, epoch, tzOffsetSecs)
  );
  handleSafe('fdbv:raw_size', (_e, { target }) => svc.rawSize(target));
  handleSafe('fdbv:raw_read_binary', (_e, { target, offset, len }) =>
    svc.rawReadBinary(target, offset, len)
  );
  handleSafe('fdbv:list_pages', (_e, { sourceId, startPage, limit }) =>
    svc.listPages(sourceId, startPage, limit)
  );
  handleSafe('fdbv:read_page', (_e, { sourceId, pageNumber }) =>
    svc.readPage(sourceId, pageNumber)
  );
  handleSafe('fdbv:open_sqlcipher', (_e, { path: filePath, zeroCopy, copyDir, params }) =>
    svc.openSqlcipher(filePath, Boolean(zeroCopy), copyDir ?? null, params)
  );
  handleSafe('fdbv:execute_sql', (_e, { sourceId, sql, limit }) =>
    svc.executeSql(sourceId, sql, limit ?? 1000)
  );
  handleSafe('fdbv:locate_offset', (_e, { sourceId, offset }) =>
    svc.locateOffset(sourceId, offset)
  );
  handleSafe('fdbv:locate_row', (_e, { sourceId, datasetId, rowid }) =>
    svc.locateRow(sourceId, datasetId, rowid)
  );
  handleSafe('fdbv:decode_blob', (_e, { target, maxDepth }) =>
    svc.decodeBlob(target, maxDepth ?? 4)
  );
  handleSafe('fdbv:capabilities', () => svc.capabilities());
  handleSafe('fdbv:recover_deleted', (_e, { sourceId, maxPages, maxResults }) =>
    svc.recoverDeleted(sourceId, maxPages ?? 512, maxResults ?? 500)
  );
  handleSafe('fdbv:recover_deleted_report', (_e, { sourceId, maxPages, maxResults, query }) =>
    svc.recoverDeletedReport(sourceId, maxPages ?? 4096, maxResults ?? 2000, query ?? null)
  );
  handleSafe('fdbv:match_app_profiles', (_e, { sourceId }) =>
    svc.matchAppProfiles(sourceId)
  );
  handleSafe('fdbv:translate_offline', (_e, { req }) => svc.translateOffline(req));
  handleSafe(
    'fdbv:search_log',
    (_e, { sourceId, query, isRegex, ignoreCase, stripAnsi, maxResults }) =>
      svc.searchLog(
        sourceId,
        query,
        Boolean(isRegex),
        Boolean(ignoreCase),
        Boolean(stripAnsi),
        maxResults ?? 5000
      )
  );
  handleSafe(
    'fdbv:read_log_window',
    (_e, { sourceId, byteOffset, lineNoHint, maxLines, stripAnsi }) =>
      svc.readLogWindow(
        sourceId,
        byteOffset ?? 0,
        lineNoHint ?? 1,
        maxLines ?? 40,
        Boolean(stripAnsi)
      )
  );
  handleSafe(
    'fdbv:extract_strings',
    (_e, { target, encoding, minLen, maxResults, startOffset, maxScanBytes }) =>
      svc.extractStrings(
        target,
        encoding ?? 'utf-16le',
        minLen ?? 4,
        maxResults ?? 500,
        startOffset ?? 0,
        maxScanBytes ?? 4 * 1024 * 1024
      )
  );

  const resolvePluginsDir = () => {
    const candidates = [
      path.join(process.resourcesPath || '', 'plugins'),
      path.join(__dirname, '..', '..', 'plugins'),
      path.join(__dirname, '..', 'plugins'),
    ];
    for (const c of candidates) {
      if (c && fs.existsSync(c)) {
        return c;
      }
    }
    return candidates[1];
  };

  handleSafe('fdbv:list_plugins', () => svc.listPlugins(resolvePluginsDir()));
  handleSafe('fdbv:call_plugin', (_e, { pluginId, method, params }) =>
    svc.callPlugin(resolvePluginsDir(), pluginId, method, params ?? {})
  );
  handleSafe('fdbv:get_session_log', (_e, { sourceId }) =>
    svc.getSessionLog(sourceId ?? null)
  );
  handleSafe('fdbv:byte_search', (_e, { target, mode }) => svc.byteSearch(target, mode));
  handleSafe('fdbv:start_byte_search', (_e, { target, mode }) => svc.startByteSearch(target, mode));
  handleSafe('fdbv:search_status', (_e, { searchId }) => svc.searchStatus(searchId));
  handleSafe('fdbv:search_hits', (_e, { searchId, page, pageSize }) =>
    svc.searchHits(searchId, page, pageSize)
  );
  handleSafe('fdbv:cancel_search', (_e, { searchId }) => svc.cancelSearch(searchId));
  handleSafe(
    'fdbv:export_dataset',
    (_e, { sourceId, datasetId, filter, tzOffsetSecs, format, options }) =>
      svc.exportDataset(sourceId, datasetId, filter ?? null, tzOffsetSecs ?? null, format, options)
  );

  handleSafe('fdbv:pick_file', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      title: '选择检材文件（只读打开）',
      properties: ['openFile'],
    });
    if (result.canceled || result.filePaths.length === 0) {
      return null;
    }
    return result.filePaths[0];
  });

  handleSafe('fdbv:pick_save_path', async (_e, { defaultName }) => {
    const result = await dialog.showSaveDialog(mainWindow, {
      title: '选择导出路径',
      defaultPath: defaultName || 'export.csv',
    });
    if (result.canceled || !result.filePath) {
      return null;
    }
    return result.filePath;
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1380,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    title: 'ForensicDB Viewer (只读)',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  // Block unexpected navigations and popup windows (R-03).
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    if (isTrustedAppUrl(targetUrl, DIST_INDEX_PATH, app.isPackaged)) {
      return;
    }
    event.preventDefault();
  });

  const devUrl = process.env.FDBV_DEV_URL;
  if (isAllowedDevUrl(devUrl, app.isPackaged)) {
    mainWindow.loadURL(devUrl);
  } else {
    mainWindow.loadFile(DIST_INDEX_PATH);
  }

  mainWindow.webContents.on('did-fail-load', (_e, code, desc, url) => {
    console.error(`[Electron] did-fail-load (${code}): ${desc} @ ${url}`);
  });

  if (!app.isPackaged) {
    mainWindow.webContents.on('before-input-event', (_event, input) => {
      if (input.key === 'F12' || (input.control && input.shift && input.key.toLowerCase() === 'i')) {
        mainWindow.webContents.toggleDevTools();
      }
    });
  }
}

const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) {
        mainWindow.restore();
      }
      mainWindow.focus();
    }
  });

  app.whenReady().then(() => {
    Menu.setApplicationMenu(null);
    registerIpcHandlers();
    createWindow();

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        createWindow();
      }
    });
  });
}

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
