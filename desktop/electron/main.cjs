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

function isAllowedDevUrl(rawUrl) {
  if (!rawUrl || app.isPackaged) {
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

function assertTrustedSender(event) {
  const url = event?.senderFrame?.url || '';
  if (url.startsWith('file://')) {
    return;
  }
  if (!app.isPackaged && isAllowedDevUrl(url)) {
    return;
  }
  throw new Error(`Rejected IPC call from untrusted origin: ${url}`);
}

function registerIpcHandlers() {
  const svc = getService();
  const handleSafe = (channel, handler) => {
    ipcMain.handle(channel, (event, payload) => {
      assertTrustedSender(event);
      return handler(event, payload ?? {});
    });
  };

  handleSafe('fdbv:open_source', (_e, { path: filePath, zeroCopy, copyDir }) =>
    svc.openSource(filePath, Boolean(zeroCopy), copyDir ?? null)
  );
  ipcMain.handle('fdbv:close_source', (_e, { sourceId }) => svc.closeSource(sourceId));
  ipcMain.handle('fdbv:verify_source', (_e, { sourceId }) => svc.verifySource(sourceId));
  ipcMain.handle('fdbv:hash_status', (_e, { sourceId }) => svc.hashStatus(sourceId));
  ipcMain.handle('fdbv:list_sources', () => svc.listSources());
  ipcMain.handle('fdbv:list_datasets', (_e, { sourceId }) => svc.listDatasets(sourceId));
  ipcMain.handle('fdbv:get_schema', (_e, { sourceId, datasetId }) =>
    svc.getSchema(sourceId, datasetId)
  );
  ipcMain.handle('fdbv:get_tree', (_e, { sourceId, datasetId }) =>
    svc.getTree(sourceId, datasetId)
  );
  ipcMain.handle('fdbv:set_view_mode', (_e, { sourceId, mode }) =>
    svc.setViewMode(sourceId, mode)
  );
  ipcMain.handle(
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
  ipcMain.handle('fdbv:count_dataset', (_e, { sourceId, datasetId, filter, tzOffsetSecs }) =>
    svc.countDataset(sourceId, datasetId, filter ?? null, tzOffsetSecs ?? null)
  );
  ipcMain.handle('fdbv:validate_filter', (_e, { expr, sourceId, datasetId }) =>
    svc.validateFilter(expr, sourceId, datasetId)
  );
  ipcMain.handle('fdbv:cancel_query', (_e, { queryId }) => svc.cancelQuery(queryId));
  ipcMain.handle('fdbv:timestamp_epochs', () => svc.timestampEpochs());
  ipcMain.handle(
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
  ipcMain.handle('fdbv:decode_timestamp_candidates', (_e, { value, tzOffsetSecs }) =>
    svc.decodeTimestampCandidates(value, tzOffsetSecs)
  );
  ipcMain.handle('fdbv:decode_timestamp_value', (_e, { value, epoch, tzOffsetSecs }) =>
    svc.decodeTimestampValue(value, epoch, tzOffsetSecs)
  );
  ipcMain.handle('fdbv:raw_size', (_e, { target }) => svc.rawSize(target));
  ipcMain.handle('fdbv:raw_read_binary', (_e, { target, offset, len }) =>
    svc.rawReadBinary(target, offset, len)
  );
  ipcMain.handle('fdbv:list_pages', (_e, { sourceId, startPage, limit }) =>
    svc.listPages(sourceId, startPage, limit)
  );
  ipcMain.handle('fdbv:read_page', (_e, { sourceId, pageNumber }) =>
    svc.readPage(sourceId, pageNumber)
  );
  ipcMain.handle('fdbv:open_sqlcipher', (_e, { path: filePath, zeroCopy, copyDir, params }) =>
    svc.openSqlcipher(filePath, Boolean(zeroCopy), copyDir ?? null, params)
  );
  ipcMain.handle('fdbv:execute_sql', (_e, { sourceId, sql, limit }) =>
    svc.executeSql(sourceId, sql, limit ?? 1000)
  );
  ipcMain.handle('fdbv:locate_offset', (_e, { sourceId, offset }) =>
    svc.locateOffset(sourceId, offset)
  );
  ipcMain.handle('fdbv:locate_row', (_e, { sourceId, datasetId, rowid }) =>
    svc.locateRow(sourceId, datasetId, rowid)
  );
  ipcMain.handle('fdbv:decode_blob', (_e, { target, maxDepth }) =>
    svc.decodeBlob(target, maxDepth ?? 4)
  );
  ipcMain.handle('fdbv:recover_deleted', (_e, { sourceId, maxPages, maxResults }) =>
    svc.recoverDeleted(sourceId, maxPages ?? 512, maxResults ?? 500)
  );
  ipcMain.handle('fdbv:match_app_profiles', (_e, { sourceId }) =>
    svc.matchAppProfiles(sourceId)
  );
  ipcMain.handle('fdbv:translate_offline', (_e, { req }) => svc.translateOffline(req));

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

  ipcMain.handle('fdbv:list_plugins', () => svc.listPlugins(resolvePluginsDir()));
  ipcMain.handle('fdbv:call_plugin', (_e, { pluginId, method, params }) =>
    svc.callPlugin(resolvePluginsDir(), pluginId, method, params ?? {})
  );
  ipcMain.handle('fdbv:get_session_log', (_e, { sourceId }) =>
    svc.getSessionLog(sourceId ?? null)
  );
  ipcMain.handle('fdbv:byte_search', (_e, { target, mode }) => svc.byteSearch(target, mode));
  ipcMain.handle('fdbv:search_hits', (_e, { searchId, page, pageSize }) =>
    svc.searchHits(searchId, page, pageSize)
  );
  ipcMain.handle('fdbv:cancel_search', (_e, { searchId }) => svc.cancelSearch(searchId));
  ipcMain.handle(
    'fdbv:export_dataset',
    (_e, { sourceId, datasetId, filter, tzOffsetSecs, format, options }) =>
      svc.exportDataset(sourceId, datasetId, filter ?? null, tzOffsetSecs ?? null, format, options)
  );

  ipcMain.handle('fdbv:pick_file', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      title: '选择检材文件（只读打开）',
      properties: ['openFile'],
    });
    if (result.canceled || result.filePaths.length === 0) {
      return null;
    }
    return result.filePaths[0];
  });

  ipcMain.handle('fdbv:pick_save_path', async (_e, { defaultName }) => {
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

  // Block unexpected navigations and popup windows (F-04).
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    if (targetUrl.startsWith('file://') || isAllowedDevUrl(targetUrl)) {
      return;
    }
    event.preventDefault();
  });

  const devUrl = process.env.FDBV_DEV_URL;
  if (isAllowedDevUrl(devUrl)) {
    mainWindow.loadURL(devUrl);
  } else {
    mainWindow.loadFile(path.join(__dirname, '..', 'dist', 'index.html'));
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

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
