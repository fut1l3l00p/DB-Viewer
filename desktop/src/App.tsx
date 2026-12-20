import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';

import { api, isTauriRuntime } from './api';
import { createQueryController } from './queryController.mjs';
import { AliasDrawer } from './components/AliasDrawer';
import { AppearanceModal } from './components/AppearanceModal';
import { ByteSearchModal } from './components/ByteSearchModal';
import { ExportModal } from './components/ExportModal';
import { HexView, HEX_PAGE_SIZE } from './components/HexView';
import { InspectorPanel, type InspectorSelection } from './components/InspectorPanel';
import { LogSearchBar } from './components/LogSearchBar';
import { PageExplorerModal } from './components/PageExplorerModal';
import { PluginModal } from './components/PluginModal';
import { SessionLogModal } from './components/SessionLogModal';
import { SqlCipherModal } from './components/SqlCipherModal';
import { SqlConsoleModal } from './components/SqlConsoleModal';
import { StatusBar } from './components/StatusBar';
import { TableView, type CellSelection } from './components/TableView';
import { TreeView } from './components/TreeView';
import { t } from './i18n';
import {
  applyTheme,
  loadLayoutPrefs,
  loadStoredTheme,
  saveLayoutPrefs,
  saveStoredTheme,
  type LayoutPreferences,
  type ThemeDefinition,
} from './theme';
import type {
  CountResult,
  DatasetSchema,
  DatasetSummary,
  FilterValidation,
  HashState,
  HexHighlight,
  RawTarget,
  RowData,
  SessionEvent,
  SortSpec,
  SourceInfo,
  TreeNode,
  VerifyReport,
  ViewMode,
} from './types';

const PAGE_ROWS = 25;
const DEFAULT_TZ_OFFSET_SECS = 28800;
const FILTER_HISTORY_KEY = 'forensic-db.filter-history.v1';
const MAX_FILTER_HISTORY = 8;
type ViewKind = 'table' | 'tree' | 'hex';

function loadFilterHistory(): string[] {
  try {
    const raw = window.localStorage.getItem(FILTER_HISTORY_KEY);
    if (!raw) {
      return [];
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed
      .filter((item): item is string => typeof item === 'string')
      .slice(0, MAX_FILTER_HISTORY);
  } catch {
    return [];
  }
}

function saveFilterHistory(history: string[]): void {
  try {
    window.localStorage.setItem(FILTER_HISTORY_KEY, JSON.stringify(history));
  } catch {
    // Ignore storage failures in restricted webviews.
  }
}

function errorMessage(error: unknown): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

function countLabel(count: CountResult | null): string {
  if (!count) {
    return t('table.countUnknown');
  }
  if (count.is_exact && count.exact !== null) {
    return t('table.countExact', { count: count.exact });
  }
  return t('table.countEstimate', { count: count.estimate });
}

function formatSizeMb(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function baseName(filePath: string): string {
  const parts = filePath.split(/[\\/]/);
  return parts[parts.length - 1] || filePath;
}

export default function App() {
  const [sources, setSources] = useState<SourceInfo[]>([]);
  const [activeSourceId, setActiveSourceId] = useState<string | null>(null);
  const [datasets, setDatasets] = useState<DatasetSummary[]>([]);
  const [activeDatasetId, setActiveDatasetId] = useState<string | null>(null);
  const [schema, setSchema] = useState<DatasetSchema | null>(null);
  const [view, setView] = useState<ViewKind>('table');
  const [reloadToken, setReloadToken] = useState(0);

  const [rows, setRows] = useState<RowData[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [currentCursor, setCurrentCursor] = useState<string | null>(null);
  const [cursorStack, setCursorStack] = useState<(string | null)[]>([]);
  const [count, setCount] = useState<CountResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedCell, setSelectedCell] = useState<CellSelection | null>(null);
  const [filterInput, setFilterInput] = useState('');
  const [appliedFilter, setAppliedFilter] = useState<string | null>(null);
  const [filterValidation, setFilterValidation] = useState<FilterValidation | null>(null);
  const [filterMenuOpen, setFilterMenuOpen] = useState(false);
  const [filterHistory, setFilterHistory] = useState<string[]>(() => loadFilterHistory());
  const [sort, setSort] = useState<SortSpec[]>([]);
  const [tzOffsetSecs, setTzOffsetSecs] = useState(DEFAULT_TZ_OFFSET_SECS);
  const [typeMismatchCount, setTypeMismatchCount] = useState(0);
  const filterInputRef = useRef<HTMLInputElement | null>(null);

  const [tree, setTree] = useState<TreeNode | null>(null);

  const [hexTarget, setHexTarget] = useState<RawTarget | null>(null);
  const [hexOffset, setHexOffset] = useState(0);
  const [hexSize, setHexSize] = useState(0);
  const [hexBytes, setHexBytes] = useState<Uint8Array>(new Uint8Array(0));
  const [hexLoading, setHexLoading] = useState(false);
  const [hexHighlights, setHexHighlights] = useState<HexHighlight[]>([]);

  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [aliasDrawerOpen, setAliasDrawerOpen] = useState(false);

  const [pathInput, setPathInput] = useState('');
  const [zeroCopy, setZeroCopy] = useState(false);
  const [autoLinkCompanions, setAutoLinkCompanions] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [sessionOpen, setSessionOpen] = useState(false);
  const [sessionScope, setSessionScope] = useState<'current' | 'all'>('current');
  const [sessionEvents, setSessionEvents] = useState<SessionEvent[]>([]);
  const [sessionLoading, setSessionLoading] = useState(false);

  const [byteSearchOpen, setByteSearchOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [sqlConsoleOpen, setSqlConsoleOpen] = useState(false);
  const [sqlCipherOpen, setSqlCipherOpen] = useState(false);
  const [buildSupportsSqlcipher, setBuildSupportsSqlcipher] = useState(false);

  useEffect(() => {
    let active = true;
    void api
      .capabilities()
      .then((caps) => {
        if (active) {
          setBuildSupportsSqlcipher(Boolean(caps.supports_sqlcipher));
        }
      })
      .catch(() => {
        if (active) {
          setBuildSupportsSqlcipher(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);
  const [pageExplorerOpen, setPageExplorerOpen] = useState(false);
  const [pageExplorerInitialOffset, setPageExplorerInitialOffset] = useState<number | null>(null);
  const [pluginOpen, setPluginOpen] = useState(false);
  const [isNarrowViewport, setIsNarrowViewport] = useState(
    () => typeof window !== 'undefined' && window.innerWidth <= 960,
  );

  const [theme, setTheme] = useState<ThemeDefinition>(() => loadStoredTheme());
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [layout, setLayout] = useState<LayoutPreferences>(() => loadLayoutPrefs());
  const [draggingPane, setDraggingPane] = useState<'sidebar' | 'inspector' | null>(null);
  const [dragOverFile, setDragOverFile] = useState(false);
  const dragStartRef = useRef<{ x: number; startWidth: number } | null>(null);
  const openPathRef = useRef<(rawPath: string) => Promise<void>>(async () => {});
  const pickFileRef = useRef<() => Promise<void>>(async () => {});

  const handleThemeChange = (next: ThemeDefinition) => {
    setTheme(next);
    applyTheme(next);
    saveStoredTheme(next);
  };

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(max-width: 960px)');
    const onChange = (event: MediaQueryListEvent) => setIsNarrowViewport(event.matches);
    setIsNarrowViewport(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const updateLayout = (patch: Partial<LayoutPreferences>) => {
    setLayout((prev) => {
      const next = { ...prev, ...patch };
      saveLayoutPrefs(next);
      return next;
    });
  };

  useEffect(() => {
    if (!draggingPane) {
      return;
    }
    const handleMove = (event: MouseEvent) => {
      if (!dragStartRef.current) {
        return;
      }
      const delta = event.clientX - dragStartRef.current.x;
      if (draggingPane === 'sidebar') {
        const width = Math.min(380, Math.max(170, dragStartRef.current.startWidth + delta));
        updateLayout({ sidebarWidth: width });
      } else {
        const width = Math.min(440, Math.max(220, dragStartRef.current.startWidth - delta));
        updateLayout({ inspectorWidth: width });
      }
    };
    const handleUp = () => {
      setDraggingPane(null);
      dragStartRef.current = null;
    };
    window.addEventListener('mousemove', handleMove);
    window.addEventListener('mouseup', handleUp);
    return () => {
      window.removeEventListener('mousemove', handleMove);
      window.removeEventListener('mouseup', handleUp);
    };
  }, [draggingPane]);

  // Native file drag-and-drop is handled directly in Electron via HTML5 onDrop +
  // preload `webUtils.getPathForFile` below.

  const activeSource = sources.find((source) => source.id === activeSourceId) ?? null;
  const activeDataset = datasets.find((dataset) => dataset.id === activeDatasetId) ?? null;
  const schemaReady =
    schema !== null &&
    schema.source_id === activeSourceId &&
    schema.dataset_id === activeDatasetId;

  // Bootstrap: load sources and auto-open a synthetic demo source in browser preview.
  useEffect(() => {
    let cancelled = false;
    const bootstrap = async () => {
      try {
        let list = await api.listSources();
        if (!isTauriRuntime && list.length === 0) {
          await api.openSource('demo://synthetic/contacts.db', false, null);
          list = await api.listSources();
        }
        if (cancelled) {
          return;
        }
        setSources(list);
        if (list.length > 0) {
          setActiveSourceId(list[0].id);
          setPathInput(list[0].path);
        }
      } catch (bootstrapError) {
        if (!cancelled) {
          setError(t('error.openFailed', { message: errorMessage(bootstrapError) }));
        }
      }
    };
    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  // Poll background SHA-256 state while any source is pending/computing.
  useEffect(() => {
    const pending = sources.filter((source) => {
      const state = source.hash_state;
      return state === 'Pending' || (typeof state === 'object' && 'Computing' in state);
    });
    if (pending.length === 0) {
      return;
    }
    const timer = window.setTimeout(async () => {
      const updates = await Promise.all(
        pending.map(async (source) => {
          try {
            const state: HashState = await api.hashStatus(source.id);
            return { id: source.id, state };
          } catch {
            return { id: source.id, state: null };
          }
        }),
      );
      setSources((previous) =>
        previous.map((source) => {
          const update = updates.find((item) => item.id === source.id);
          if (!update || !update.state) {
            return source;
          }
          const state = update.state;
          const sha256 =
            typeof state === 'object' && 'Ready' in state ? state.Ready.sha256 : source.sha256;
          return { ...source, hash_state: state, sha256 };
        }),
      );
    }, 600);
    return () => window.clearTimeout(timer);
  }, [sources]);

  // Load dataset list whenever the active source changes.
  useEffect(() => {
    if (!activeSourceId) {
      setDatasets([]);
      setActiveDatasetId(null);
      return;
    }
    const sourceId = activeSourceId;
    let cancelled = false;
    setDatasets([]);
    setActiveDatasetId(null);
    setFilterInput('');
    setAppliedFilter(null);
    setFilterValidation(null);
    setFilterMenuOpen(false);
    setTypeMismatchCount(0);
    setSchema(null);
    setRows([]);
    setNextCursor(null);
    setHasMore(false);
    setCurrentCursor(null);
    setCursorStack([]);
    setCount(null);
    setSelectedCell(null);
    setTree(null);
    setHexTarget(null);
    setHexOffset(0);
    setHexSize(0);
    setHexBytes(new Uint8Array(0));
    setHexHighlights([]);
    setView('table');

    const load = async () => {
      try {
        const list = await api.listDatasets(sourceId);
        if (cancelled) {
          return;
        }
        setDatasets(list);
        if (list.length > 0) {
          setActiveDatasetId(list[0].id);
        }
      } catch (loadError) {
        if (!cancelled) {
          setError(t('error.loadFailed', { message: errorMessage(loadError) }));
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [activeSourceId, reloadToken]);

  // Reset filter & sort state whenever the active source or dataset changes.
  useEffect(() => {
    setFilterInput('');
    setAppliedFilter(null);
    setFilterValidation(null);
    setFilterMenuOpen(false);
    setTypeMismatchCount(0);
    setSort([]);
  }, [activeSourceId, activeDatasetId]);

  // Load schema and tree for the active dataset.
  useEffect(() => {
    if (!activeSourceId || !activeDatasetId) {
      setSchema(null);
      setTree(null);
      return;
    }
    const sourceId = activeSourceId;
    const datasetId = activeDatasetId;
    let cancelled = false;
    setSchema(null);
    setTree(null);
    setSelectedCell(null);

    const load = async () => {
      try {
        const schemaResult = await api.getSchema(sourceId, datasetId);
        if (!cancelled) {
          setSchema(schemaResult);
        }
      } catch (loadError) {
        if (!cancelled) {
          setError(t('error.loadFailed', { message: errorMessage(loadError) }));
        }
      }
      try {
        const treeResult = await api.getTree(sourceId, datasetId);
        if (!cancelled) {
          setTree(treeResult);
        }
      } catch {
        if (!cancelled) {
          setTree(null);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [activeSourceId, activeDatasetId, reloadToken]);

  // Load the active page and row count for the current filter/timezone.
  const queryControllerRef = useRef<ReturnType<typeof createQueryController> | null>(null);
  if (!queryControllerRef.current) {
    queryControllerRef.current = createQueryController(api);
  }

  useEffect(() => {
    const controller = queryControllerRef.current!;
    if (!activeSourceId || !activeDatasetId) {
      controller.beginView();
      setRows([]);
      setNextCursor(null);
      setHasMore(false);
      setCurrentCursor(null);
      setCursorStack([]);
      setCount(null);
      setTypeMismatchCount(0);
      setLoading(false);
      return;
    }
    if (!schemaReady) {
      controller.beginView();
      setLoading(false);
      return;
    }
    const sourceId = activeSourceId;
    const datasetId = activeDatasetId;
    setRows([]);
    setNextCursor(null);
    setHasMore(false);
    setCurrentCursor(null);
    setCursorStack([]);
    setCount(null);
    setSelectedCell(null);
    setTypeMismatchCount(0);
    setLoading(true);

    void controller.loadView(
      {
        sourceId,
        datasetId,
        filter: appliedFilter,
        tzOffsetSecs,
        limit: PAGE_ROWS,
        sort,
      },
      {
        onPage: (page) => {
          setRows(page.rows);
          setNextCursor(page.next_cursor);
          setHasMore(page.has_more);
          setTypeMismatchCount(page.type_mismatch_count ?? 0);
          setLoading(false);
        },
        onCount: (countResult) => {
          setCount(countResult);
        },
        onError: (loadError) => {
          setError(t('error.loadFailed', { message: errorMessage(loadError) }));
          setLoading(false);
        },
      },
    );
    return () => {
      controller.dispose();
    };
  }, [activeSourceId, activeDatasetId, reloadToken, appliedFilter, tzOffsetSecs, schemaReady, sort]);

  // Live debounced filter validation (250ms).
  useEffect(() => {
    if (
      !activeSourceId ||
      !activeDatasetId ||
      !schema ||
      filterInput.trim().length === 0
    ) {
      setFilterValidation(null);
      return;
    }
    const sourceId = activeSourceId;
    const datasetId = activeDatasetId;
    const expr = filterInput;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      api
        .validateFilter(expr, sourceId, datasetId)
        .then((validation) => {
          if (!cancelled) {
            setFilterValidation(validation);
          }
        })
        .catch((validationError) => {
          if (!cancelled) {
            setFilterValidation({
              valid: false,
              pushdown_supported: false,
              diagnostics: [
                {
                  message: errorMessage(validationError),
                  span_start: 0,
                  span_end: expr.length,
                },
              ],
            });
          }
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [filterInput, activeSourceId, activeDatasetId, schema]);

  // Load raw hex bytes for the active target and offset.
  useEffect(() => {
    if (view !== 'hex' || !activeSourceId) {
      return;
    }
    const target: RawTarget = hexTarget ?? { SourceMain: activeSourceId };
    let cancelled = false;
    setHexLoading(true);

    const load = async () => {
      try {
        const size = await api.rawSize(target);
        if (cancelled) {
          return;
        }
        const clamped = size === 0 ? 0 : Math.min(hexOffset, size - 1);
        const remaining = Math.max(0, size - clamped);
        const len = Math.min(HEX_PAGE_SIZE, remaining);
        const bytes = len > 0 ? await api.rawReadBinary(target, clamped, len) : new Uint8Array(0);
        if (cancelled) {
          return;
        }
        setHexSize(size);
        if (clamped !== hexOffset) {
          setHexOffset(clamped);
        }
        setHexBytes(bytes);
      } catch (hexError) {
        if (!cancelled) {
          setError(t('error.loadFailed', { message: errorMessage(hexError) }));
          setHexBytes(new Uint8Array(0));
        }
      } finally {
        if (!cancelled) {
          setHexLoading(false);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [view, activeSourceId, hexTarget, hexOffset]);

  // Load session log events when the modal is open.
  useEffect(() => {
    if (!sessionOpen) {
      return;
    }
    let cancelled = false;
    setSessionLoading(true);
    const sourceFilter = sessionScope === 'all' ? null : activeSourceId;
    api
      .getSessionLog(sourceFilter)
      .then((events) => {
        if (!cancelled) {
          setSessionEvents(events);
        }
      })
      .catch((logError) => {
        if (!cancelled) {
          setError(t('error.loadFailed', { message: errorMessage(logError) }));
        }
      })
      .finally(() => {
        if (!cancelled) {
          setSessionLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [sessionOpen, sessionScope, activeSourceId]);

  const showVerifyNotice = (report: VerifyReport) => {
    const parts = [report.ok ? t('verify.passed') : t('verify.failed')];
    if (report.hash_matches !== null) {
      parts.push(
        t('verify.detailHash', {
          value: report.hash_matches ? t('verify.yes') : t('verify.no'),
        }),
      );
    } else {
      parts.push(
        t('verify.detailHash', {
          value: t('verify.unknown'),
        }),
      );
    }
    parts.push(
      t('verify.detailMtime', {
        value: report.mtime_unchanged ? t('verify.yes') : t('verify.no'),
      }),
    );
    if (report.warnings.length > 0) {
      parts.push(t('verify.warnings', { warnings: report.warnings.join('; ') }));
    }
    setNotice(parts.join(' | '));
  };

  const openPath = async (rawPath: string) => {
    const trimmed = rawPath.trim();
    if (!trimmed) {
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const info = await api.openSource(trimmed, zeroCopy, null, autoLinkCompanions);
      const list = await api.listSources();
      setSources(list);
      setActiveSourceId(info.id);
      setPathInput(info.path);
      const companions = info.companions ?? [];
      if (companions.length > 0) {
        const redirected = info.path.toLowerCase() !== trimmed.toLowerCase();
        setNotice(
          redirected
            ? `检测到 SQLite 伴随文件，已自动关联主库 ${info.name} 并合并加载：${companions.join('、')}`
            : `已自动关联伴随文件（主库 + WAL 视图）：${companions.join('、')}`,
        );
      }
    } catch (openError) {
      setError(t('error.openFailed', { message: errorMessage(openError) }));
    } finally {
      setBusy(false);
    }
  };
  openPathRef.current = openPath;

  const handleOpenSubmit = (event: FormEvent) => {
    event.preventDefault();
    void openPath(pathInput);
  };

  const handlePickFile = async () => {
    try {
      const selected = await api.pickFile();
      if (selected) {
        setPathInput(selected);
        await openPath(selected);
      }
    } catch (pickError) {
      setError(t('error.operationFailed', { message: errorMessage(pickError) }));
    }
  };
  pickFileRef.current = handlePickFile;

  // Global keyboard shortcuts: Ctrl+O / Ctrl+F / Ctrl+Shift+F / Ctrl+E / Escape.
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      const key = event.key.toLowerCase();
      const ctrl = event.ctrlKey || event.metaKey;
      if (ctrl && !event.shiftKey && key === 'o') {
        event.preventDefault();
        void pickFileRef.current();
        return;
      }
      if (ctrl && !event.shiftKey && key === 'f') {
        event.preventDefault();
        filterInputRef.current?.focus();
        return;
      }
      if (ctrl && event.shiftKey && key === 'f') {
        if (activeSource) {
          event.preventDefault();
          setByteSearchOpen(true);
        }
        return;
      }
      if (ctrl && !event.shiftKey && key === 'e') {
        if (activeSource && activeDatasetId) {
          event.preventDefault();
          setExportOpen(true);
        }
        return;
      }
      if (key === 'escape') {
        if (byteSearchOpen || exportOpen || sessionOpen || appearanceOpen) {
          event.preventDefault();
          setByteSearchOpen(false);
          setExportOpen(false);
          setSessionOpen(false);
          setAppearanceOpen(false);
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [activeSource, activeDatasetId, byteSearchOpen, exportOpen, sessionOpen, appearanceOpen]);

  const handleCloseSource = async (sourceId: string) => {
    setError(null);
    try {
      const report = await api.closeSource(sourceId);
      const list = await api.listSources();
      setSources(list);
      if (activeSourceId === sourceId) {
        setByteSearchOpen(false);
        setExportOpen(false);
        setActiveSourceId(list.length > 0 ? list[0].id : null);
        if (list.length === 0) {
          setPathInput('');
        }
      }
      showVerifyNotice(report);
    } catch (closeError) {
      setError(t('error.operationFailed', { message: errorMessage(closeError) }));
      try {
        const list = await api.listSources();
        setSources(list);
        if (activeSourceId && !list.some((s) => s.id === activeSourceId)) {
          setByteSearchOpen(false);
          setExportOpen(false);
          setActiveSourceId(list.length > 0 ? list[0].id : null);
          if (list.length === 0) {
            setPathInput('');
          }
        }
      } catch {
        // Keep primary closeError visible if listSources refresh also fails.
      }
    }
  };

  const handleVerify = async () => {
    if (!activeSource) {
      return;
    }
    setError(null);
    try {
      const report = await api.verifySource(activeSource.id);
      showVerifyNotice(report);
      const list = await api.listSources();
      setSources(list);
    } catch (verifyError) {
      setError(t('error.verifyFailed', { message: errorMessage(verifyError) }));
    }
  };

  const handleViewModeChange = async (mode: ViewMode) => {
    if (!activeSource || activeSource.view_mode === mode) {
      return;
    }
    setError(null);
    try {
      const updated = await api.setViewMode(activeSource.id, mode);
      setSources((previous) =>
        previous.map((source) => (source.id === updated.id ? updated : source)),
      );
      setReloadToken((value) => value + 1);
    } catch (modeError) {
      setError(t('error.operationFailed', { message: errorMessage(modeError) }));
    }
  };

  const fetchPage = async (
    cursor: string | null,
    mode: 'replace' | 'append',
    filterOverride?: string | null,
  ) => {
    if (!activeSourceId || !activeDatasetId) {
      return;
    }
    const controller = queryControllerRef.current!;
    const effectiveFilter = filterOverride !== undefined ? filterOverride : appliedFilter;
    setLoading(true);
    setError(null);
    await controller.fetchPage(
      {
        sourceId: activeSourceId,
        datasetId: activeDatasetId,
        cursor,
        filter: effectiveFilter,
        tzOffsetSecs,
        limit: PAGE_ROWS,
        sort,
      },
      {
        onPage: (page) => {
          setRows((previous) => (mode === 'append' ? [...previous, ...page.rows] : page.rows));
          if (mode === 'replace') {
            setSelectedCell(null);
          }
          setNextCursor(page.next_cursor);
          setHasMore(page.has_more);
          const pageMismatch = page.type_mismatch_count ?? 0;
          setTypeMismatchCount((previous) =>
            mode === 'append' ? previous + pageMismatch : pageMismatch,
          );
        },
        onError: (pageError) => {
          setError(t('error.loadFailed', { message: errorMessage(pageError) }));
        },
        onFinally: () => {
          setLoading(false);
        },
      },
    );
  };

  const resetPaging = () => {
    setCurrentCursor(null);
    setCursorStack([]);
    setSelectedCell(null);
  };

  const rememberFilter = (expr: string) => {
    setFilterHistory((previous) => {
      const next = [expr, ...previous.filter((item) => item !== expr)].slice(
        0,
        MAX_FILTER_HISTORY,
      );
      saveFilterHistory(next);
      return next;
    });
  };

  const applyFilter = (candidate?: string) => {
    const expr = (candidate ?? filterInput).trim();
    if (candidate !== undefined) {
      setFilterInput(candidate);
    }
    setFilterMenuOpen(false);
    if (!expr) {
      resetPaging();
      setFilterValidation(null);
      setTypeMismatchCount(0);
      setAppliedFilter(null);
      setNotice(t('filter.cleared'));
      return;
    }
    if (
      candidate === undefined &&
      filterValidation !== null &&
      !filterValidation.valid
    ) {
      return;
    }
    rememberFilter(expr);
    setTypeMismatchCount(0);
    resetPaging();
    if (expr === appliedFilter) {
      void fetchPage(null, 'replace', expr);
    } else {
      setAppliedFilter(expr);
    }
  };

  const clearFilter = () => {
    setFilterInput('');
    setFilterValidation(null);
    setFilterMenuOpen(false);
    setTypeMismatchCount(0);
    resetPaging();
    if (appliedFilter !== null) {
      setAppliedFilter(null);
    }
    setNotice(t('filter.cleared'));
  };

  const handleFilterKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      applyFilter();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      setFilterMenuOpen(false);
      event.currentTarget.blur();
    }
  };

  const insertFieldSuggestion = (fieldName: string) => {
    const match = /([A-Za-z_][A-Za-z0-9_]*)?$/.exec(filterInput);
    const start = match ? filterInput.length - match[0].length : filterInput.length;
    setFilterInput(`${filterInput.slice(0, start)}${fieldName} `);
    setFilterValidation(null);
    setFilterMenuOpen(false);
    filterInputRef.current?.focus();
  };

  const handleTzOffsetChange = (offsetSecs: number) => {
    if (offsetSecs === tzOffsetSecs) {
      return;
    }
    setTzOffsetSecs(offsetSecs);
    resetPaging();
  };

  const handlePrev = () => {
    if (cursorStack.length === 0) {
      return;
    }
    const stack = [...cursorStack];
    const previousCursor = stack.pop() ?? null;
    setCursorStack(stack);
    setCurrentCursor(previousCursor);
    void fetchPage(previousCursor, 'replace');
  };

  const handleNext = () => {
    if (!nextCursor) {
      return;
    }
    setCursorStack((previous) => [...previous, currentCursor]);
    setCurrentCursor(nextCursor);
    void fetchPage(nextCursor, 'replace');
  };

  const handleLoadMore = () => {
    if (!hasMore || !nextCursor) {
      return;
    }
    void fetchPage(nextCursor, 'append');
  };

  const handleViewBlob = (blobId: string) => {
    setHexTarget({ Blob: blobId });
    setHexOffset(0);
    setView('hex');
  };

  const handleJumpToHex = (target: RawTarget, offset: number, highlights?: HexHighlight[]) => {
    setByteSearchOpen(false);
    setHexTarget(target);
    setHexOffset(offset);
    if (highlights !== undefined) {
      setHexHighlights(highlights);
    }
    setView('hex');
  };

  const handleSetAlias = (key: string, label: string) => {
    setAliases((prev) => ({ ...prev, [key]: label }));
    setNotice(`已标记跨库别名：${key} → ${label}（仅当前窗口生效）`);
  };

  const handleRemoveAlias = (key: string) => {
    setAliases((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const resolveRowOffset = async (
    row: RowData,
    rawOffset: number | null,
  ): Promise<number | null> => {
    if (!activeSource) {
      return null;
    }
    if (rawOffset !== null) {
      return rawOffset;
    }
    if (row.rowid !== null && activeDatasetId && activeSource.format === 'sqlite') {
      const located = await api.locateRow(activeSource.id, activeDatasetId, row.rowid);
      return located.offset;
    }
    return null;
  };

  const handleJumpRowToHex = (row: RowData, rawOffset: number | null) => {
    if (!activeSource) {
      return;
    }
    void resolveRowOffset(row, rawOffset)
      .then((offset) => {
        if (offset !== null) {
          handleJumpToHex({ SourceMain: activeSource.id }, offset);
        }
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : String(err));
      });
  };

  const handleJumpRowToPage = (row: RowData, rawOffset: number | null) => {
    if (!activeSource) {
      return;
    }
    void resolveRowOffset(row, rawOffset)
      .then((offset) => {
        if (offset !== null) {
          setPageExplorerInitialOffset(offset);
          setPageExplorerOpen(true);
        }
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : String(err));
      });
  };

  const handleSelectDataset = (datasetId: string) => {
    setFilterInput('');
    setAppliedFilter(null);
    setFilterValidation(null);
    setFilterMenuOpen(false);
    setTypeMismatchCount(0);
    setActiveDatasetId(datasetId);
  };

  const inspectorSelection: InspectorSelection | null = (() => {
    if (!selectedCell || !schema || !Array.isArray(schema.fields) || !schema.fields[selectedCell.colIndex]) {
      return null;
    }
    let tombstoneContext: InspectorSelection['tombstoneContext'] = null;
    if (
      activeSource &&
      activeSource.format === 'sqlite' &&
      activeDatasetId === 'ACHANGE' &&
      rows[selectedCell.rowIndex]
    ) {
      const row = rows[selectedCell.rowIndex];
      const findNum = (colName: string): number | null => {
        const idx = schema.fields.findIndex((f) => f.name.toUpperCase() === colName);
        if (idx < 0) return null;
        const c = row.values[idx];
        return c && (c.kind === 'Int' || c.kind === 'Float') ? Number(c.value) : null;
      };
      const entityPk = findNum('ZENTITYPK');
      const changeType = findNum('ZCHANGETYPE');
      const entityId = findNum('ZENTITY') ?? findNum('ZCHANGEDENTITY');
      if (entityPk !== null && (changeType === 2 || schema.fields.some((f) => f.name.toUpperCase().startsWith('ZTOMBSTONE')))) {
        const tombstoneValues: Array<{ name: string; value: string }> = [];
        schema.fields.forEach((f, idx) => {
          if (f.name.toUpperCase().startsWith('ZTOMBSTONE')) {
            const c = row.values[idx];
            if (c && c.kind !== 'Null') {
              const valStr =
                c.kind === 'BlobRef'
                  ? c.value.preview_hex
                  : String(c.value);
              tombstoneValues.push({ name: f.name, value: valStr });
            }
          }
        });
        tombstoneContext = {
          sourceId: activeSource.id,
          entityId,
          entityPk,
          changeType,
          tombstoneValues,
        };
      }
    }
    return {
      rowid: selectedCell.rowid,
      column: schema.fields[selectedCell.colIndex],
      value: selectedCell.value,
      tombstoneContext,
    };
  })();

  const hexTargetLabel =
    hexTarget && 'Blob' in hexTarget
      ? t('hex.targetBlob', { id: hexTarget.Blob })
      : hexTarget && 'SourceWal' in hexTarget
        ? t('hex.targetWal')
        : t('hex.targetMain');

  const filterInvalid =
    filterInput.trim().length > 0 &&
    filterValidation !== null &&
    !filterValidation.valid;
  const lastFilterTokenMatch = /([A-Za-z_][A-Za-z0-9_]*)?$/.exec(filterInput);
  const lastFilterToken = lastFilterTokenMatch?.[0] ?? '';
  const fieldSuggestions =
    schema && Array.isArray(schema.fields)
      ? schema.fields
          .filter((item) =>
            lastFilterToken.length === 0
              ? true
              : item.name.toLowerCase().startsWith(lastFilterToken.toLowerCase()),
          )
          .slice(0, 12)
      : [];

  return (
    <div
      className="app"
      onDragOver={(event) => {
        event.preventDefault();
        setDragOverFile(true);
      }}
      onDragLeave={(event) => {
        if (event.currentTarget === event.target) {
          setDragOverFile(false);
        }
      }}
      onDrop={(event) => {
        event.preventDefault();
        setDragOverFile(false);
        if (isTauriRuntime && window.forensicApi) {
          const files = Array.from(event.dataTransfer.files);
          const rawPaths = files
            .map((file) => window.forensicApi!.getPathForFile(file))
            .filter((p): p is string => Boolean(p));
          // Deduplicate SQLite `-wal`/`-shm`/`-journal` companions only when autoLinkCompanions is enabled.
          const dedupedPaths: string[] = [];
          if (autoLinkCompanions) {
            const normalizedSet = new Set(rawPaths.map((p) => p.toLowerCase()));
            const seen = new Set<string>();
            for (const filePath of rawPaths) {
              const stripped = filePath.replace(/-(wal|shm|journal)$/i, '');
              const target =
                stripped !== filePath && normalizedSet.has(stripped.toLowerCase())
                  ? stripped
                  : filePath;
              const key = target.toLowerCase();
              if (!seen.has(key)) {
                seen.add(key);
                dedupedPaths.push(target);
              }
            }
          } else {
            dedupedPaths.push(...rawPaths);
          }
          for (const filePath of dedupedPaths) {
            void openPathRef.current(filePath);
          }
        } else {
          setNotice(t('drop.browserFallback'));
        }
      }}
    >
      <header className="topbar glass-panel">
        <span className="brand">
          <span className="brand-dot" aria-hidden="true" />
          <span>{t('app.title')}</span>
        </span>
        <button
          type="button"
          className={`icon-toggle${!layout.sidebarCollapsed ? ' active' : ''}`}
          title={t('top.toggleSidebar')}
          onClick={() => updateLayout({ sidebarCollapsed: !layout.sidebarCollapsed })}
        >
          ◧
        </button>
        <button
          type="button"
          className="btn-accent"
          onClick={() => void handlePickFile()}
          disabled={busy}
        >
          {t('top.openFile')}
        </button>
        <form className="open-form" onSubmit={handleOpenSubmit}>
          <input
            type="text"
            className="path-input mono"
            value={pathInput}
            onChange={(event) => setPathInput(event.target.value)}
            placeholder={t('top.pathPlaceholder')}
          />
          <button
            type="submit"
            className="btn-soft"
            disabled={busy || pathInput.trim().length === 0}
          >
            {t('top.open')}
          </button>
          <button
            type="button"
            className="btn-soft"
            onClick={() => setSqlCipherOpen(true)}
            disabled={busy}
            title="打开 SQLCipher 加密 SQLite 数据库"
          >
            解密 SQLite
          </button>
        </form>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={zeroCopy}
            onChange={(event) => setZeroCopy(event.target.checked)}
          />
          <span>{t('top.zeroCopy')}</span>
        </label>
        <label
          className="checkbox-label"
          title="开启时打开/拖入 -wal/-shm/-journal 会自动关联同目录主库合并查看；取消勾选后可单独只看单个 -wal 或 -shm 原文件"
        >
          <input
            type="checkbox"
            checked={autoLinkCompanions}
            onChange={(event) => setAutoLinkCompanions(event.target.checked)}
          />
          <span>自动关联 WAL/SHM</span>
        </label>
        <span className="topbar-divider" aria-hidden="true" />
        <label className="viewmode-label">
          <span>{t('top.viewModeLabel')}</span>
          <select
            value={activeSource?.view_mode ?? 'MainWithWal'}
            onChange={(event) => void handleViewModeChange(event.target.value as ViewMode)}
            disabled={!activeSource || !activeSource.capabilities.supports_wal_views}
          >
            <option value="MainWithWal">{t('top.mainWithWal')}</option>
            <option value="MainOnly">{t('top.mainOnly')}</option>
          </select>
        </label>
        <button
          type="button"
          className="btn-soft"
          onClick={() => void handleVerify()}
          disabled={!activeSource}
        >
          {t('top.verify')}
        </button>
        <button
          type="button"
          className="btn-soft"
          onClick={() => setByteSearchOpen(true)}
          disabled={!activeSource}
        >
          {t('top.byteSearch')}
        </button>
        <button
          type="button"
          className="btn-soft"
          onClick={() => setSqlConsoleOpen(true)}
          disabled={!activeSource || activeSource.format !== 'sqlite'}
        >
          SQL 控制台
        </button>
        <button
          type="button"
          className="btn-soft"
          onClick={() => setPageExplorerOpen(true)}
          disabled={!activeSource || activeSource.format !== 'sqlite'}
        >
          页结构/反查
        </button>
        <button
          type="button"
          className="btn-soft"
          onClick={() => setPluginOpen(true)}
          disabled={!activeSource}
        >
          插件/时间线
        </button>
        <button
          type="button"
          className={`btn-soft${Object.keys(aliases).length > 0 ? ' active' : ''}`}
          onClick={() => setAliasDrawerOpen(true)}
          title="查看与管理当前窗口的跨库别名便签（如 @lid → 人名）"
        >
          别名便签{Object.keys(aliases).length > 0 ? ` (${Object.keys(aliases).length})` : ''}
        </button>
        <button
          type="button"
          className="btn-soft"
          onClick={() => setExportOpen(true)}
          disabled={!activeSource || !activeDatasetId}
        >
          {t('top.export')}
        </button>
        <button type="button" className="btn-soft" onClick={() => setSessionOpen(true)}>
          {t('top.sessionLog')}
        </button>
        <button type="button" className="btn-soft" onClick={() => setAppearanceOpen(true)}>
          {t('top.appearance')}
        </button>
        <button
          type="button"
          className={`icon-toggle${!layout.inspectorCollapsed ? ' active' : ''}`}
          title={t('top.toggleInspector')}
          onClick={() => updateLayout({ inspectorCollapsed: !layout.inspectorCollapsed })}
        >
          ◨
        </button>
      </header>

      {error ? (
        <div className="banner error-banner">
          <span>{error}</span>
          <button type="button" className="banner-close" onClick={() => setError(null)}>
            {t('common.dismiss')}
          </button>
        </div>
      ) : null}
      {notice ? (
        <div className="banner notice-banner">
          <span>{notice}</span>
          <button type="button" className="banner-close" onClick={() => setNotice(null)}>
            {t('common.dismiss')}
          </button>
        </div>
      ) : null}

      <div className="source-tabs">
        {sources.length === 0 ? (
          <span className="tabs-empty">{t('tabs.empty')}</span>
        ) : (
          sources.map((source) => (
            <div
              key={source.id}
              className={`source-tab${source.id === activeSourceId ? ' active' : ''}`}
              onClick={() => {
                setFilterInput('');
                setAppliedFilter(null);
                setFilterValidation(null);
                setFilterMenuOpen(false);
                setTypeMismatchCount(0);
                setActiveSourceId(source.id);
              }}
              role="button"
              tabIndex={0}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  setFilterInput('');
                  setAppliedFilter(null);
                  setFilterValidation(null);
                  setFilterMenuOpen(false);
                  setTypeMismatchCount(0);
                  setActiveSourceId(source.id);
                }
              }}
            >
              <span className="tab-name">{source.name}</span>
              <span className="tab-format mono">{source.format}</span>
              {(source.companions ?? []).map((comp) => {
                const lower = comp.toLowerCase();
                const walSize =
                  lower.endsWith('-wal') && source.wal_size_bytes && source.wal_size_bytes > 0
                    ? ` ${formatSizeMb(source.wal_size_bytes)}`
                    : '';
                const label = lower.endsWith('-wal')
                  ? `+WAL${walSize}`
                  : lower.endsWith('-shm')
                    ? '+SHM'
                    : lower.endsWith('-journal')
                      ? '+JRN'
                      : `+${comp}`;
                return (
                  <span
                    key={comp}
                    className={`tab-companion mono${lower.endsWith('-wal') && source.wal_size_bytes ? ' tab-wal-warn' : ''}`}
                    title={`已自动关联伴随文件: ${comp}${walSize}`}
                  >
                    {label}
                  </span>
                );
              })}
              <button
                type="button"
                className="tab-close"
                title={t('tabs.closeTitle')}
                onClick={(event) => {
                  event.stopPropagation();
                  void handleCloseSource(source.id);
                }}
              >
                ×
              </button>
            </div>
          ))
        )}
      </div>

      <div className="workspace">
        {!layout.sidebarCollapsed && !isNarrowViewport ? (
          <>
            <aside className="sidebar glass-panel" style={{ width: layout.sidebarWidth }}>
              <div className="panel-header-row">
                <div className="panel-title">{t('sidebar.title')}</div>
              </div>
              {!activeSource ? (
                <div className="empty-state">{t('sidebar.empty')}</div>
              ) : datasets.length === 0 ? (
                <div className="empty-state">{t('sidebar.noDatasets')}</div>
              ) : (
                <div className="dataset-list">
                  {datasets.map((dataset) => (
                    <button
                      key={dataset.id}
                      type="button"
                      className={`dataset-item${dataset.id === activeDatasetId ? ' active' : ''}`}
                      onClick={() => handleSelectDataset(dataset.id)}
                    >
                      <span className="dataset-name mono">{dataset.name}</span>
                      <span className="dataset-kind">
                        {t(`sidebar.kind.${dataset.kind}`)}
                        {dataset.row_count_estimate !== null
                          ? ` · ${t('table.countEstimate', { count: dataset.row_count_estimate })}`
                          : ''}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </aside>
            <div
              className={`splitter${draggingPane === 'sidebar' ? ' dragging' : ''}`}
              role="separator"
              aria-orientation="vertical"
              onMouseDown={(event) => {
                dragStartRef.current = { x: event.clientX, startWidth: layout.sidebarWidth };
                setDraggingPane('sidebar');
              }}
            />
          </>
        ) : null}

        <main className="center">
          {activeSource && activeSource.format === 'sqlite' && (activeSource.wal_size_bytes ?? 0) > 0 ? (
            <div className="wal-alert-banner">
              <span>
                <strong>检测到非空 WAL 文件</strong>（{formatSizeMb(activeSource.wal_size_bytes!)}
                ，可能包含历史旧帧与已删除记录）· 当前视图：
                <strong>
                  {activeSource.view_mode === 'MainWithWal' ? '主库 + WAL' : '仅主库'}
                </strong>
              </span>
              <div className="wal-alert-actions">
                {activeSource.view_mode !== 'MainWithWal' ? (
                  <button
                    type="button"
                    className="btn-accent mini-btn"
                    onClick={() => void handleViewModeChange('MainWithWal')}
                  >
                    切到主库 + WAL
                  </button>
                ) : null}
                <button
                  type="button"
                  className="wal-alert-btn mini-btn"
                  onClick={() => setPageExplorerOpen(true)}
                >
                  打开页结构 / 查旧帧
                </button>
              </div>
            </div>
          ) : null}
          {activeSource && (activeSource.sibling_dbs ?? []).length > 0 ? (
            <div className="sibling-dbs-banner">
              <span>同目录检测到关联取证库：</span>
              <div className="sibling-dbs-list">
                {(activeSource.sibling_dbs ?? []).map((sibPath) => (
                  <button
                    key={sibPath}
                    type="button"
                    className="sibling-db-chip mono"
                    onClick={() => void openPath(sibPath)}
                    title={`点击在新标签页中打开 ${sibPath}`}
                  >
                    + {baseName(sibPath)}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
          <div className="center-toolbar">
            <div className="segmented" role="tablist">
              {(['table', 'tree', 'hex'] as ViewKind[]).map((kind) => (
                <button
                  key={kind}
                  type="button"
                  role="tab"
                  aria-selected={view === kind}
                  className={view === kind ? 'active' : ''}
                  onClick={() => setView(kind)}
                  disabled={!activeSource}
                >
                  {t(`view.${kind}`)}
                </button>
              ))}
            </div>
            {(isNarrowViewport || layout.sidebarCollapsed) && activeSource && datasets.length > 0 ? (
              <select
                className="compact-dataset-select mono"
                aria-label={t('sidebar.title')}
                value={activeDatasetId ?? ''}
                onChange={(event) => handleSelectDataset(event.target.value)}
              >
                {datasets.map((dataset) => (
                  <option key={dataset.id} value={dataset.id}>
                    {dataset.name}
                    {dataset.row_count_estimate !== null
                      ? ` (${dataset.row_count_estimate})`
                      : ''}
                  </option>
                ))}
              </select>
            ) : null}
            <div className="filter-slot">
              <div className="filter-box">
                <div className="filter-row">
                  <input
                    ref={filterInputRef}
                    type="text"
                    className={`filter-input mono${filterInvalid ? ' filter-input-invalid' : ''}`}
                    value={filterInput}
                    onChange={(event) => {
                      setFilterInput(event.target.value);
                      setFilterValidation(null);
                      setFilterMenuOpen(true);
                    }}
                    onFocus={() => setFilterMenuOpen(true)}
                    onBlur={() => {
                      window.setTimeout(() => setFilterMenuOpen(false), 150);
                    }}
                    onKeyDown={handleFilterKeyDown}
                    placeholder={t('filter.placeholder')}
                    disabled={!activeSource || !activeDatasetId}
                  />
                  <button
                    type="button"
                    className="btn-soft"
                    onClick={() => applyFilter()}
                    disabled={
                      !activeSource ||
                      !activeDatasetId ||
                      !schema ||
                      filterInput.trim().length === 0 ||
                      filterInvalid
                    }
                  >
                    {t('filter.apply')}
                  </button>
                  <button
                    type="button"
                    className="btn-soft"
                    onClick={clearFilter}
                    disabled={filterInput.length === 0 && appliedFilter === null}
                  >
                    {t('filter.clear')}
                  </button>
                </div>
                {filterInvalid && filterValidation ? (
                  <div className="filter-diagnostics">
                    {filterValidation.diagnostics.map((diagnostic, index) => (
                      <div
                        key={`${diagnostic.span_start}-${diagnostic.span_end}-${index}`}
                        className="filter-diagnostic-item"
                      >
                        <span className="filter-diagnostic-message">
                          {diagnostic.message}
                        </span>
                        <span className="filter-span mono">
                          {t('filter.span', {
                            start: diagnostic.span_start,
                            end: diagnostic.span_end,
                          })}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : null}
                {filterMenuOpen &&
                activeSource &&
                activeDatasetId &&
                (fieldSuggestions.length > 0 || filterHistory.length > 0) ? (
                  <div
                    className="filter-popover"
                    onMouseDown={(event) => event.preventDefault()}
                  >
                    {fieldSuggestions.length > 0 ? (
                      <div className="filter-popover-section">
                        <div className="filter-section-label">{t('filter.fields')}</div>
                        <div className="filter-chips">
                          {fieldSuggestions.map((item) => (
                            <button
                              key={item.name}
                              type="button"
                              className="filter-chip mono"
                              onClick={() => insertFieldSuggestion(item.name)}
                            >
                              {item.name}
                            </button>
                          ))}
                        </div>
                      </div>
                    ) : null}
                    {filterHistory.length > 0 ? (
                      <div className="filter-popover-section">
                        <div className="filter-section-label">{t('filter.history')}</div>
                        <div className="filter-history">
                          {filterHistory.map((item) => (
                            <button
                              key={item}
                              type="button"
                              className="filter-history-item mono"
                              onClick={() => applyFilter(item)}
                            >
                              {item}
                            </button>
                          ))}
                        </div>
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </div>
          </div>
          <div className="view-body">
            {!activeSource ? (
              <div className="empty-state">{t('sidebar.empty')}</div>
            ) : view === 'table' ? (
              <div className="table-view-container">
                {(activeSource.format === 'text_log' || activeSource.format === 'xml') ? (
                  <LogSearchBar
                    sourceId={activeSource.id}
                    sourceName={activeSource.name}
                    onJumpToHex={handleJumpToHex}
                    onNotice={setNotice}
                  />
                ) : null}
                <TableView
                  schema={schema}
                  rows={rows}
                  loading={loading}
                  hasMore={hasMore}
                  canPrev={cursorStack.length > 0}
                  canNext={nextCursor !== null}
                  pageNumber={cursorStack.length + 1}
                  countLabel={countLabel(count)}
                  selected={selectedCell}
                  onSelect={setSelectedCell}
                  onPrev={handlePrev}
                  onNext={handleNext}
                  onLoadMore={handleLoadMore}
                  tzOffsetSecs={tzOffsetSecs}
                  sort={sort}
                  onSortChange={setSort}
                  onJumpRowToHex={handleJumpRowToHex}
                  onJumpRowToPage={activeSource.format === 'sqlite' ? handleJumpRowToPage : undefined}
                  aliases={aliases}
                  onSetAlias={handleSetAlias}
                  onRemoveAlias={handleRemoveAlias}
                  onNotice={setNotice}
                />
              </div>
            ) : view === 'tree' ? (
              <TreeView tree={tree} loading={loading} />
            ) : (
              <HexView
                target={hexTarget}
                targetLabel={hexTargetLabel}
                size={hexSize}
                offset={hexOffset}
                bytes={hexBytes}
                loading={hexLoading}
                highlights={hexHighlights}
                onClearHighlights={() => setHexHighlights([])}
                onSetHighlight={(hl) => setHexHighlights([hl])}
                onJump={(offset) => setHexOffset(offset)}
                onPrev={() => setHexOffset(Math.max(0, hexOffset - HEX_PAGE_SIZE))}
                onNext={() => setHexOffset(hexOffset + HEX_PAGE_SIZE)}
              />
            )}
          </div>
        </main>

        {!layout.inspectorCollapsed ? (
          <>
            <div
              className={`splitter${draggingPane === 'inspector' ? ' dragging' : ''}`}
              role="separator"
              aria-orientation="vertical"
              onMouseDown={(event) => {
                dragStartRef.current = { x: event.clientX, startWidth: layout.inspectorWidth };
                setDraggingPane('inspector');
              }}
            />
            <InspectorPanel
              selection={inspectorSelection}
              onViewBlob={handleViewBlob}
              width={layout.inspectorWidth}
              tzOffsetSecs={tzOffsetSecs}
            />
          </>
        ) : null}
      </div>

      <StatusBar
        source={activeSource}
        tzOffsetSecs={tzOffsetSecs}
        onTzOffsetChange={handleTzOffsetChange}
        typeMismatchCount={typeMismatchCount}
      />

      {sessionOpen ? (
        <SessionLogModal
          events={sessionEvents}
          loading={sessionLoading}
          activeSourceId={activeSourceId}
          scope={sessionScope}
          onScopeChange={setSessionScope}
          onClose={() => setSessionOpen(false)}
        />
      ) : null}

      {appearanceOpen ? (
        <AppearanceModal
          theme={theme}
          onChange={handleThemeChange}
          onClose={() => setAppearanceOpen(false)}
        />
      ) : null}

      {aliasDrawerOpen ? (
        <AliasDrawer
          aliases={aliases}
          onSetAlias={handleSetAlias}
          onRemoveAlias={handleRemoveAlias}
          onClearAll={() => {
            setAliases({});
            setNotice('已清空当前窗口全部跨库别名');
          }}
          onCopyFilter={(key) => {
            void navigator.clipboard
              ?.writeText(key)
              .then(() => setNotice(`已复制 ID：${key}`))
              .catch(() => {});
          }}
          onClose={() => setAliasDrawerOpen(false)}
        />
      ) : null}

      {byteSearchOpen && activeSource ? (
        <ByteSearchModal
          sourceId={activeSource.id}
          onClose={() => setByteSearchOpen(false)}
          onJumpToHex={handleJumpToHex}
        />
      ) : null}

      {sqlCipherOpen ? (
        <SqlCipherModal
          initialPath={pathInput || activeSource?.path || ''}
          supportsSqlcipher={
            activeSource ? activeSource.capabilities.supports_sqlcipher : buildSupportsSqlcipher
          }
          onOpened={(info) => {
            setSqlCipherOpen(false);
            setSources((prev) => [...prev.filter((s) => s.id !== info.id), info]);
            setActiveSourceId(info.id);
            setPathInput(info.path);
          }}
          onClose={() => setSqlCipherOpen(false)}
        />
      ) : null}

      {sqlConsoleOpen && activeSource ? (
        <SqlConsoleModal
          sourceId={activeSource.id}
          sourceName={activeSource.name}
          onClose={() => setSqlConsoleOpen(false)}
        />
      ) : null}

      {pageExplorerOpen && activeSource ? (
        <PageExplorerModal
          sourceId={activeSource.id}
          sourceName={activeSource.name}
          initialOffset={pageExplorerInitialOffset}
          onJumpToHex={handleJumpToHex}
          onClose={() => {
            setPageExplorerOpen(false);
            setPageExplorerInitialOffset(null);
          }}
        />
      ) : null}

      {pluginOpen && activeSource ? (
        <PluginModal activePath={activeSource.path} onClose={() => setPluginOpen(false)} />
      ) : null}

      {exportOpen && activeSource && activeDatasetId ? (
        <ExportModal
          sourceId={activeSource.id}
          datasetId={activeDatasetId}
          datasetName={activeDataset?.name ?? activeDatasetId}
          filter={appliedFilter}
          tzOffsetSecs={tzOffsetSecs}
          onClose={() => setExportOpen(false)}
        />
      ) : null}

      {dragOverFile ? (
        <div className="drop-overlay" aria-live="polite">
          <div className="drop-card">
            <div className="drop-title">{t('drop.title')}</div>
            <div className="drop-subtitle">{t('drop.subtitle')}</div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
