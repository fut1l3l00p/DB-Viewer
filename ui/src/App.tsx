import { useEffect, useState, type FormEvent } from 'react';

import { api, isTauriRuntime } from './api';
import { HexView, HEX_PAGE_SIZE } from './components/HexView';
import { InspectorPanel, type InspectorSelection } from './components/InspectorPanel';
import { SessionLogModal } from './components/SessionLogModal';
import { StatusBar } from './components/StatusBar';
import { TableView, type CellSelection } from './components/TableView';
import { TreeView } from './components/TreeView';
import { t } from './i18n';
import type {
  CountResult,
  DatasetSchema,
  DatasetSummary,
  HashState,
  RawTarget,
  RowData,
  SessionEvent,
  SourceInfo,
  TreeNode,
  VerifyReport,
  ViewMode,
} from './types';

const PAGE_ROWS = 25;
type ViewKind = 'table' | 'tree' | 'hex';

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

  const [tree, setTree] = useState<TreeNode | null>(null);

  const [hexTarget, setHexTarget] = useState<RawTarget | null>(null);
  const [hexOffset, setHexOffset] = useState(0);
  const [hexSize, setHexSize] = useState(0);
  const [hexBytes, setHexBytes] = useState<Uint8Array>(new Uint8Array(0));
  const [hexLoading, setHexLoading] = useState(false);

  const [pathInput, setPathInput] = useState('');
  const [zeroCopy, setZeroCopy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [sessionOpen, setSessionOpen] = useState(false);
  const [sessionScope, setSessionScope] = useState<'current' | 'all'>('current');
  const [sessionEvents, setSessionEvents] = useState<SessionEvent[]>([]);
  const [sessionLoading, setSessionLoading] = useState(false);

  const activeSource = sources.find((source) => source.id === activeSourceId) ?? null;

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

  // Load schema, first page, count and tree for the active dataset.
  useEffect(() => {
    if (!activeSourceId || !activeDatasetId) {
      setSchema(null);
      setRows([]);
      setCount(null);
      setTree(null);
      return;
    }
    const sourceId = activeSourceId;
    const datasetId = activeDatasetId;
    let cancelled = false;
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
    setLoading(true);

    const load = async () => {
      try {
        const [schemaResult, page, countResult] = await Promise.all([
          api.getSchema(sourceId, datasetId),
          api.queryPage(sourceId, datasetId, null, PAGE_ROWS),
          api.countDataset(sourceId, datasetId),
        ]);
        if (cancelled) {
          return;
        }
        setSchema(schemaResult);
        setRows(page.rows);
        setNextCursor(page.next_cursor);
        setHasMore(page.has_more);
        setCount(countResult);
      } catch (loadError) {
        if (!cancelled) {
          setError(t('error.loadFailed', { message: errorMessage(loadError) }));
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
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
      const info = await api.openSource(trimmed, zeroCopy, null);
      const list = await api.listSources();
      setSources(list);
      setActiveSourceId(info.id);
      setPathInput(info.path);
    } catch (openError) {
      setError(t('error.openFailed', { message: errorMessage(openError) }));
    } finally {
      setBusy(false);
    }
  };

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

  const handleCloseSource = async (sourceId: string) => {
    setError(null);
    try {
      const report = await api.closeSource(sourceId);
      const list = await api.listSources();
      setSources(list);
      if (activeSourceId === sourceId) {
        setActiveSourceId(list.length > 0 ? list[0].id : null);
        if (list.length === 0) {
          setPathInput('');
        }
      }
      showVerifyNotice(report);
    } catch (closeError) {
      setError(t('error.operationFailed', { message: errorMessage(closeError) }));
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

  const fetchPage = async (cursor: string | null, mode: 'replace' | 'append') => {
    if (!activeSourceId || !activeDatasetId) {
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const page = await api.queryPage(activeSourceId, activeDatasetId, cursor, PAGE_ROWS);
      setRows((previous) => (mode === 'append' ? [...previous, ...page.rows] : page.rows));
      if (mode === 'replace') {
        setSelectedCell(null);
      }
      setNextCursor(page.next_cursor);
      setHasMore(page.has_more);
    } catch (pageError) {
      setError(t('error.loadFailed', { message: errorMessage(pageError) }));
    } finally {
      setLoading(false);
    }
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

  const inspectorSelection: InspectorSelection | null =
    selectedCell && schema && schema.fields[selectedCell.colIndex]
      ? {
          rowid: selectedCell.rowid,
          column: schema.fields[selectedCell.colIndex],
          value: selectedCell.value,
        }
      : null;

  const hexTargetLabel =
    hexTarget && 'Blob' in hexTarget
      ? t('hex.targetBlob', { id: hexTarget.Blob })
      : t('hex.targetMain');

  return (
    <div className="app">
      <header className="topbar">
        <span className="brand">{t('app.title')}</span>
        <button type="button" onClick={() => void handlePickFile()} disabled={busy}>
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
          <button type="submit" disabled={busy || pathInput.trim().length === 0}>
            {t('top.open')}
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
        <button type="button" onClick={() => void handleVerify()} disabled={!activeSource}>
          {t('top.verify')}
        </button>
        <button type="button" onClick={() => setSessionOpen(true)}>
          {t('top.sessionLog')}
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
              onClick={() => setActiveSourceId(source.id)}
              role="button"
              tabIndex={0}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  setActiveSourceId(source.id);
                }
              }}
            >
              <span className="tab-name">{source.name}</span>
              <span className="tab-format mono">{source.format}</span>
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
        <aside className="sidebar">
          <div className="panel-title">{t('sidebar.title')}</div>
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
                  onClick={() => setActiveDatasetId(dataset.id)}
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

        <main className="center">
          <div className="view-switcher">
            {(['table', 'tree', 'hex'] as ViewKind[]).map((kind) => (
              <button
                key={kind}
                type="button"
                className={view === kind ? 'active' : ''}
                onClick={() => setView(kind)}
                disabled={!activeSource}
              >
                {t(`view.${kind}`)}
              </button>
            ))}
          </div>
          <div className="view-body">
            {!activeSource ? (
              <div className="empty-state">{t('sidebar.empty')}</div>
            ) : view === 'table' ? (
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
              />
            ) : view === 'tree' ? (
              <TreeView tree={tree} loading={loading} />
            ) : (
              <HexView
                targetLabel={hexTargetLabel}
                size={hexSize}
                offset={hexOffset}
                bytes={hexBytes}
                loading={hexLoading}
                onJump={(offset) => setHexOffset(offset)}
                onPrev={() => setHexOffset(Math.max(0, hexOffset - HEX_PAGE_SIZE))}
                onNext={() => setHexOffset(hexOffset + HEX_PAGE_SIZE)}
              />
            )}
          </div>
        </main>

        <InspectorPanel selection={inspectorSelection} onViewBlob={handleViewBlob} />
      </div>

      <StatusBar source={activeSource} />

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
    </div>
  );
}
