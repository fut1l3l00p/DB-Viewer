import { useMemo, useState, type FormEvent } from 'react';

interface AliasDrawerProps {
  aliases: Record<string, string>;
  onSetAlias: (key: string, label: string) => void;
  onRemoveAlias: (key: string) => void;
  onClearAll: () => void;
  onClose: () => void;
  onCopyFilter?: (key: string) => void;
}

export function AliasDrawer({
  aliases,
  onSetAlias,
  onRemoveAlias,
  onClearAll,
  onClose,
  onCopyFilter,
}: AliasDrawerProps) {
  const [newKey, setNewKey] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [search, setSearch] = useState('');

  const entries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return Object.entries(aliases)
      .filter(([k, v]) => !q || k.toLowerCase().includes(q) || v.toLowerCase().includes(q))
      .sort(([a], [b]) => a.localeCompare(b));
  }, [aliases, search]);

  const handleAdd = (event: FormEvent) => {
    event.preventDefault();
    const k = newKey.trim();
    const v = newLabel.trim();
    if (!k || !v) {
      return;
    }
    onSetAlias(k, v);
    setNewKey('');
    setNewLabel('');
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal alias-modal"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="跨库别名便签"
      >
        <div className="modal-header">
          <div>
            <div className="panel-title">跨库别名便签（当前窗口内存）</div>
            <div className="alias-subtitle">
              标记如 <span className="mono">123456@lid → 张三</span>，在当前窗口所有打开的库与表中自动高亮并显示注释，关闭窗口后自动清空。
            </div>
          </div>
          <div className="modal-controls">
            {Object.keys(aliases).length > 0 ? (
              <button type="button" className="btn-ghost" onClick={onClearAll}>
                清空全部
              </button>
            ) : null}
            <button type="button" className="btn-soft" onClick={onClose}>
              关闭
            </button>
          </div>
        </div>

        <div className="form-modal-body">
          <form className="alias-add-form" onSubmit={handleAdd}>
            <input
              type="text"
              className="mono"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              placeholder="原始值 / ID（如 86138xxx@lid）"
              autoFocus
            />
            <input
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder="别名注释（如 张三 / 嫌疑人主号）"
            />
            <button
              type="submit"
              className="btn-accent"
              disabled={!newKey.trim() || !newLabel.trim()}
            >
              添加 / 更新
            </button>
          </form>

          {Object.keys(aliases).length > 3 ? (
            <input
              type="text"
              className="mono"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索已标记的 ID 或别名…"
            />
          ) : null}

          <div className="alias-list">
            {entries.length === 0 ? (
              <div className="empty-state">
                暂无别名记录。也可在任意表格单元格上右键选择「标记别名（跨库高亮）」。
              </div>
            ) : (
              entries.map(([key, label]) => (
                <div key={key} className="alias-row">
                  <span className="alias-key mono" title={key}>
                    {key}
                  </span>
                  <span className="alias-arrow">→</span>
                  <span className="alias-badge">{label}</span>
                  <div className="alias-row-actions">
                    {onCopyFilter ? (
                      <button
                        type="button"
                        className="btn-soft mini-btn"
                        onClick={() => onCopyFilter(key)}
                        title="复制 ID 到剪贴板以便在筛选框或 SQL 控制台使用"
                      >
                        复制 ID
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn-ghost mini-btn"
                      onClick={() => onRemoveAlias(key)}
                    >
                      删除
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
