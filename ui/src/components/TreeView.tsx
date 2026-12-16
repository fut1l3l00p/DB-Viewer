import { useState } from 'react';

import { t } from '../i18n';
import type { TreeNode } from '../types';

interface TreeViewProps {
  tree: TreeNode | null;
  loading: boolean;
}

interface TreeNodeProps {
  node: TreeNode;
  depth: number;
}

function TreeNodeRow({ node, depth }: TreeNodeProps) {
  const [expanded, setExpanded] = useState(depth < 2);
  const hasChildren = node.children.length > 0;

  return (
    <>
      <div className="tree-row" style={{ paddingLeft: `${depth * 18 + 8}px` }}>
        <span className="tree-toggle-cell">
          {hasChildren ? (
            <button
              type="button"
              className="tree-toggle"
              onClick={() => setExpanded((value) => !value)}
              title={expanded ? t('tree.collapse') : t('tree.expand')}
            >
              {expanded ? '▾' : '▸'}
            </button>
          ) : (
            <span className="tree-toggle-spacer" />
          )}
          <span className="tree-key mono">{node.key}</span>
        </span>
        <span className="tree-type mono">{node.value_type}</span>
        <span className="tree-value mono" title={node.raw_value ?? node.display_value}>
          {node.display_value}
        </span>
      </div>
      {hasChildren && expanded
        ? node.children.map((child, index) => (
            <TreeNodeRow
              key={`${child.key}-${index}`}
              node={child}
              depth={depth + 1}
            />
          ))
        : null}
    </>
  );
}

export function TreeView({ tree, loading }: TreeViewProps) {
  return (
    <div className="tree-view">
      <div className="tree-header">
        <span className="tree-toggle-cell">{t('tree.key')}</span>
        <span className="tree-type">{t('tree.type')}</span>
        <span className="tree-value">{t('tree.value')}</span>
      </div>
      <div className="tree-scroll">
        {tree ? (
          <TreeNodeRow node={tree} depth={0} />
        ) : loading ? (
          <div className="empty-state">{t('table.loading')}</div>
        ) : (
          <div className="empty-state">{t('tree.empty')}</div>
        )}
      </div>
    </div>
  );
}
