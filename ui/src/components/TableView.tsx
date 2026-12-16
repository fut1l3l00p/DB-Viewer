import { t } from '../i18n';
import type { CellValue, DatasetSchema, RowData } from '../types';

export interface CellSelection {
  rowIndex: number;
  colIndex: number;
  rowid: number | null;
  value: CellValue;
}

interface TableViewProps {
  schema: DatasetSchema | null;
  rows: RowData[];
  loading: boolean;
  hasMore: boolean;
  canPrev: boolean;
  canNext: boolean;
  pageNumber: number;
  countLabel: string;
  selected: CellSelection | null;
  onSelect: (selection: CellSelection) => void;
  onPrev: () => void;
  onNext: () => void;
  onLoadMore: () => void;
}

function displayCell(value: CellValue): string {
  switch (value.kind) {
    case 'Null':
      return t('table.nullCell');
    case 'Int':
    case 'Float':
      return String(value.value);
    case 'Text':
      return value.value;
    case 'BlobRef':
      return t('table.blobCell', { len: value.value.len });
  }
}

export function TableView({
  schema,
  rows,
  loading,
  hasMore,
  canPrev,
  canNext,
  pageNumber,
  countLabel,
  selected,
  onSelect,
  onPrev,
  onNext,
  onLoadMore,
}: TableViewProps) {
  const fields = schema?.fields ?? [];
  const showRowid = schema?.rowid_column !== null && schema?.rowid_column !== undefined;

  return (
    <div className="table-view">
      <div className="table-scroll">
        {rows.length === 0 && !loading ? (
          <div className="empty-state">{t('table.empty')}</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                {showRowid ? <th className="rowid-col">{t('table.rowid')}</th> : null}
                {fields.map((field) => (
                  <th key={field.name} title={`${field.declared_type} (${field.storage_affinity})`}>
                    <span className="col-name">{field.name}</span>
                    <span className="col-type">{field.declared_type}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, rowIndex) => (
                <tr key={row.rowid ?? `row-${rowIndex}`}>
                  {showRowid ? (
                    <td className="rowid-col mono">{row.rowid ?? t('common.none')}</td>
                  ) : null}
                  {fields.map((field, colIndex) => {
                    const value = row.values[colIndex] ?? { kind: 'Null' as const };
                    const isSelected =
                      selected !== null &&
                      selected.rowIndex === rowIndex &&
                      selected.colIndex === colIndex;
                    return (
                      <td
                        key={field.name}
                        className={`cell cell-${value.kind}${isSelected ? ' cell-selected' : ''}`}
                        onClick={() =>
                          onSelect({
                            rowIndex,
                            colIndex,
                            rowid: row.rowid,
                            value,
                          })
                        }
                      >
                        {displayCell(value)}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {loading ? <div className="loading-overlay">{t('table.loading')}</div> : null}
      </div>
      <div className="pagination-bar">
        <div className="pagination-info">
          <span>{countLabel}</span>
          <span>{t('table.pageInfo', { page: pageNumber, rows: rows.length })}</span>
        </div>
        <div className="pagination-actions">
          <button type="button" onClick={onPrev} disabled={!canPrev || loading}>
            {t('table.prev')}
          </button>
          <button type="button" onClick={onNext} disabled={!canNext || loading}>
            {t('table.next')}
          </button>
          <button type="button" onClick={onLoadMore} disabled={!hasMore || loading}>
            {t('table.loadMore')}
          </button>
        </div>
      </div>
    </div>
  );
}
