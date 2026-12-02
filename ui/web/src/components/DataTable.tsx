// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useId, useMemo, useState, type ReactNode } from 'react';
import { EmptyState, SkeletonBlock, type ArtName } from './graphics/Art';
import { pageSlice, sortRows, type SortDir } from '../lib/format';

interface Column<T> {
  key: string;
  label: string;
  render?: (row: T) => ReactNode;
  /** Value used for sorting and filtering; defaults to row[key]. Set `sortable: false` to opt out. */
  value?: (row: T) => unknown;
  sortable?: boolean;
}

interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  keyField: (row: T) => string;
  onRowClick?: (row: T) => void;
  empty?: string;
  emptyBody?: string;
  emptyArt?: ArtName;
  /** Next action shown in the empty state (e.g. a create button). */
  emptyAction?: ReactNode;
  loading?: boolean;
  loadingLabel?: string;
  /** Rows per page; the pager and filter box appear only when the list outgrows it. */
  pageSize?: number;
  /** Accessible name for the table. */
  label?: string;
}

const FILTER_THRESHOLD = 8;

export function DataTable<T>({
  columns,
  rows,
  keyField,
  onRowClick,
  empty = 'No records',
  emptyBody,
  emptyArt = 'apps',
  emptyAction,
  loading,
  loadingLabel = 'Loading',
  pageSize = 25,
  label,
}: DataTableProps<T>) {
  const [sort, setSort] = useState<{ key: string; dir: SortDir } | null>(null);
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const filterId = useId();

  const getter = (c: Column<T>) => c.value ?? ((r: T) => (r as Record<string, unknown>)[c.key]);
  const dataCols = columns.filter((c) => c.label);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((r) =>
      dataCols.some((c) => String(getter(c)(r) ?? '').toLowerCase().includes(q)),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, query, columns]);

  const sorted = useMemo(() => {
    const col = sort && columns.find((c) => c.key === sort.key);
    return col && sort ? sortRows(filtered, getter(col), sort.dir) : filtered;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filtered, sort, columns]);

  useEffect(() => setPage(1), [query, sort, rows.length]);

  if (loading) return <SkeletonBlock card label={loadingLabel} rows={3} />;

  if (rows.length === 0) {
    return (
      <div className="card data-table-empty">
        <EmptyState compact art={emptyArt} title={empty} body={emptyBody} actions={emptyAction} />
      </div>
    );
  }

  const view = pageSlice(sorted, page, pageSize);
  const showTools = rows.length > FILTER_THRESHOLD;

  const toggle = (key: string) =>
    setSort((s) => (s?.key !== key ? { key, dir: 'asc' } : s.dir === 'asc' ? { key, dir: 'desc' } : null));

  return (
    <div className="card data-table-wrap">
      {showTools && (
        <div className="data-table-tools">
          <label htmlFor={filterId} className="sr-only">Filter {label ?? 'rows'}</label>
          <input
            id={filterId}
            type="search"
            className="data-table-filter"
            placeholder="Filter…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="data-table-count" role="status">
            {query ? `${filtered.length} of ${rows.length}` : `${rows.length} total`}
          </span>
        </div>
      )}
      <div className="data-table-scroll">
        <table className="data-table" aria-label={label}>
          <thead>
            <tr>
              {columns.map((c) => {
                const canSort = !!c.label && c.sortable !== false;
                const active = sort?.key === c.key ? sort.dir : null;
                return (
                  <th
                    key={c.key}
                    scope="col"
                    aria-sort={active ? (active === 'asc' ? 'ascending' : 'descending') : canSort ? 'none' : undefined}
                  >
                    {!c.label ? (
                      <span className="sr-only">Actions</span>
                    ) : canSort ? (
                      <button type="button" className="th-sort" onClick={() => toggle(c.key)}>
                        {c.label}
                        <span aria-hidden className="th-sort-ind">{active === 'asc' ? '▲' : active === 'desc' ? '▼' : '↕'}</span>
                      </button>
                    ) : (
                      c.label
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {view.rows.map((row) => (
              <tr
                key={keyField(row)}
                onClick={() => onRowClick?.(row)}
                className={onRowClick ? 'is-clickable' : undefined}
              >
                {columns.map((c) => (
                  <td key={c.key}>
                    {c.render ? c.render(row) : String((row as Record<string, unknown>)[c.key] ?? '')}
                  </td>
                ))}
              </tr>
            ))}
            {view.rows.length === 0 && (
              <tr>
                <td colSpan={columns.length} className="data-table-nomatch">
                  Nothing matches “{query}”. <button type="button" className="link-btn" onClick={() => setQuery('')}>Clear filter</button>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {view.pages > 1 && (
        <nav className="data-table-pager" aria-label="Pagination">
          <button type="button" className="btn btn-ghost" disabled={view.page <= 1} onClick={() => setPage(view.page - 1)}>Previous</button>
          <span role="status">Page {view.page} of {view.pages}</span>
          <button type="button" className="btn btn-ghost" disabled={view.page >= view.pages} onClick={() => setPage(view.page + 1)}>Next</button>
        </nav>
      )}
    </div>
  );
}
