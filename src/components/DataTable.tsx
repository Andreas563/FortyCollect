// A table whose headers can be sorted (click: ↑ then ↓ then off), resized
// (drag the right edge), reordered (drag a header onto another) and hidden.
// The layout is remembered per table in this browser or app.

import { ReactNode, useEffect, useMemo, useRef, useState } from "react";

export interface Column<T> {
  key: string;
  label: string;
  width?: number;
  /** Value used for sorting; numbers sort numerically, everything else alphabetically. */
  sort?: (row: T) => string | number | null | undefined;
  render: (row: T) => ReactNode;
  className?: string;
  hidden?: boolean;
}

interface Layout {
  order: string[];
  widths: Record<string, number>;
  hidden: string[];
  sort: { key: string; dir: 1 | -1 } | null;
}

function load(id: string): Partial<Layout> {
  try {
    return JSON.parse(localStorage.getItem(`table:${id}`) || "{}");
  } catch {
    return {};
  }
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function compare(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0;
  if (a == null || a === "") return 1;
  if (b == null || b === "") return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return collator.compare(String(a), String(b));
}

export function DataTable<T>({
  id,
  columns,
  rows,
  rowKey,
  rowClass,
  onRowClick,
  groupBy,
  groupLabel,
  maxRows = 2000,
  selected,
}: {
  id: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (r: T) => string;
  rowClass?: (r: T) => string;
  onRowClick?: (r: T) => void;
  /** Rows with the same group are shown under a collapsible header (sorting applies inside each group). */
  groupBy?: (r: T) => string;
  groupLabel?: (group: string, rows: T[]) => ReactNode;
  maxRows?: number;
  selected?: string | null;
}) {
  const saved = useMemo(() => load(id), [id]);
  const [order, setOrder] = useState<string[]>(() => {
    const keys = columns.map((c) => c.key);
    const o = (saved.order ?? []).filter((k) => keys.includes(k));
    return [...o, ...keys.filter((k) => !o.includes(k))];
  });
  const [widths, setWidths] = useState<Record<string, number>>(saved.widths ?? {});
  const [hidden, setHidden] = useState<string[]>(saved.hidden ?? columns.filter((c) => c.hidden).map((c) => c.key));
  const [sort, setSort] = useState<Layout["sort"]>(saved.sort ?? null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [menu, setMenu] = useState(false);
  const drag = useRef<string | null>(null);

  useEffect(() => {
    // New columns (e.g. live data arrived) go to the end.
    const keys = columns.map((c) => c.key);
    setOrder((o) => [...o.filter((k) => keys.includes(k)), ...keys.filter((k) => !o.includes(k))]);
  }, [columns]);

  useEffect(() => {
    localStorage.setItem(`table:${id}`, JSON.stringify({ order, widths, hidden, sort }));
  }, [id, order, widths, hidden, sort]);

  const byKey = new Map(columns.map((c) => [c.key, c]));
  const visible = order.map((k) => byKey.get(k)!).filter((c) => c && !hidden.includes(c.key));

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sort) return rows;
    const f = col.sort;
    return rows
      .map((r, i) => [r, i] as const)
      .sort((a, b) => compare(f(a[0]), f(b[0])) * sort.dir || a[1] - b[1])
      .map(([r]) => r);
  }, [rows, sort, columns]);

  const groups: [string, T[]][] = useMemo(() => {
    if (!groupBy) return [["", sorted]];
    // Keep the groups in first-seen order of the unsorted rows (like FortiOS sections).
    const m = new Map<string, T[]>();
    for (const r of rows) {
      const g = groupBy(r);
      if (!m.has(g)) m.set(g, []);
    }
    for (const r of sorted) m.get(groupBy(r))!.push(r);
    return [...m.entries()];
  }, [groupBy, rows, sorted]);

  function clickSort(c: Column<T>) {
    if (!c.sort) return;
    setSort((s) => (!s || s.key !== c.key ? { key: c.key, dir: 1 } : s.dir === 1 ? { key: c.key, dir: -1 } : null));
  }

  function startResize(e: React.MouseEvent, key: string) {
    e.preventDefault();
    e.stopPropagation();
    const th = (e.target as HTMLElement).parentElement!;
    const start = e.clientX;
    const w0 = th.getBoundingClientRect().width;
    const move = (ev: MouseEvent) => setWidths((w) => ({ ...w, [key]: Math.max(40, Math.round(w0 + ev.clientX - start)) }));
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  }

  let shown = 0;
  return (
    <div className="dt-wrap">
      <div className="dt-tools">
        <button className="btn btn-small btn-ghost" onClick={() => setMenu(!menu)} title="Show or hide columns">
          Columns ▾
        </button>
        {(sort || Object.keys(widths).length > 0 || hidden.length > 0) && (
          <button
            className="btn btn-small btn-ghost"
            onClick={() => {
              setSort(null);
              setWidths({});
              setHidden(columns.filter((c) => c.hidden).map((c) => c.key));
              setOrder(columns.map((c) => c.key));
            }}
          >
            Reset layout
          </button>
        )}
        {menu && (
          <div className="dt-menu" onMouseLeave={() => setMenu(false)}>
            {order.map((k) => {
              const c = byKey.get(k);
              if (!c) return null;
              return (
                <label key={k} className="check">
                  <input type="checkbox" checked={!hidden.includes(k)} onChange={() => setHidden((h) => (h.includes(k) ? h.filter((x) => x !== k) : [...h, k]))} />
                  {c.label}
                </label>
              );
            })}
          </div>
        )}
      </div>
      <table className="table dt">
        <colgroup>
          {visible.map((c) => (
            <col key={c.key} style={{ width: widths[c.key] ?? c.width }} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {visible.map((c) => (
              <th
                key={c.key}
                draggable
                onDragStart={() => (drag.current = c.key)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => {
                  const from = drag.current;
                  drag.current = null;
                  if (!from || from === c.key) return;
                  setOrder((o) => {
                    const n = o.filter((k) => k !== from);
                    n.splice(n.indexOf(c.key), 0, from);
                    return n;
                  });
                }}
                className={`${c.sort ? "sortable" : ""} ${sort?.key === c.key ? "sorted" : ""}`}
                onClick={() => clickSort(c)}
                title={c.sort ? "Click to sort, drag to move, drag the edge to resize" : "Drag to move, drag the edge to resize"}
              >
                <span>{c.label}</span>
                {sort?.key === c.key && <span className="sort-ind">{sort.dir === 1 ? " ↑" : " ↓"}</span>}
                <span className="dt-resize" onMouseDown={(e) => startResize(e, c.key)} onClick={(e) => e.stopPropagation()} />
              </th>
            ))}
          </tr>
        </thead>
        {groups.map(([g, list]) => {
          const isOpen = !collapsed.has(g);
          return (
            <tbody key={g || "_"}>
              {groupBy && (
                <tr className="dt-group" onClick={() => setCollapsed((s) => { const n = new Set(s); if (n.has(g)) n.delete(g); else n.add(g); return n; })}>
                  <td colSpan={visible.length}>
                    <span className="muted">{isOpen ? "▾" : "▸"}</span> {groupLabel ? groupLabel(g, list) : g || "(no section)"} <span className="muted small">{list.length}</span>
                  </td>
                </tr>
              )}
              {isOpen &&
                list.map((r) => {
                  if (shown++ >= maxRows) return null;
                  const k = rowKey(r);
                  return (
                    <tr key={k} className={`${rowClass?.(r) ?? ""} ${selected === k ? "selected" : ""} ${onRowClick ? "clickable" : ""}`} onClick={onRowClick ? () => onRowClick(r) : undefined}>
                      {visible.map((c) => (
                        <td key={c.key} className={c.className}>
                          {c.render(r)}
                        </td>
                      ))}
                    </tr>
                  );
                })}
            </tbody>
          );
        })}
      </table>
      {shown > maxRows && <p className="muted small">Showing the first {maxRows} of {rows.length} rows. Filter to narrow down.</p>}
    </div>
  );
}
