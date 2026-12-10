import { useMemo, useState } from "react";

/** Pick several names from a known list (addresses, services, VLANs…). */
export function MultiPick({ value, options, onChange, placeholder }: { value: string[]; options: string[]; onChange: (v: string[]) => void; placeholder?: string }) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const ql = q.toLowerCase();
  const matches = useMemo(() => options.filter((o) => !value.includes(o) && o.toLowerCase().includes(ql)).slice(0, 50), [options, value, ql]);
  return (
    <div className="multipick" onBlur={() => setTimeout(() => setOpen(false), 150)}>
      <div className="chips">
        {value.map((v) => (
          <span key={v} className={`chip on ${options.includes(v) ? "" : "chip-unknown"}`} title={options.includes(v) ? "" : "Not found in the configuration"}>
            {v}
            <button className="link" onClick={() => onChange(value.filter((x) => x !== v))} aria-label={`Remove ${v}`}>
              ✕
            </button>
          </span>
        ))}
        <input
          value={q}
          placeholder={placeholder ?? "Add…"}
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setQ(e.target.value);
            setOpen(true);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && matches[0]) {
              onChange([...value, matches[0]]);
              setQ("");
            }
          }}
        />
      </div>
      {open && matches.length > 0 && (
        <div className="multipick-list">
          {matches.map((m) => (
            <button
              key={m}
              onMouseDown={(e) => {
                e.preventDefault();
                onChange([...value, m]);
                setQ("");
              }}
            >
              {m}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Shows what an edit will generate and any problems, with Add / Push buttons. */
export function ChangePreview({
  lines,
  problems,
  notes,
  armed,
  onAdd,
  onPush,
  onReset,
  canPush,
}: {
  lines: string[];
  problems: string[];
  notes: string[];
  armed: boolean;
  onAdd: () => void;
  onPush: () => void;
  onReset: () => void;
  canPush: boolean;
}) {
  if (lines.length === 0 && problems.length === 0) return <p className="muted small">No changes yet.</p>;
  return (
    <div className="change-preview">
      <div className="small muted">CLI for this change</div>
      <pre className="payload small">{lines.join("\n")}</pre>
      {problems.map((p) => (
        <div key={p} className="callout callout-error small">
          {p}
        </div>
      ))}
      {notes.map((p) => (
        <div key={p} className="callout callout-warn small">
          {p}
        </div>
      ))}
      <div className="row">
        <button className="btn btn-small btn-ghost" onClick={onReset}>
          Undo edits
        </button>
        <span className="grow" />
        <button className="btn btn-small" disabled={problems.length > 0 || lines.length === 0} onClick={onAdd}>
          Add to changes
        </button>
        {armed && canPush && (
          <button className="btn btn-small btn-danger" disabled={problems.length > 0 || lines.length === 0} onClick={onPush} title="Push only this change">
            Push this…
          </button>
        )}
      </div>
    </div>
  );
}
