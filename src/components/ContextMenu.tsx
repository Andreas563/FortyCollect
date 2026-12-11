import { useEffect } from "react";

export interface MenuItem {
  label: string;
  onClick?: () => void;
  danger?: boolean;
  disabled?: boolean;
  /** A divider line instead of an item. */
  sep?: boolean;
}

export interface MenuState {
  x: number;
  y: number;
  title?: string;
  items: MenuItem[];
}

/** A small right-click menu. Closes on any click, scroll or Escape. */
export function ContextMenu({ m, onClose }: { m: MenuState; onClose: () => void }) {
  useEffect(() => {
    const close = () => onClose();
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("click", close);
    window.addEventListener("blur", close);
    window.addEventListener("resize", close);
    window.addEventListener("keydown", key);
    window.addEventListener("scroll", close, true);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("blur", close);
      window.removeEventListener("resize", close);
      window.removeEventListener("keydown", key);
      window.removeEventListener("scroll", close, true);
    };
  }, [onClose]);
  const h = m.items.length * 30 + (m.title ? 30 : 0);
  const top = Math.min(m.y, window.innerHeight - h - 8);
  const left = Math.min(m.x, window.innerWidth - 240);
  return (
    <div className="ctx-menu" style={{ top, left }} onClick={(e) => e.stopPropagation()} onContextMenu={(e) => e.preventDefault()} role="menu">
      {m.title && <div className="ctx-title">{m.title}</div>}
      {m.items.map((it, i) =>
        it.sep ? (
          <div key={i} className="ctx-sep" />
        ) : (
          <button
            key={i}
            role="menuitem"
            className={`ctx-item ${it.danger ? "ctx-danger" : ""}`}
            disabled={it.disabled}
            onClick={() => {
              onClose();
              it.onClick?.();
            }}
          >
            {it.label}
          </button>
        ),
      )}
    </div>
  );
}
