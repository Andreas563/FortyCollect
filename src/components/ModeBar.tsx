import { useEffect, useState } from "react";
import { Mode } from "../api";

interface Props {
  mode: Mode;
  onArm: () => void;
  onDisarm: () => void;
}

export function ModeBar({ mode, onArm, onDisarm }: Props) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  if (mode.mode === "read_only") {
    return (
      <div className="modebar modebar-ro">
        <span className="dot dot-ok" /> Read-only
        <button className="btn btn-small btn-ghost" onClick={onArm}>
          Enable write mode…
        </button>
      </div>
    );
  }
  const left = Math.max(0, Math.floor((Date.parse(mode.until) - now) / 1000));
  return (
    <div className="modebar modebar-rw">
      <span className="dot dot-danger" /> Write mode · {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")} left
      <button className="btn btn-small" onClick={onDisarm}>
        Back to read-only
      </button>
    </div>
  );
}

export function ArmDialog({ onArm, onClose }: { onArm: (minutes: number) => void; onClose: () => void }) {
  const [minutes, setMinutes] = useState(10);
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal">
        <header>
          <h2>Enable write mode</h2>
        </header>
        <p>
          Write mode lets you confirm staged commands. Each command still opens a pop-up with the exact text before it is
          sent. Write mode turns itself off when the timer runs out.
        </p>
        <label className="field">
          <span>Duration</span>
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {[5, 10, 15, 30].map((m) => (
              <option key={m} value={m}>
                {m} minutes
              </option>
            ))}
          </select>
        </label>
        <footer>
          <button className="btn" onClick={onClose} autoFocus>
            Cancel
          </button>
          <button className="btn btn-danger" onClick={() => onArm(minutes)}>
            Enable for {minutes} min
          </button>
        </footer>
      </div>
    </div>
  );
}
