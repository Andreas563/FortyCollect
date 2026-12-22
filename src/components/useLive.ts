import { useCallback, useEffect, useRef, useState } from "react";
import { errText, Fetched } from "../api";
import { useTrust } from "./TrustDialog";

/** Read live data from a FortiGate, accepting new certificates on the way. */
export function useLive<T>(deviceId: string | null, label: string) {
  const ask = useTrust();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = useCallback(
    async (fetch: (deviceId: string) => Promise<Fetched<T>>) => {
      if (!deviceId) return;
      setBusy(true);
      setError(null);
      let err: string | null = "Gave up after repeated certificate changes.";
      let got: T | null = null;
      try {
        for (let i = 0; i < 3; i++) {
          const o = await fetch(deviceId);
          if (o.status === "ok") {
            got = o.data;
            err = null;
            break;
          }
          if (o.status === "failed") {
            err = o.message;
            break;
          }
          if (!(await ask(deviceId, label, o))) {
            err = "The FortiGate's identity was not accepted.";
            break;
          }
        }
      } catch (e) {
        err = errText(e);
      }
      if (!alive.current) return;
      if (got) setData(got);
      setError(err);
      setBusy(false);
    },
    [deviceId, label, ask],
  );
  return { data, error, busy, load };
}
