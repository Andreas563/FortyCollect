// The two ways the UI reaches the Rust side: Tauri IPC in the desktop app,
// HTTP to the server that delivered the page when running in Docker.
import { invoke } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";
import type { HybridPublicKey } from "./api";

export const isDesktop = "__TAURI_INTERNALS__" in window;

const HEADERS = { "X-FortyCollect": "1" };
let signedOut: () => void = () => undefined;
/** Called when the server says the session is over. */
export function onSignedOut(f: () => void) {
  signedOut = f;
}

async function post(path: string, body: BodyInit | null, type = "application/json"): Promise<Response> {
  let r: Response;
  try {
    r = await fetch(path, { method: "POST", headers: { ...HEADERS, "Content-Type": type }, body, credentials: "same-origin" });
  } catch {
    throw new Error("No answer from the FortyCollect server. Is the container (and your SSH tunnel) running?");
  }
  if (r.ok) return r;
  const text = await r.json().then((j: { error?: string }) => j.error, () => undefined);
  if (r.status === 401) signedOut();
  throw new Error(text ?? `The server answered ${r.status}`);
}

export async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (isDesktop) return invoke<T>("rpc", { cmd, args });
  return (await post("/api/rpc", JSON.stringify({ cmd, args }))).json() as Promise<T>;
}

/** Subscribe to connect progress. Returns the function that stops it. */
export function onProgress(f: (p: { device_id: string; text: string }) => void): () => void {
  if (isDesktop) {
    let off: (() => void) | undefined;
    let stopped = false;
    tauriListen<{ device_id: string; text: string }>("collect-progress", (e) => f(e.payload))
      .then((u) => (stopped ? u() : (off = u)))
      .catch(() => undefined);
    return () => {
      stopped = true;
      off?.();
    };
  }
  const es = new EventSource("/api/events");
  es.addEventListener("collect-progress", (e) => f(JSON.parse((e as MessageEvent<string>).data)));
  return () => es.close();
}

function pickFile(accept: string): Promise<File | null> {
  return new Promise((resolve) => {
    const i = document.createElement("input");
    i.type = "file";
    i.accept = accept;
    i.onchange = () => resolve(i.files?.[0] ?? null);
    i.oncancel = () => resolve(null);
    i.click();
  });
}

/** Returns where the backup went, or null when cancelled. */
export async function backupExport(recipient?: HybridPublicKey): Promise<string | null> {
  if (isDesktop) return invoke<string | null>("backup_export", { recipient: recipient ?? null });
  return download(await (await post("/api/backup-export", JSON.stringify({ recipient: recipient ?? null }))).blob(), "FortyCollect-backup.fcb");
}

function download(blob: Blob, name: string): string {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return `your browser's download folder (${name})`;
}

/** Save the previewed report. Returns where it went, or null when cancelled. */
export async function reportSave(html: string, fileName: string): Promise<string | null> {
  if (isDesktop) return invoke<string | null>("report_save", { html, fileName });
  return download(new Blob([html], { type: "text/html" }), fileName);
}

export async function backupImport(): Promise<boolean> {
  if (isDesktop) return invoke<boolean>("backup_import");
  const f = await pickFile(".fcb");
  if (!f) return false;
  await post("/api/backup-import", f, "application/octet-stream");
  return true;
}

export async function configImport(): Promise<string | null> {
  if (isDesktop) return invoke<string | null>("config_import");
  const f = await pickFile(".conf,.cfg,.txt");
  if (!f) return null;
  return (await post(`/api/config-import?label=${encodeURIComponent(f.name)}`, f, "application/octet-stream")).json() as Promise<string>;
}

export interface UpdateStatus {
  enabled: boolean;
  kind: "setup" | "msi" | "portable" | "other";
  auto: boolean;
}
export interface AvailableUpdate {
  version: string;
  notes: string;
}

/** One-click update, desktop app only. */
export const updater = {
  status: () => invoke<UpdateStatus>("update_status"),
  setAuto: (on: boolean) => invoke<void>("update_set_auto", { on }),
  check: () => invoke<AvailableUpdate | null>("update_check"),
  /** The app closes and starts again when this succeeds. */
  install: async (onPercent: (n: number) => void): Promise<void> => {
    const off = await tauriListen<{ percent: number }>("update-progress", (e) => onPercent(e.payload.percent));
    try {
      await invoke<void>("update_install");
    } finally {
      off();
    }
  },
};

export interface ServerState {
  needs_setup: boolean;
  signed_in: boolean;
  min_passphrase: number;
}

export const server = {
  state: async (): Promise<ServerState> => {
    const r = await fetch("/api/state", { credentials: "same-origin" });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error ?? `The server answered ${r.status}`);
    return r.json();
  },
  setup: (passphrase: string) => post("/api/setup", JSON.stringify({ passphrase })),
  login: (passphrase: string) => post("/api/login", JSON.stringify({ passphrase })),
  logout: () => post("/api/logout", "{}"),
  changePassphrase: (current: string, next: string) => post("/api/passphrase", JSON.stringify({ current, next })),
};
