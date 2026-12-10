// Typed wrappers around the Rust commands. The web view has no other way to
// reach the network, the file system or the vault.
import { invoke } from "@tauri-apps/api/core";

export type Mode = { mode: "read_only" } | { mode: "write_armed"; until: string };

export interface HybridPublicKey {
  x25519: string;
  mlkem768: string;
}

export interface AppInfo {
  version: string;
  vault_path: string;
  public_key: HybridPublicKey;
  fingerprint: string;
  crypto_suite: string;
  mode: Mode;
}

export interface DeviceSummary {
  id: string;
  name: string;
  host: string;
  api_port: number;
  ssh_port: number;
  vdom: string | null;
  notes: string;
  ssh_username: string | null;
  has_api_token: boolean;
  has_ssh_password: boolean;
  has_ssh_key: boolean;
  tls_fingerprint: string | null;
  ssh_host_key: string | null;
}

export interface SiteSummary {
  id: string;
  name: string;
  notes: string;
  devices: DeviceSummary[];
}

export interface CustomerSummary {
  id: string;
  name: string;
  notes: string;
  sites: SiteSummary[];
}

/** Secret fields: undefined = keep stored value, "" = remove, text = replace. */
export interface DeviceInput {
  name: string;
  host: string;
  api_port?: number;
  ssh_port?: number;
  vdom?: string;
  notes?: string;
  ssh_username?: string;
  api_token?: string;
  ssh_password?: string;
  ssh_private_key?: string;
}

export type HttpMethod = "POST" | "PUT" | "DELETE";

export type WriteAction =
  | { kind: "api"; method: HttpMethod; path: string; body: unknown | null }
  | { kind: "cli"; lines: string[] };

export interface StagedWrite {
  id: string;
  target: { device_id: string; label: string; host: string; api_port: number; ssh_port: number; ssh_username: string | null };
  action: WriteAction;
  rendered: string;
  digest: string;
  reason: string;
  created_at: string;
  expires_at: string;
}

export type CliClass = { class: "read" } | { class: "write"; why: string };

export type AuditEvent =
  | "write_mode_enabled"
  | "write_mode_disabled"
  | "staged"
  | "confirmed"
  | "cancelled"
  | "rejected"
  | "sent"
  | "failed";

export interface AuditEntry {
  seq: number;
  at: string;
  event: AuditEvent;
  device_id: string | null;
  device_label: string | null;
  staged_id: string | null;
  rendered: string | null;
  digest: string | null;
  detail: string;
}

export interface AuditReport {
  entries: AuditEntry[];
  intact: boolean;
  problems: string[];
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  vaultList: () => invoke<CustomerSummary[]>("vault_list"),
  customerAdd: (name: string, notes = "") => invoke<string>("customer_add", { name, notes }),
  customerUpdate: (id: string, name: string, notes = "") => invoke<void>("customer_update", { id, name, notes }),
  customerDelete: (id: string) => invoke<void>("customer_delete", { id }),
  siteAdd: (customerId: string, name: string, notes = "") => invoke<string>("site_add", { customerId, name, notes }),
  siteUpdate: (id: string, name: string, notes = "") => invoke<void>("site_update", { id, name, notes }),
  siteDelete: (id: string) => invoke<void>("site_delete", { id }),
  deviceAdd: (siteId: string, input: DeviceInput) => invoke<string>("device_add", { siteId, input }),
  deviceUpdate: (id: string, input: DeviceInput) => invoke<void>("device_update", { id, input }),
  deviceDelete: (id: string) => invoke<void>("device_delete", { id }),
  backupExport: (recipient?: HybridPublicKey) => invoke<string | null>("backup_export", { recipient: recipient ?? null }),
  backupImport: () => invoke<boolean>("backup_import"),
  guardMode: () => invoke<Mode>("guard_mode"),
  guardArm: (minutes: number) => invoke<Mode>("guard_arm", { minutes }),
  guardDisarm: () => invoke<Mode>("guard_disarm"),
  cliClassify: (line: string) => invoke<CliClass>("cli_classify", { line }),
  writePending: () => invoke<StagedWrite[]>("write_pending"),
  writeStage: (deviceId: string, action: WriteAction, reason: string) =>
    invoke<StagedWrite>("write_stage", { deviceId, action, reason }),
  writeCancel: (id: string) => invoke<void>("write_cancel", { id }),
  writeConfirm: (id: string, digest: string) =>
    invoke<{ sent: boolean; message: string }>("write_confirm", { id, digest }),
  auditRead: () => invoke<AuditReport>("audit_read"),
};

export function errText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
