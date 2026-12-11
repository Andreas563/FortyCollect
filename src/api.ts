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
  | { kind: "cli"; lines: string[]; hold_secs?: number };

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

export interface SendOutcome {
  sent: boolean;
  message: string;
  output: string;
  /** FortiOS error lines found in the CLI output. */
  errors: string[];
}

/** A prepared change. Saved encrypted in the vault until it is pushed or removed. */
export interface Draft {
  id: string;
  device_id: string | null;
  device_label: string;
  /** Edits of the same object share a key and replace each other. */
  key: string;
  title: string;
  lines: string[];
  created_at: string;
  /** Seconds to keep the SSH session open to capture debug output. */
  hold_secs?: number;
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
  | "failed"
  | "identity_pinned";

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
  writeConfirm: (id: string, digest: string) => invoke<SendOutcome>("write_confirm", { id, digest }),
  draftsGet: () => invoke<Draft[]>("drafts_get"),
  draftsSet: (drafts: Draft[]) => invoke<void>("drafts_set", { drafts }),
  auditRead: () => invoke<AuditReport>("audit_read"),
};

export function errText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}

// ----- FortiOS snapshots -----------------------------------------------------

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  evidence: string[];
  fix: string[] | null;
  fix_warning: string | null;
}

export interface Report {
  score: number;
  counts: Partial<Record<Severity, number>>;
  findings: Finding[];
}

export interface Interface {
  name: string;
  vdom: string | null;
  kind: string;
  alias: string | null;
  role: string;
  ip: string | null;
  mode: string;
  allowaccess: string[];
  vlanid: number | null;
  parent: string | null;
  members: string[];
  status_up: boolean;
  description: string | null;
  fortilink: boolean;
  link: boolean | null;
  speed_mbps: number | null;
  rx_bytes: number | null;
  tx_bytes: number | null;
  rx_errors: number | null;
  tx_errors: number | null;
}

export interface Policy {
  id: number;
  seq: number;
  vdom: string | null;
  name: string;
  enabled: boolean;
  action: string;
  srcintf: string[];
  dstintf: string[];
  srcaddr: string[];
  dstaddr: string[];
  service: string[];
  internet_service: boolean;
  users: string[];
  schedule: string;
  nat: boolean;
  logtraffic: string;
  utm: boolean;
  profiles: string[];
  comments: string | null;
  section: string | null;
  hit_count: number | null;
  bytes: number | null;
  last_used: number | null;
}

export interface SwitchPort {
  name: string;
  description: string | null;
  native_vlan: string | null;
  allowed_vlans: string[];
  untagged_vlans: string[];
  allowed_vlans_all: boolean;
  security_policy: string | null;
  admin_up: boolean;
  poe: boolean | null;
  link_up: boolean | null;
  speed: string | null;
  poe_watts: number | null;
  peer_device: string | null;
  peer_is_fortigate: boolean;
  errors: number | null;
}

export interface Switch {
  id: string;
  serial: string;
  model: string;
  description: string | null;
  fortilink: string | null;
  vdom: string | null;
  ports: SwitchPort[];
  online: boolean | null;
  os_version: string | null;
  ip: string | null;
  uplink_to: string | null;
  poe_budget_w: number | null;
  poe_used_w: number | null;
  temperature_c: number | null;
}

export interface Radio {
  id: number;
  band: string;
  mode: string;
  channels: string[];
  width: string | null;
  darrp: boolean;
  auto_power: boolean;
  ssids: string[];
  oper_channel: number | null;
  tx_power_dbm: number | null;
  clients: number | null;
  channel_util_pct: number | null;
  noise_dbm: number | null;
  interfering_aps: number | null;
  tx_retries_pct: number | null;
}

export interface AccessPoint {
  serial: string;
  name: string;
  model: string;
  location: string | null;
  profile: string | null;
  admin_enabled: boolean;
  online: boolean | null;
  ip: string | null;
  os_version: string | null;
  clients: number | null;
  cpu_pct: number | null;
  mem_pct: number | null;
  uptime_s: number | null;
  radios: Radio[];
  switch: string | null;
  switch_port: string | null;
}

export interface Snapshot {
  source: { kind: string; label: string; collected_at: string | null };
  system: {
    hostname: string;
    alias: string | null;
    model_code: string | null;
    model: string | null;
    version: string | null;
    build: string | null;
    timezone: string | null;
    vdom_mode: boolean;
    vdoms: string[];
    admin_https_port: number;
    admin_ssh_port: number;
    admin_timeout_min: number;
    serial: string | null;
  };
  ha: {
    mode: string;
    group_name: string | null;
    hbdev: [string, number][];
    monitor: string[];
    session_pickup: boolean;
    override_enabled: boolean;
    priority: number;
    mgmt_interfaces: boolean;
  } | null;
  interfaces: Interface[];
  policies: Policy[];
  switches: Switch[];
  aps: AccessPoint[];
  ssids: { name: string; ssid: string; security: string; pmf: string; broadcast: boolean; local_bridging: boolean; radius_mac_auth: boolean }[];
  ap_profiles: { name: string; platform: string | null; radios: Radio[] }[];
  vpns: { name: string; interface: string | null; remote_gw: string | null; ike_version: number; proposals: string[]; dhgrp: string[]; kind: string; dpd: string; up: boolean | null }[];
  sdwan: { enabled: boolean; members: string[]; health_checks: string[]; rules: number } | null;
  routing: { static_routes: number; default_routes: number; bgp_as: string | null; bgp_neighbors: number; ospf_areas: string[] };
  objects: { addresses: number; address_groups: number; services: number; service_groups: number; vips: number; ippools: number };
  admins: { name: string; profile: string; trusted_hosts: string[]; two_factor: boolean; remote: boolean; api: boolean }[];
  live: {
    cpu_pct: number | null;
    mem_pct: number | null;
    sessions: number | null;
    session_rate: number | null;
    uptime_s: number | null;
    ha_peers: { hostname: string; serial: string; role: string; priority: number | null }[];
    errors: string[];
  } | null;
  names: ObjectNames;
}

export interface NamedRef {
  name: string;
  vdom: string | null;
}

export interface ObjectNames {
  addresses: NamedRef[];
  address_groups: NamedRef[];
  services: NamedRef[];
  service_groups: NamedRef[];
  schedules: NamedRef[];
  switch_vlans: NamedRef[];
  port_security_policies: NamedRef[];
}

export interface SnapshotView {
  id: string;
  device_id: string | null;
  snapshot: Snapshot;
  report: Report;
}

export interface SnapshotListItem {
  id: string;
  device_id: string | null;
  kind: string;
  label: string;
  hostname: string;
  model: string | null;
  version: string | null;
  collected_at: string | null;
  score: number;
  findings: number;
  high: number;
  switches: number;
  aps: number;
  switches_offline: number;
  aps_offline: number;
  cpu: number | null;
  mem: number | null;
  sessions: number | null;
}

export type TrustIssue =
  | { status: "trust_required"; channel: "https" | "ssh"; fingerprint: string }
  | { status: "identity_changed"; channel: "https" | "ssh"; expected: string; got: string };

export type CollectOutcome =
  | { status: "ok"; snapshot_id: string; warnings: string[] }
  | TrustIssue
  | { status: "failed"; message: string };

export interface Session {
  proto: string;
  src: string;
  sport: number;
  dst: string;
  dport: number;
  srcintf: string;
  dstintf: string;
  policy_id: number | null;
  duration_s: number;
  expiry_s: number;
  sent_bytes: number;
  rcvd_bytes: number;
  sent_pkts: number;
  rcvd_pkts: number;
  nat_src: string | null;
  app: string | null;
  country: string | null;
  user: string | null;
  shaper: string | null;
}

export interface SessionFilter {
  srcaddr?: string | null;
  dstaddr?: string | null;
  dstport?: number | null;
  policyid?: number | null;
  protocol?: string | null;
  count?: number | null;
}

export interface SessionSuggestion {
  severity: string;
  title: string;
  detail: string;
  filter: SessionFilter | null;
}

export interface SessionReport {
  sessions: Session[];
  total_reported: number | null;
  suggestions: SessionSuggestion[];
  top_sources: [string, number, number][];
  top_destinations: [string, number, number][];
  top_ports: [string, number][];
}

export type SessionsOutcome = { status: "ok"; report: SessionReport } | TrustIssue | { status: "failed"; message: string };

export type CliOutcome =
  | { status: "ok"; output: string }
  | { status: "needs_confirmation"; why: string }
  | TrustIssue
  | { status: "failed"; message: string };

export type Fetched<T> = { status: "ok"; data: T } | TrustIssue | { status: "failed"; message: string };

export interface Client {
  mac: string;
  ip: string | null;
  hostname: string | null;
  vendor: string | null;
  os: string | null;
  user: string | null;
  interface: string | null;
  vlan: number | null;
  connection: "wifi" | "wired" | "unknown";
  ssid: string | null;
  ap: string | null;
  band: string | null;
  signal_dbm: number | null;
  switch: string | null;
  port: string | null;
  online: boolean | null;
  sources: string[];
}

export interface ClientsReport {
  clients: Client[];
  errors: string[];
}

export interface LogQuery {
  device: string;
  category: string;
  rows: number;
  start: number;
  filters: string[];
}

export interface LogPage {
  rows: Record<string, unknown>[];
  total: number | null;
  path: string;
}

export interface LldpNeighbor {
  switch: string;
  port: string;
  device: string;
  remote_port: string;
  capability: string;
  kind: "switch" | "fortigate" | "ap" | "unknown";
  known_as: string | null;
}

export interface LldpReport {
  checked: number;
  neighbors: LldpNeighbor[];
  unknown: { name: string; capability: string; looks_like_switch: boolean; links: [string, string, string][] }[];
  issues: { severity: string; switch: string; port: string | null; text: string }[];
  errors: string[];
}

export const net = {
  snapshotList: () => invoke<SnapshotListItem[]>("snapshot_list"),
  snapshotGet: (id: string) => invoke<SnapshotView>("snapshot_get", { id }),
  snapshotRemove: (id: string) => invoke<void>("snapshot_remove", { id }),
  configImport: () => invoke<string | null>("config_import"),
  deviceCollect: (deviceId: string, note?: string) => invoke<CollectOutcome>("device_collect", { deviceId, note: note ?? null }),
  deviceDiagnose: (deviceId: string) => invoke<string>("device_diagnose", { deviceId }),
  revisionsList: (deviceId: string) => invoke<RevisionMeta[]>("revisions_list", { deviceId }),
  revisionDiff: (deviceId: string, from: string, to: string) => invoke<SectionDiff[]>("revision_diff", { deviceId, from, to }),
  revisionText: (deviceId: string, id: string) => invoke<string>("revision_text", { deviceId, id }),
  deviceTrust: (deviceId: string, channel: string, fingerprint: string) => invoke<void>("device_trust", { deviceId, channel, fingerprint }),
  deviceUntrust: (deviceId: string, channel: string) => invoke<void>("device_untrust", { deviceId, channel }),
  sessionsFetch: (deviceId: string, filter: SessionFilter) => invoke<SessionsOutcome>("sessions_fetch", { deviceId, filter }),
  cliRead: (deviceId: string, command: string) => invoke<CliOutcome>("cli_read", { deviceId, command }),
  clientsFetch: (deviceId: string) => invoke<Fetched<ClientsReport>>("clients_fetch", { deviceId }),
  logsFetch: (deviceId: string, query: LogQuery) => invoke<Fetched<LogPage>>("logs_fetch", { deviceId, query }),
  lldpCheck: (deviceId: string) => invoke<Fetched<LldpReport>>("lldp_check", { deviceId }),
  apiSetupStage: (deviceId: string) => invoke<StagedWrite>("api_setup_stage", { deviceId }),
  apiSetupConfirm: (id: string, digest: string) => invoke<ApiSetupOutcome>("api_setup_confirm", { id, digest }),
};

/** Result of creating the read-only API user. The key itself never reaches the UI. */
export interface ApiSetupOutcome {
  ok: boolean;
  message: string;
  output: string;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n == null) return "";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}

export function fmtDuration(s: number | null | undefined): string {
  if (s == null) return "";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

export interface RevisionMeta {
  id: string;
  at: string;
  sha256: string;
  size: number;
  version: string | null;
  source: string;
  note: string;
  summary: string[];
}

export interface FieldChange {
  field: string;
  old: string | null;
  new: string | null;
}

export interface ObjectChange {
  kind: "added" | "removed" | "changed";
  key: string;
  label: string | null;
  fields: FieldChange[];
}

export interface SectionDiff {
  vdom: string | null;
  section: string;
  important: boolean;
  changes: ObjectChange[];
}
