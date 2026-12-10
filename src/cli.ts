// FortiOS CLI builders for edits made in the UI.
//
// Every builder emits only the attributes that changed, so a push touches
// nothing else. The syntax follows the FortiOS 7.4 CLI reference:
//   config firewall policy / edit <id> / set ... / next / end
//   config system interface / edit "<name>" / set ... / next / end          (global object)
//   config switch-controller managed-switch / edit "<sw>" / config ports /
//     edit "<port>" / set vlan|allowed-vlans|untagged-vlans|... / next / end / next / end
// In multi-VDOM mode, VDOM objects are wrapped in `config vdom` / `edit <vdom>`
// and global objects in `config global`.

import { Interface, Policy, Snapshot, Switch, SwitchPort } from "./api";

/** Quote a value for the FortiOS CLI. */
export function q(v: string): string {
  return `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export function qList(v: string[]): string {
  return v.map(q).join(" ");
}

function indent(lines: string[], n: number): string[] {
  const pad = " ".repeat(n);
  return lines.map((l) => pad + l);
}

/** Wrap per-VDOM config for multi-VDOM FortiGates. */
export function inVdom(snap: Snapshot, vdom: string | null | undefined, lines: string[]): string[] {
  if (!snap.system.vdom_mode) return lines;
  const v = vdom || "root";
  return ["config vdom", `    edit ${q(v)}`, ...indent(lines, 8), "    next", "end"];
}

/** Wrap global config for multi-VDOM FortiGates. */
export function inGlobal(snap: Snapshot, lines: string[]): string[] {
  if (!snap.system.vdom_mode) return lines;
  return ["config global", ...indent(lines, 4), "end"];
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// ----- Firewall policy ------------------------------------------------------

export type PolicyEdit = Partial<Pick<Policy, "name" | "enabled" | "action" | "comments" | "logtraffic" | "nat" | "srcaddr" | "dstaddr" | "service" | "schedule">>;

export interface Built {
  lines: string[];
  /** Problems that would make FortiOS reject the change. Empty = OK. */
  problems: string[];
  /** Notes that don't block the push. */
  notes: string[];
}

export function policyChange(snap: Snapshot, p: Policy, e: PolicyEdit): Built {
  const sets: string[] = [];
  const problems: string[] = [];
  const notes: string[] = [];
  const next = { ...p, ...e };

  if (e.name !== undefined && e.name !== p.name) {
    if (e.name.length > 35) problems.push("Policy names can be at most 35 characters.");
    sets.push(e.name ? `set name ${q(e.name)}` : "unset name");
  }
  if (e.enabled !== undefined && e.enabled !== p.enabled) sets.push(`set status ${e.enabled ? "enable" : "disable"}`);
  if (e.action !== undefined && e.action !== p.action) {
    sets.push(`set action ${e.action}`);
    if (e.action !== "accept" && p.nat) notes.push("NAT and security profiles only apply to accept policies; FortiOS ignores them on deny.");
  }
  if (e.srcaddr !== undefined && !same(e.srcaddr, p.srcaddr)) {
    if (e.srcaddr.length === 0) problems.push("Source address can't be empty.");
    sets.push(`set srcaddr ${qList(e.srcaddr)}`);
  }
  if (e.dstaddr !== undefined && !same(e.dstaddr, p.dstaddr)) {
    if (e.dstaddr.length === 0) problems.push("Destination address can't be empty.");
    if (p.internet_service) problems.push("This policy uses Internet Service as destination; FortiOS won't accept a destination address as well.");
    sets.push(`set dstaddr ${qList(e.dstaddr)}`);
  }
  if (e.service !== undefined && !same(e.service, p.service)) {
    if (e.service.length === 0) problems.push("Service can't be empty.");
    if (p.internet_service) problems.push("Services are set by the Internet Service on this policy.");
    sets.push(`set service ${qList(e.service)}`);
  }
  if (e.schedule !== undefined && e.schedule !== p.schedule) sets.push(`set schedule ${q(e.schedule)}`);
  if (e.nat !== undefined && e.nat !== p.nat) {
    if (next.action !== "accept") problems.push("NAT can only be set on accept policies.");
    sets.push(`set nat ${e.nat ? "enable" : "disable"}`);
  }
  if (e.logtraffic !== undefined && e.logtraffic !== p.logtraffic) {
    if (next.action !== "accept" && e.logtraffic === "utm") problems.push("Deny policies log with 'all' or 'disable' only.");
    sets.push(`set logtraffic ${e.logtraffic}`);
  }
  if (e.comments !== undefined && (e.comments ?? "") !== (p.comments ?? "")) {
    if ((e.comments ?? "").length > 1023) problems.push("Comments can be at most 1023 characters.");
    sets.push(e.comments ? `set comments ${q(e.comments)}` : "unset comments");
  }
  if (sets.length === 0) return { lines: [], problems, notes };
  const body = ["config firewall policy", `    edit ${p.id}`, ...indent(sets, 8), "    next", "end"];
  return { lines: inVdom(snap, p.vdom, body), problems, notes };
}

// ----- Interface ------------------------------------------------------------

export type InterfaceEdit = Partial<Pick<Interface, "alias" | "description" | "allowaccess" | "status_up" | "role">>;

export function interfaceChange(snap: Snapshot, i: Interface, e: InterfaceEdit): Built {
  const sets: string[] = [];
  const problems: string[] = [];
  const notes: string[] = [];
  if (e.alias !== undefined && (e.alias ?? "") !== (i.alias ?? "")) {
    if ((e.alias ?? "").length > 25) problems.push("Interface aliases can be at most 25 characters.");
    sets.push(e.alias ? `set alias ${q(e.alias)}` : "unset alias");
  }
  if (e.description !== undefined && (e.description ?? "") !== (i.description ?? "")) {
    sets.push(e.description ? `set description ${q(e.description)}` : "unset description");
  }
  if (e.allowaccess !== undefined && !same([...e.allowaccess].sort(), [...i.allowaccess].sort())) {
    sets.push(e.allowaccess.length ? `set allowaccess ${e.allowaccess.join(" ")}` : "unset allowaccess");
    const lost = i.allowaccess.filter((a) => (a === "https" || a === "ssh") && !e.allowaccess!.includes(a));
    if (lost.length) notes.push(`Removing ${lost.join(" and ")} can lock you out if you manage the FortiGate through ${i.name}.`);
  }
  if (e.status_up !== undefined && e.status_up !== i.status_up) {
    sets.push(`set status ${e.status_up ? "up" : "down"}`);
    if (!e.status_up) notes.push(`Bringing ${i.name} down stops all traffic on it.`);
  }
  if (e.role !== undefined && e.role !== i.role) sets.push(`set role ${e.role}`);
  if (sets.length === 0) return { lines: [], problems, notes };
  const body = ["config system interface", `    edit ${q(i.name)}`, ...indent(sets, 8), "    next", "end"];
  return { lines: inGlobal(snap, body), problems, notes };
}

// ----- FortiSwitch port -----------------------------------------------------

export type PortEdit = Partial<Pick<SwitchPort, "native_vlan" | "allowed_vlans" | "untagged_vlans" | "allowed_vlans_all" | "security_policy" | "admin_up" | "poe" | "description">>;

function portSets(p: SwitchPort, e: PortEdit, problems: string[]): string[] {
  const sets: string[] = [];
  if (e.description !== undefined && (e.description ?? "") !== (p.description ?? "")) {
    sets.push(e.description ? `set description ${q(e.description)}` : "unset description");
  }
  if (e.native_vlan !== undefined && e.native_vlan !== p.native_vlan && e.native_vlan) sets.push(`set vlan ${q(e.native_vlan)}`);
  const allAll = e.allowed_vlans_all ?? p.allowed_vlans_all;
  if (e.allowed_vlans_all !== undefined && e.allowed_vlans_all !== p.allowed_vlans_all) {
    sets.push(`set allowed-vlans-all ${e.allowed_vlans_all ? "enable" : "disable"}`);
  }
  let allowed = e.allowed_vlans ?? p.allowed_vlans;
  const untagged = e.untagged_vlans ?? p.untagged_vlans;
  // Fortinet: "Any VLAN in the untagged VLAN list must also be a member of the allowed VLAN list."
  const vlanEdit = e.allowed_vlans !== undefined || e.untagged_vlans !== undefined;
  if (!allAll && vlanEdit) {
    const missing = untagged.filter((u) => !allowed.includes(u));
    if (missing.length) allowed = [...allowed, ...missing];
  }
  if (!allAll && vlanEdit && !same(allowed, p.allowed_vlans)) {
    sets.push(allowed.length ? `set allowed-vlans ${qList(allowed)}` : "unset allowed-vlans");
  }
  if (!same(untagged, p.untagged_vlans)) {
    sets.push(untagged.length ? `set untagged-vlans ${qList(untagged)}` : "unset untagged-vlans");
  }
  if (e.security_policy !== undefined && (e.security_policy ?? "") !== (p.security_policy ?? "")) {
    sets.push(e.security_policy ? `set port-security-policy ${q(e.security_policy)}` : "unset port-security-policy");
    if (e.security_policy && p.peer_device) problems.push(`${p.name} is an inter-switch or FortiLink port (${p.peer_device}); 802.1X can't be enabled on it.`);
  }
  if (e.admin_up !== undefined && e.admin_up !== p.admin_up) sets.push(`set status ${e.admin_up ? "up" : "down"}`);
  if (e.poe !== undefined && e.poe !== p.poe && e.poe !== null) sets.push(`set poe-status ${e.poe ? "enable" : "disable"}`);
  return sets;
}

/** Changes for one or more ports on one switch. */
export function portsChange(snap: Snapshot, sw: Switch, edits: { port: SwitchPort; edit: PortEdit }[]): Built {
  const problems: string[] = [];
  const notes: string[] = [];
  const blocks: string[] = [];
  for (const { port, edit } of edits) {
    const sets = portSets(port, edit, problems);
    if (sets.length === 0) continue;
    if (port.peer_device && (edit.admin_up === false || edit.native_vlan !== undefined)) {
      notes.push(`${port.name} connects to ${port.peer_device}. Changing it can cut off the devices behind it.`);
    }
    blocks.push(`edit ${q(port.name)}`, ...indent(sets, 4), "next");
  }
  if (blocks.length === 0) return { lines: [], problems, notes };
  const body = ["config switch-controller managed-switch", `    edit ${q(sw.id)}`, "        config ports", ...indent(blocks, 12), "        end", "    next", "end"];
  return { lines: inVdom(snap, sw.vdom, body), problems, notes };
}

/** Names visible in a VDOM: the VDOM's own plus global ones. */
export function namesIn<T extends { vdom: string | null }>(list: T[], vdom: string | null | undefined): T[] {
  return list.filter((n) => n.vdom === null || !vdom || n.vdom === vdom);
}

/**
 * Edits behind each prepared change, kept for this app session so that a
 * second edit of the same object builds on the first instead of replacing it.
 */
const remembered = new Map<string, unknown>();
export function rememberEdit<T>(label: string, key: string, edit: T | null) {
  if (edit === null) remembered.delete(`${label}|${key}`);
  else remembered.set(`${label}|${key}`, edit);
}
export function recallEdit<T>(label: string, key: string): T | undefined {
  return remembered.get(`${label}|${key}`) as T | undefined;
}
