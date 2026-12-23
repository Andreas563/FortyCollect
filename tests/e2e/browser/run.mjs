// Drives the real UI against the pretend FortiGates and compares what they
// received with what the pop-ups showed.
import { chromium } from "playwright";
import { readFileSync, writeFileSync } from "node:fs";
import http from "node:http";

const URL_ = "http://localhost:8088";
const PW = "mock-password-1";
const PHRASE = "four random test words";
const NEXT = "another long passphrase";
let failed = 0;
const ok = (cond, what, more = "") => {
  console.log(`${cond ? "ok  " : "FAIL"} ${what}${cond ? "" : ` ${more}`}`);
  if (!cond) failed++;
};
const record = async (host) => (await fetch(`http://${host}:9000/`)).json();
const lines = (t) => t.split("\n").filter((l) => l.trim() && !l.startsWith("#")).map((l) => l.trimEnd());
const raw = (opts, body) =>
  new Promise((res, rej) => {
    const r = http.request({ host: "127.0.0.1", port: 8088, method: "GET", ...opts }, (x) => {
      let b = "";
      x.on("data", (d) => (b += d)).on("end", () => res({ status: x.statusCode, headers: x.headers, body: b }));
    });
    r.on("error", rej);
    if (body) r.write(body);
    r.end();
  });

for (let i = 0; i < 60; i++) {
  if (await fetch(URL_ + "/api/state").then((r) => r.ok, () => false)) break;
  await new Promise((r) => setTimeout(r, 500));
}

// ----- The server without a browser
const J = { "Content-Type": "application/json" };
ok((await raw({ path: "/api/state", headers: { Host: "evil.example" } })).status === 421, "unknown host name refused");
ok((await raw({ path: "/api/rpc", method: "POST", headers: { ...J, Host: "localhost:8088", Origin: "http://localhost:8088", "X-FortyCollect": "1" } }, '{"cmd":"vault_list","args":{}}')).status === 401, "calls without sign-in refused");
ok((await raw({ path: "/api/setup", method: "POST", headers: { ...J, Host: "localhost:8088", Origin: "http://evil.example", "X-FortyCollect": "1" } }, '{"passphrase":"xxxxxxxxxxxxxxxx"}')).status === 403, "request from another site refused");
ok((await raw({ path: "/api/setup", method: "POST", headers: { ...J, Host: "localhost:8088", Origin: "http://localhost:8088" } }, '{"passphrase":"xxxxxxxxxxxxxxxx"}')).status === 403, "request without the header refused");

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, permissions: ["clipboard-read", "clipboard-write"] });
const page = await ctx.newPage();
page.setDefaultTimeout(30000);
// Every short message, with its time, to explain a failed step.
const toasts = [];
const clock = () => new Date().toISOString().slice(11, 23);
page.on("console", (m) => m.text().startsWith("toast:") && toasts.push(`${clock()} ${m.text().slice(6)}`));
const problems = [];
page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
page.on("pageerror", (e) => problems.push(String(e)));
const shot = (n) => page.screenshot({ path: `/out/${n}.png` });
const modal = page.locator(".modal").last();
const nav = (name) => page.locator(".stree-views").getByRole("button", { name, exact: true }).click();
const btn = (name) => page.getByRole("button", { name, exact: true });

async function connect(address, password) {
  await page.locator('input[name="address"]').fill(address);
  await page.locator('input[name="password"]').fill(password);
  await btn("Connect").or(btn("Try again")).click();
}

try {
  // ----- First start
  await page.goto(URL_);
  // Only in the page itself: the report preview is a frame that allows no scripts.
  await page.evaluate(() => {
    let last = "";
    new MutationObserver(() => {
      const t = document.querySelector(".toast")?.textContent ?? "";
      if (t !== last) console.log(`toast:${(last = t) || "(gone)"}`);
    }).observe(document, { childList: true, subtree: true, characterData: true });
  });
  await page.getByText("Choose a passphrase").waitFor();
  await page.locator('input[type="password"]').nth(0).fill("short");
  ok(await btn("Start").isDisabled(), "short passphrase not accepted");
  await page.locator('input[type="password"]').nth(0).fill(PHRASE);
  await page.locator('input[type="password"]').nth(1).fill(PHRASE);
  await shot("01-passphrase");
  await btn("Start").click();
  await page.getByText("Connect your first FortiGate").waitFor();
  await shot("02-first-fortigate");

  // ----- Setup: a wrong password first, then two clicks
  await connect("fgt74", "wrong");
  await page.locator(".quick .callout-error").waitFor();
  ok((await page.locator(".quick .callout-error").innerText()).includes("login failed"), "wrong password is explained in the form", await page.locator(".quick .callout-error").innerText());
  await shot("03-wrong-password");
  await page.locator('input[name="password"]').fill(PW);
  await btn("Try again").click(); // click one
  await modal.getByText("Set up REST API access?").waitFor();
  let before = await record("fgt74");
  ok(before.typed.join("|") === "get system status|show full-configuration", "first connect only reads", before.typed.join("|"));
  const shown = lines(await modal.locator("pre.payload").innerText());
  await shot("04-api-user-popup");
  await modal.getByRole("button", { name: "Send these commands" }).click(); // click two
  await page.getByText("Live: ").waitFor();
  // The next message replaces this one within half a second.
  ok(toasts.some((t) => t.includes('API user "fortycollect" created')), "the new API user is reported", toasts.join(" | "));
  let after = await record("fgt74");
  ok(JSON.stringify(after.typed.slice(before.typed.length).map((l) => l.trimEnd())) === JSON.stringify(shown), "7.4: the FortiGate received exactly the lines in the pop-up", JSON.stringify([after.typed.slice(before.typed.length), shown]));
  ok((await page.locator("h1").first().innerText()) === "fw-office", "opened, and named after its hostname");
  await page.locator(".stree-devbtn", { hasText: "fw-office" }).waitFor();
  ok(true, "the list shows the hostname");
  await shot("05-overview");

  // ----- Every view
  for (const [name, text] of [
    ["Health", "What needs attention"],
    ["Policies", "lan-out"],
    ["Interfaces", "wan1"],
    ["Switch topology", "SW-CORE"],
    ["Switch ports", "port1"],
    ["Wi-Fi / APs", "AP-Reception"],
    ["Clients", "web01"],
    ["Best practice", "Best practice & cleanup"],
    ["Firmware & upgrade", "Known vulnerabilities"],
    ["Config revisions", "First saved revision"],
    ["Troubleshoot", "Playbooks"],
  ]) {
    await nav(name);
    if (name === "Clients") await page.getByRole("button", { name: /Load clients|Refresh/ }).click().catch(() => undefined);
    const seen = await page.locator("main").getByText(text).filter({ visible: true }).first().waitFor({ timeout: 15000 }).then(() => true, () => false);
    await page.waitForTimeout(400);
    await shot("view-" + name.toLowerCase().replace(/[^a-z]+/g, "-"));
    ok(seen, `view: ${name}`);
  }
  await nav("Health");
  await page.getByText("Hardware sensor alarm: Fan 1").waitFor();
  ok(await page.getByText("broadcasting your SSID Demo-Corp").isVisible(), "health finds the copied SSID");
  await nav("Sessions");
  await page.locator("main").getByRole("button", { name: /Load|Refresh|Apply|Search/ }).first().click();
  await page.locator("main").getByText("10.0.10.20").first().waitFor();
  ok(await page.locator("main").getByText("[2001:db8:10::25]").isVisible(), "IPv4 and IPv6 sessions are shown together");
  await shot("view-sessions");
  await page.getByLabel("IP version").selectOption("ipv6");
  await page.locator("main").getByRole("button", { name: "Refresh" }).click();
  await page.locator("main").getByText("10.0.10.20").first().waitFor({ state: "detached" });
  ok((await page.locator(".fv-table tbody tr").count()) === 1, "only IPv6 sessions when asked for");

  // ----- Customer report
  await nav("Customer report");
  const preview = page.frameLocator('iframe[title="Preview of the report"]');
  await preview.locator("h1").waitFor();
  await page.locator('textarea[name="note"]').fill("Reviewed today <b>bold</b>");
  await preview.getByText("Reviewed today <b>bold</b>").waitFor();
  ok((await preview.locator("h2").allInnerTexts()).join("|") === "Recommendations|Firmware|Interfaces|Switches|Wi-Fi|VPN", "report: the chosen parts, without the policies", (await preview.locator("h2").allInnerTexts()).join("|"));
  await page.waitForTimeout(300);
  await shot("13-report");
  const rep = page.waitForEvent("download");
  await btn("Save report…").click();
  const file = await rep;
  const saved = readFileSync(await file.path(), "utf8");
  ok(/^FortiGate-report-fw-office-[-0-9]+\.html$/.test(file.suggestedFilename()), "report: saved with a clear name", file.suggestedFilename());
  ok(saved === (await page.locator("iframe").getAttribute("srcdoc")), "report: the file is exactly the preview");
  ok(!saved.includes(PW) && !saved.includes((await record("fgt74")).token) && !/ ENC |https?:|<script/.test(saved), "report: no secrets, links or scripts");
  ok(saved.includes("SNMP community 1 accepts any host") && !saved.includes("LEAK-COMMUNITY"), "report: an SNMP community is only a number");
  await page.getByLabel(/Names in the recommendations/).uncheck();
  await preview.getByText("An SNMP community accepts any host").waitFor();
  ok((await preview.getByText(/Local admin/).count()) === 0 && (await preview.getByText("A local admin has no two-factor authentication").count()) === 1, "report: no names when they are not chosen");
  const alone = await ctx.newPage();
  const loads = [];
  alone.on("request", (r) => loads.push(r.url()));
  await alone.setContent(saved);
  await alone.screenshot({ path: "/out/14-report-file.png", fullPage: true });
  ok(loads.length === 0, "report: loads nothing", loads.join(" "));
  await alone.close();
  await nav("Logs");
  await page.locator("main").getByRole("button", { name: /Load|Refresh/ }).first().click();
  await page.locator("main").getByText("192.0.2.80").first().waitFor();
  ok(true, "view: Logs");

  // ----- Path check
  await nav("Path check");
  await page.locator('input[name="src"]').fill("10.0.10.25");
  await page.locator('input[name="dst"]').fill("203.0.113.50");
  await btn("Check").click();
  await page.getByText("Allowed by policy 1 (lan-out)").waitFor();
  await shot("06-path-allowed");
  await page.locator('input[name="src"]').fill("203.0.113.9");
  await btn("Check").click();
  await page.getByText("No policy allows this traffic").waitFor();
  await shot("07-path-blocked");
  ok(true, "path check: allowed and blocked");

  // ----- Read-only by default
  await nav("Troubleshoot");
  const cmd = page.locator("main input.mono").first();
  await cmd.fill("execute reboot");
  await page.waitForTimeout(400);
  ok(await page.locator("main").getByRole("button", { name: "Push…" }).first().isDisabled(), "a command that writes cannot be sent in read-only mode");
  after = await record("fgt74");
  const reqs = after.requests.filter((r) => !r.startsWith("GET "));
  ok(reqs.length === 0, "7.4: only GET requests over the API", reqs.join("; "));

  // ----- A push: cancel first, then send
  await btn("Enable write mode…").first().click();
  await modal.getByRole("button", { name: "Enable write mode", exact: true }).click();
  await nav("Best practice");
  const card = page.locator(".finding", { has: page.locator(".tag", { hasText: "fix available" }) }).first();
  await card.locator(".finding-head").click();
  before = await record("fgt74");
  await card.getByRole("button", { name: "Push this fix…" }).click();
  await modal.getByText("Push exactly these commands").waitFor();
  ok(await modal.getByRole("button", { name: /^Push to/ }).isDisabled(), "a push needs its own confirmation");
  await modal.getByRole("button", { name: "Cancel" }).click();
  ok((await record("fgt74")).typed.length === before.typed.length, "cancel sends nothing");
  // The FortiGate is edited (in another tab) while the pop-up is open.
  const setPort = (port) =>
    page.evaluate(async (ssh_port) => {
      const rpc = async (cmd, args) => (await fetch("/api/rpc", { method: "POST", headers: { "Content-Type": "application/json", "X-FortyCollect": "1" }, body: JSON.stringify({ cmd, args }) })).json();
      const d = (await rpc("vault_list", {}))[0].sites[0].devices[0];
      await rpc("device_update", { id: d.id, input: { name: d.name, host: d.host, ssh_port, vdom: d.vdom } });
    }, port);
  await card.getByRole("button", { name: "Push this fix…" }).click();
  await modal.locator("pre.payload").first().waitFor();
  await setPort(2222);
  await modal.locator('input[type="checkbox"]').check();
  await modal.getByRole("button", { name: /^Push to/ }).click();
  ok(await modal.getByText("nothing was sent").waitFor().then(() => true, () => false), "a FortiGate changed after the pop-up opened is not sent to");
  await shot("08-changed-target");
  await modal.getByRole("button", { name: "Close" }).click();
  await setPort(22);
  ok((await record("fgt74")).typed.length === before.typed.length, "and it received nothing");
  await card.getByRole("button", { name: "Push this fix…" }).click();
  await modal.locator("pre.payload").first().waitFor();
  const push = lines(await modal.locator("pre.payload").first().innerText());
  await modal.locator('input[type="checkbox"]').check();
  await shot("08-push-popup");
  await modal.getByRole("button", { name: /^Push to/ }).click();
  await modal.getByText("applied").waitFor();
  const sent = (await record("fgt74")).typed.slice(before.typed.length).slice(0, push.length);
  ok(JSON.stringify(sent.map((l) => l.trimEnd())) === JSON.stringify(push), "the FortiGate received exactly the pushed lines", JSON.stringify([sent, push]));
  await shot("09-push-result");
  await modal.getByRole("button", { name: "Close" }).click();
  await btn("Back to read-only").click();

  // ----- 7.6 (multi-VDOM, other HTTPS port, POST backup) and 8.0 (HA)
  for (const [host, name] of [["fgt76", "fw-campus"], ["fgt80", "fw-dc"]]) {
    await page.locator(".sidebar").getByRole("button", { name: "Dashboard" }).click();
    await page.locator("main").getByRole("button", { name: "+ Add FortiGate" }).click();
    await modal.getByText("Add FortiGate").first().waitFor();
    await connect(host, PW);
    await page.getByText("Set up REST API access?").waitFor();
    const b = await record(host);
    const want = lines(await modal.locator("pre.payload").innerText());
    await modal.getByRole("button", { name: "Send these commands" }).click();
    await page.getByText("Live: ").waitFor();
    const got = (await record(host)).typed.slice(b.typed.length).slice(0, want.length);
    ok(JSON.stringify(got.map((l) => l.trimEnd())) === JSON.stringify(want), `${name}: received exactly the lines in the pop-up`, JSON.stringify([got, want]));
    ok((await page.locator("h1").first().innerText()) === name, `${name}: connected over the API`);
    ok((await page.locator(".callout-warn").count()) === 0, `${name}: nothing missing`, (await page.locator(".callout-warn").allInnerTexts()).join("; "));
    await shot(`10-${name}`);
    await nav("Health");
    await page.getByText("What needs attention").waitFor();
    if (host === "fgt80") ok(await page.getByText("HA member FG120GTK00000004 is out of sync").isVisible(), "8.0: HA difference found");
    await nav("Path check");
    await page.locator('input[name="src"]').fill(host === "fgt76" ? "10.0.20.9" : "10.0.10.25");
    await page.locator('input[name="dst"]').fill("203.0.113.50");
    if (host === "fgt76") await page.locator("main select").last().selectOption("guest");
    await btn("Check").click();
    ok(await page.getByText(host === "fgt76" ? "Allowed by policy 1 (guest-out)" : "Allowed by policy 1 (lan-out)").waitFor().then(() => true, () => false), `${name}: path check`);
    await nav("Sessions");
    await page.locator("main").getByRole("button", { name: /Load|Refresh|Apply|Search/ }).first().click();
    await page.locator("main").getByText("10.0.10.20").first().waitFor();
    if (host === "fgt76") {
      ok(await page.locator("main").getByText("10.0.20.5").first().isVisible(), `${name}: sessions of both VDOMs`);
      await shot("view-sessions-vdoms");
      await page.getByLabel("VDOM", { exact: true }).selectOption("guest");
      await page.locator("main").getByRole("button", { name: "Refresh" }).click();
      await page.locator("main").getByText("10.0.10.20").first().waitFor({ state: "detached" });
      ok((await page.locator(".fv-table tbody tr").count()) === 4, `${name}: one VDOM when asked for`);
    }
    if (host === "fgt80") {
      await page.locator('input[placeholder="Source IP"]').fill("10.0.10.21");
      await page.locator("main").getByRole("button", { name: "Refresh" }).click();
      await page.locator("main").getByText("10.0.10.20").first().waitFor({ state: "detached" });
      ok((await page.locator(".fv-table tbody tr").count()) === 10, `${name}: a filter FortiOS ignores is still applied`);
    }
    const r = (await record(host)).requests;
    const odd = r.filter((x) => !x.startsWith("GET ") && !x.startsWith("POST /api/v2/monitor/system/config/backup"));
    ok(odd.length === 0, `${name}: only reads over the API`, odd.join("; "));
  }
  await page.locator(".sidebar").getByRole("button", { name: "Dashboard" }).click();
  await page.waitForTimeout(500);
  await shot("11-dashboard");

  // ----- Offline file, backup, passphrase, lock
  const chooser = page.waitForEvent("filechooser");
  await btn("Open config file…").click();
  await (await chooser).setFiles({ name: "demo.conf", mimeType: "text/plain", buffer: Buffer.from("#config-version=FGT60F-7.4.8-FW-build2795-250101:opmode=0:vdom=0:user=admin\nconfig system global\n    set hostname \"offline-demo\"\nend\n") });
  await page.locator("h1", { hasText: "offline-demo" }).waitFor();
  ok(true, "a config file opens in the browser version");
  await page.locator(".sidebar").getByRole("button", { name: "Security" }).click();
  const dl = page.waitForEvent("download");
  await btn("Export backup for this server…").click();
  ok((await dl).suggestedFilename() === "FortyCollect-backup.fcb", "encrypted backup downloads");
  await page.locator('input[autocomplete="current-password"]').fill(PHRASE);
  await page.locator('input[autocomplete="new-password"]').nth(0).fill(NEXT);
  await page.locator('input[autocomplete="new-password"]').nth(1).fill(NEXT);
  await btn("Change passphrase").click();
  await page.getByText("The passphrase was changed.").waitFor();
  await page.locator(".sidebar").getByRole("button", { name: "Audit log" }).click();
  await page.waitForTimeout(500);
  await shot("12-audit-log");
  const audit = await page.locator("main").innerText();
  ok(!audit.includes(PW) && !audit.includes(after.token), "no password or API key in the audit log");
  await btn("Lock").click();
  await page.getByText("Unlock FortyCollect").waitFor();
  const left = await page.evaluate(() => JSON.stringify(localStorage) + document.documentElement.innerHTML);
  ok(!left.includes(PW), "nothing secret left in the browser after locking");
  await page.locator('input[type="password"]').fill(PHRASE);
  await btn("Unlock").click();
  await page.getByText("wrong passphrase").waitFor();
  ok(true, "the old passphrase no longer works");
  await page.locator('input[type="password"]').fill(NEXT);
  await btn("Unlock").click();
  await page.locator(".stree-cust").first().waitFor();
  await page.waitForTimeout(500);
  ok((await page.locator("main table tbody tr").count()) === 3, "all three FortiGates are still there after unlocking");
  // Certificates stay accepted: one click on the list connects again.
  await btn("Connect to all (3)").click();
  await page.getByText("3/3").waitFor();
  ok(true, "connect to all with the stored API keys");
} catch (e) {
  failed++;
  console.log("FAIL", String(e).slice(0, 1500));
  console.log(`At ${clock()}. Messages shown:\n${toasts.join("\n")}`);
  await shot("error").catch(() => undefined);
}
// The refused passphrases, the locked session and the one refused push are
// expected 4xx answers.
const refused = problems.filter((p) => /status of 400/.test(p));
ok(refused.length === 1, "only the refused push failed", String(refused.length));
const odd = problems.filter((p) => !/status of 40[013]/.test(p));
ok(odd.length === 0, "no errors in the browser console", odd.slice(0, 5).join(" | "));
writeFileSync("/out/messages.txt", toasts.join("\n"));
writeFileSync("/out/result.txt", failed ? `${failed} failed\n` : "all passed\n");
console.log(failed ? `${failed} check(s) failed` : "All checks passed");
await browser.close();
process.exit(failed ? 1 : 0);
