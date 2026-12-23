"""A small stand-in for a FortiGate: REST API over HTTPS and the CLI over SSH.

It only knows what FortyCollect uses, and it writes down everything it is
asked, so the tests can compare what was sent with what the pop-up showed.
Port 9000 (plain HTTP) returns that record.
"""
import asyncio
import datetime
import ipaddress
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import asyncssh
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import config as cfg

D = cfg.VERSIONS[os.environ.get("FOS", "7.4")]
VER = tuple(int(x) for x in D["ver"].split("."))
USER, PASSWORD = "admin", os.environ.get("MOCK_PASSWORD", "mock-password-1")
PAGE = 20
DAY = 86400
REC = {"typed": [], "requests": [], "token": None, "added": "", "logins": 0}


# ----- REST ------------------------------------------------------------------

def now():
    return int(time.time())


def port(name, up, **kw):
    p = {"interface": name, "status": "up" if up else "down", "duplex": "full", "port_power": 0, "fortilink_port": False, "fgt_peer_port_name": "", "fgt_peer_device_name": "", "isl_peer_device_name": "", "isl_peer_port_name": ""}
    if up:
        p["speed"] = 1000
    return p | kw


def switches():
    stats = {f"port{i}": {"tx-bytes": 1000 * i, "rx-bytes": 2000 * i, "rx-errors": 0, "crc-alignments": 0} for i in range(1, 25)}
    bad = json.loads(json.dumps(stats))
    bad["port1"]["crc-alignments"] = 4211
    return [
        {"switch-id": "SW-CORE", "serial": "S124FFTF00000001", "fgt_peer_intf_name": "fortilink", "state": "Authorized", "status": "Connected", "os_version": "S124FF-v7.4.7-build0887 (GA)", "connecting_from": "10.255.1.2", "max_poe_budget": 370,
         "ports": [port("port1", True, port_power=11.4), port("port2", True, port_power=9.8), port("port3", False), port("port23", True, isl_peer_device_name="SW-EDGE", isl_peer_port_name="port8"), port("port24", True, fgt_peer_port_name="a", fgt_peer_device_name=D["serial"])], "port_stats": stats},
        {"switch-id": "SW-EDGE", "serial": "S108FFTF00000002", "fgt_peer_intf_name": "fortilink", "state": "Authorized", "status": "Connected", "os_version": "S108FF-v7.4.7-build0887 (GA)", "connecting_from": "10.255.1.3", "max_poe_budget": 65,
         "ports": [port("port1", True), port("port2", False), port("port8", True, isl_peer_device_name="SW-CORE", isl_peer_port_name="port23")], "port_stats": bad},
    ]


def aps():
    def ap(serial, name, clients, util, noise, sw_port, up=True):
        return {"name": name, "serial": serial, "wtp_id": serial, "status": "connected" if up else "disconnected", "state": "authorized", "connecting_from": "10.0.10.30", "local_ipv4_addr": "10.0.10.30", "os_version": "FP231F-v7.4-build0700", "clients": clients, "cpu_usage": 11, "mem_free": 260000, "mem_total": 512000, "join_time_raw": now() - 3 * DAY,
                "radio": [{"radio_id": 1, "mode": "AP", "radio_type": "802.11ax,n,g-only", "oper_chan": 6, "oper_txpower": 17, "client_count": clients // 3, "channel_utilization_percent": util, "noise_floor": noise, "interfering_aps": 7},
                          {"radio_id": 2, "mode": "AP", "radio_type": "802.11ax", "oper_chan": 44, "oper_txpower": 20, "client_count": clients - clients // 3, "channel_utilization_percent": 18, "noise_floor": -95, "interfering_aps": 1}],
                "lldp": [{"local_port": "lan1", "system_name": "SW-CORE", "port_id": sw_port}]}
    return [ap("FP231FTF00000001", "AP-Reception", 14, 78, -82, "port1"), ap("FP231FTF00000002", "AP-Warehouse", 3, 22, -94, "port2")]


def sessions(vd, fam):
    out = []
    if vd == "guest":
        v4 = [{"proto": "udp", "saddr": f"10.0.20.{5 + i}", "sport": 50000 + i, "daddr": "192.0.2.53", "dport": 53, "srcintf": "guest20", "dstintf": "wan1", "policyid": 1, "duration": 3, "expiry": 170, "sentbyte": 70, "rcvdbyte": 200, "sentpkt": 1, "rcvdpkt": 1} for i in range(4)]
        return v4 if fam != "ipv6" else []
    if fam != "ipv4":
        out.append({"proto": "tcp", "saddr": "2001:db8:10::25", "sport": 51000, "daddr": "2001:db8:ffff::80", "dport": 443, "srcintf": "lan", "dstintf": "wan1", "policyid": 1, "duration": 12, "expiry": 3590, "sentbyte": 10**9, "rcvdbyte": 4000, "sentpkt": 9, "rcvdpkt": 12, "snaddr": "::"})
    if fam == "ipv6":
        return out
    for i in range(60):
        out.append({"proto": "tcp", "saddr": f"10.0.10.{20 + i % 6}", "sport": 40000 + i, "daddr": "203.0.113.50" if i % 2 else "192.0.2.80", "dport": 443 if i % 3 else 80, "srcintf": "lan", "dstintf": "wan1", "policyid": 1 if i % 4 else 2, "duration": 20 + i, "expiry": 3600 - i, "sentbyte": 900 * i, "rcvdbyte": 12000 * i, "sentpkt": i, "rcvdpkt": 2 * i, "snaddr": "198.51.100.2", "apps": [{"id": 1, "name": "HTTPS.BROWSER"}], "country": "Reserved"})
    return out


def interfaces():
    def i(n, link, speed=1000, err=0):
        return n, {"id": n, "name": n, "alias": "", "link": link, "speed": speed, "duplex": 1, "tx_bytes": 9 * 10**10, "rx_bytes": 3 * 10**11, "tx_errors": 0, "rx_errors": err}
    return dict([i("wan1", True, err=1200), i("wan2", False, 0), i("lan", True), i("fortilink", True, 10000), i("guest20", True)])


def policy_stats(vd):
    if vd == "guest":
        return [{"policyid": 1, "hit_count": 88, "bytes": 10**8, "last_used": now() - 60}]
    return [{"policyid": 1, "hit_count": 120000, "bytes": 5 * 10**10, "last_used": now()}, {"policyid": 2, "hit_count": 0, "bytes": 0}, {"policyid": 3, "hit_count": 420, "bytes": 10**7, "last_used": now() - 3600}, {"policyid": 4, "hit_count": 0, "bytes": 0}]


def net_of(ip):
    a = ipaddress.ip_address(ip)
    if a in ipaddress.ip_network("10.0.10.0/24"):
        return "10.0.10.0/24", None, "lan"
    if a in ipaddress.ip_network("10.0.20.0/24"):
        return "10.0.20.0/24", None, "guest20"
    return "0.0.0.0/0", "198.51.100.1", "wan1"


def lookup(src, dport, srcintf):
    if srcintf == "lan":
        return 1 if src.startswith("10.0.10.") and dport in (80, 443) else 2
    if srcintf == "guest20" and D["vdoms"]:
        return 1
    return 0


def monitor(path, q):
    """Return results, or an int for an HTTP error."""
    g = lambda k: q.get(k, [""])[0]
    if path == "system/status":
        return {"model_name": "FortiGate", "model_number": D["number"], "model": D["model"], "hostname": D["host"], "log_disk_status": "available"}
    if path == "system/resource/usage":
        cur = lambda x: [{"current": x, "historical": {}}]
        return {"cpu": cur(12), "mem": cur(61), "session": cur(1834), "setuprate": cur(24)}
    if path == "web-ui/state":
        return {"hostname": D["host"], "utc_last_reboot": (now() - 40 * DAY) * 1000, "snapshot_utc_time": now() * 1000}
    if path == "system/interface":
        return interfaces()
    if path == "firewall/policy":
        return policy_stats(g("vdom") or "root")
    if path == "switch-controller/managed-switch/status":
        return switches() if g("vdom") != "guest" else []
    if path == "wifi/managed_ap":
        return aps() if g("vdom") != "guest" else []
    if path == "vpn/ipsec":
        return [{"name": "b2b", "proxyid": [{"p2name": "b2b", "status": "down"}]}] if g("vdom") != "guest" else []
    if path == "system/ha-peer":
        return [{"serial_no": D["serial"], "vcluster_id": 0, "priority": 200, "hostname": D["host"], "primary": True}, {"serial_no": "FG120GTK00000004", "vcluster_id": 0, "priority": 100, "hostname": D["host"] + "-b", "primary": False}]
    if path == "system/ha-checksums":
        return [{"is_manage_primary": 1, "is_root_primary": 1, "serial_no": D["serial"], "checksum": {"global": "aa", "root": "bb", "all": "cc"}}, {"is_manage_primary": 0, "is_root_primary": 0, "serial_no": "FG120GTK00000004", "checksum": {"global": "aa", "root": "b0", "all": "c0"}}]
    if path == "license/status":
        return {"forticare": {"type": "cloud_service_status", "status": "registered", "support": {"hardware": {"status": "licensed", "support_level": "Advanced HW", "expires": now() + 200 * DAY}, "enhanced": {"status": "licensed", "support_level": "Premium", "expires": now() + 200 * DAY}}},
                "antivirus": {"type": "downloaded_fds_object", "status": "licensed", "expires": now() + 21 * DAY, "version": "93.1"}, "ips": {"type": "downloaded_fds_object", "status": "licensed", "expires": now() + 200 * DAY}, "web_filtering": {"type": "live_fortiguard_service", "status": "expired", "expires": now() - 4 * DAY}}
    if path == "system/available-certificates":
        return [{"name": "Fortinet_Factory", "source": "factory", "type": "local-cer", "exists": True, "valid_to": now() + 4000 * DAY, "key_type": "RSA", "key_size": 2048}, {"name": "vpn-portal", "source": "user", "type": "local-cer", "exists": True, "valid_to": now() + 12 * DAY, "key_type": "RSA", "key_size": 2048}]
    if path == "system/sensor-info":
        return [{"id": 1, "name": "CPU Core 0", "type": "temperature", "value": 61, "alarm": False}, {"id": 2, "name": "Fan 1", "type": "fan", "value": 0, "alarm": True}]
    if path == "virtual-wan/health-check":
        return {"Internet": {"wan1": {"status": "up", "latency": 5.6, "jitter": 0.2, "packet_loss": 0, "sla_targets_met": [1]}, "wan2": {"status": "down"}}} if g("vdom") != "guest" else {}
    if path == "wifi/rogue_ap":
        return [{"ssid": "Demo-Corp", "mac": "02:00:00:00:00:99", "channel": 6, "signal_strength": -58, "security_mode": "wpa2", "is_wired": False, "wtp_name": "AP-Reception"}] if g("vdom") != "guest" else []
    if path == "router/lookup":
        net, gw, intf = net_of(g("destination"))
        return {"success": True, "network": net, "gateway": gw or "0.0.0.0", "interface": intf}
    if path == "firewall/policy-lookup":
        pid = lookup(g("sourceip"), int(g("destport") or 0), g("srcintf"))
        return {"success": True, "policy_id": pid} if pid else {"success": False, "error_code": 0}
    new = VER >= (7, 6, 0)
    if path == ("firewall/sessions" if new else "firewall/session"):
        # 7.4 has no `firewall/sessions` here, and 8.0 ignores the address filter.
        s = sessions(g("vdom") or "root", g("ip_version") or "ipv4")
        src = (g("srcaddr") or g("srcaddr6")) if new else g("source")
        s = [x for x in s if not src or VER >= (8, 0, 0) or x["saddr"] == src]
        start = int(g("start") or 0)
        return {"details": s[start:start + int(g("count") or 20)], "summary": {"total": len(s)}}
    if path == "user/device/query":
        return [{"mac": "02:00:00:00:00:01", "ipv4_address": "10.0.10.20", "hostname": "web01", "hardware_vendor": "Dell", "os_name": "Linux", "detected_interface": "lan", "is_online": True}]
    if path == "wifi/client":
        return [{"mac": "02:00:00:00:00:02", "ip": "10.0.10.41", "host": "phone", "ssid": "Demo-Corp", "wtp_name": "AP-Reception", "signal": -77, "channel": 44, "vlan_id": 0, "manufacturer": "Apple"}]
    if path == "switch-controller/detected-device":
        return [{"mac": "02:00:00:00:00:01", "switch_id": "SW-CORE", "port_name": "port3", "vlan_id": 1}]
    if path == "system/dhcp":
        return [{"ip": "10.0.10.41", "mac": "02:00:00:00:00:02", "hostname": "phone", "interface": "lan"}]
    if path == "network/arp":
        return [{"ip": "10.0.10.20", "mac": "02:00:00:00:00:01", "interface": "lan"}]
    return 404


class Rest(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, code, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        u = urlparse(self.path)
        q = parse_qs(u.query)
        REC["requests"].append(f"{self.command} {self.path}")
        if not REC["token"] or self.headers.get("Authorization") != f"Bearer {REC['token']}":
            return self.answer(401, {"http_status": 401, "status": "error"})
        env = {"http_method": self.command, "status": "success", "serial": D["serial"], "version": "v" + D["ver"], "build": int(D["build"])}
        if u.path == "/api/v2/monitor/system/config/backup":
            want = "POST" if VER >= (7, 6, 0) else "GET"
            if self.command != want:
                return self.answer(405, {"http_status": 405, "status": "error"})
            return self.answer(200, cfg.config(D, REC["added"]), "application/octet-stream")
        if self.command != "GET":
            return self.answer(403, {"http_status": 403, "status": "error"})
        if u.path.startswith("/api/v2/log/"):
            return self.answer(200, env | {"results": [{"date": "2026-12-01", "time": "10:00:00", "srcip": "10.0.10.20", "dstip": "192.0.2.80", "dstport": 443, "action": "deny", "policyid": 0}], "total_lines": 1})
        if not u.path.startswith("/api/v2/monitor/"):
            return self.answer(404, {"http_status": 404, "status": "error"})
        path = u.path.removeprefix("/api/v2/monitor/")
        if q.get("vdom") == ["*"]:
            parts = [(vd, monitor(path, q | {"vdom": [vd]})) for vd in ("root", "guest")]
            if any(isinstance(r, int) for _, r in parts):
                return self.answer(404, {"http_status": 404, "status": "error"})
            return self.answer(200, [env | {"vdom": vd, "results": r} for vd, r in parts])
        r = monitor(path, q)
        if isinstance(r, int):
            return self.answer(r, {"http_status": r, "status": "error"})
        self.answer(200, env | {"vdom": "root", "results": r})

    do_GET = do_POST = do_PUT = do_DELETE = handle_any


class Record(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        raw = json.dumps(REC).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(raw)


# ----- CLI -------------------------------------------------------------------

STATUS = f"""Version: FortiGate-{D['number']} v{D['ver']},build{D['build']},250101 (GA.M)
Security Level: 1
Serial-Number: {D['serial']}
Hostname: {D['host']}
Operation Mode: NAT
Current virtual domain: root
Virtual domain configuration: {'multiple' if D['vdoms'] else 'disable'}
"""


class Cli:
    """One console: prompt, paging, config mode and the questions FortiOS asks."""

    def __init__(self, proc):
        self.p = proc
        self.stack = []
        self.buf = ""

    def out(self, s):
        self.p.stdout.write(s.replace("\n", "\r\n"))

    async def key(self):
        while not self.buf:
            self.buf = await self.p.stdin.read(4096)
            if not self.buf:
                raise EOFError
        c, self.buf = self.buf[0], self.buf[1:]
        return c

    async def line(self, echo=True):
        s = ""
        while True:
            c = await self.key()
            if c in "\r\n":
                self.out("\n")
                return s
            s += c
            if echo:
                self.out(c)

    def prompt(self):
        where = [s for s in self.stack if s != "config global"]
        self.out(D["host"] + (f" ({where[-1].split()[-1].strip(chr(34))})" if where else (" (global)" if self.stack else "")) + " # ")

    async def paged(self, text):
        rows = text.rstrip("\n").split("\n")
        for i in range(0, len(rows), PAGE):
            self.out("\n".join(rows[i:i + PAGE]) + "\n")
            if i + PAGE < len(rows):
                self.out("--More-- ")
                await self.key()
                self.out("\r         \r")

    async def password_ok(self):
        self.out("Please enter current administrator password:")
        return await self.line(echo=False) == PASSWORD

    async def config_line(self, w, raw):
        if w[0] == "config":
            self.stack.append(raw)
        elif w[0] == "edit":
            self.stack.append(raw)
            self.out(f"new entry '{w[1].strip(chr(34))}' added\n")
        elif w[0] in ("next", "end"):
            if self.stack and self.stack[-1].startswith("edit"):
                parent = self.stack[-2] if len(self.stack) > 1 else ""
                if parent == "config system api-user" and VER >= (7, 4, 5):
                    if not await self.password_ok():
                        self.out("Password is wrong.\nCommand fail. Return code -61\n")
                        self.stack.pop()
                        return
                    REC["added"] = 'config system api-user\n    edit "fortycollect"\n        set accprofile "fortycollect_ro"\n    next\nend\n'
                self.stack.pop()
            if w[0] == "end" and self.stack:
                self.stack.pop()
        elif w[0] in ("set", "unset", "delete"):
            if len(w) > 1 and w[1] == "bogus":
                self.out("command parse error before 'bogus'\nCommand fail. Return code -61\n")
        else:
            return False
        return True

    async def run(self, raw):
        w = raw.split()
        if not w:
            return
        if self.stack and self.stack != ["config global"] or w[0] == "config":
            await self.config_line(w, raw)
            return
        if w[0] == "end":
            self.stack = []
            return
        if w[0] == "sudo":
            w = w[2:]
        cmd = " ".join(w)
        if cmd == "get system status":
            await self.paged(STATUS)
        elif cmd == "show full-configuration":
            await self.paged(cfg.config(D, REC["added"]))
        elif cmd.startswith("execute api-user generate-key "):
            REC["token"] = os.urandom(15).hex()
            self.out(f"New API key: {REC['token']}\n\nNOTE: The bearer of this API key will be granted all access privileges assigned to the api-user {w[-1]}.\n")
        elif cmd.startswith("diagnose firewall iprope lookup"):
            pid = lookup(w[4], int(w[7]), w[9])
            self.out(f"<src [{w[4]}-{w[5]}] dst [{w[6]}-{w[7]}] proto {w[8]} dev {w[9]}> matches policy id: {pid}\n")
        elif cmd.startswith("get router info routing-table details "):
            net, gw, intf = net_of(w[-1])
            self.out(f'Routing table for VRF=0\nRouting entry for {net}\n  Known via "static", distance 1, metric 0, best\n  * ' + (f"{gw}, via {intf}\n" if gw else f"directly connected, {intf}\n"))
        elif cmd.startswith("diagnose switch-controller switch-info lldp"):
            self.out("Capability codes:\n\tR:Router, B:Bridge\n\n  Portname  Status   Device-name        TTL   Capability  MED-type  Port-ID\n  __________  _______  _________  ____  __________  ________  _______\n  port1     Up       AP-Reception       120   WBR         Network   lan1\n")
        elif cmd == "get system session list":
            self.out("PROTO   EXPIRE SOURCE           SOURCE-NAT       DESTINATION      DESTINATION-NAT\ntcp     3594   10.0.10.20:52345  198.51.100.2:52345    203.0.113.50:443      -\n")
        elif cmd == "diagnose sys session6 list":
            await self.paged("session6 info: proto=6 proto_state=01 duration=2 expire=3597 timeout=3600 flags=00000000 sockport=0 sockflag=0 use=3\nstatistic(bytes/packets/allow_err): org=152/2/0 reply=152/2/0 tuples=2\nhook=pre dir=org act=noop 2001:db8:10::25:59145 ->2001:db8:ffff::80:80(:::0)\nhook=post dir=reply act=noop 2001:db8:ffff::80:80 ->2001:db8:10::25:59145(:::0)\nmisc=0 policy_id=1 auth_info=0 chk_client_info=0 vd=0 serial=0000027a\ntotal session6 1\n")
        elif w[0] in ("diagnose", "get", "execute"):
            self.out(f"mock output of: {cmd}\n")
        else:
            self.out("Unknown action 0\n")

    async def serve(self):
        REC["logins"] += 1
        if D["banner"]:
            self.out("\nAuthorised use only.\n(Press 'a' to accept):")
            while await self.key() != "a":
                pass
            self.out("a\n")
        self.prompt()
        while True:
            raw = await self.line()
            if raw.strip() == "exit":
                return
            if raw.strip():
                REC["typed"].append(raw)
            await self.run(raw.strip())
            self.prompt()


async def shell(proc):
    try:
        await Cli(proc).serve()
    except (EOFError, asyncssh.Error, BrokenPipeError):
        pass
    proc.exit(0)


class Auth(asyncssh.SSHServer):
    def password_auth_supported(self):
        return True

    def validate_password(self, user, pw):
        return user == USER and pw == PASSWORD


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, D["serial"])])
    t = datetime.datetime.now(datetime.timezone.utc)
    crt = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t).not_valid_after(t + datetime.timedelta(days=30)).sign(key, hashes.SHA256())
    with open("/tmp/tls.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + crt.public_bytes(serialization.Encoding.PEM))
    return "/tmp/tls.pem"


async def main():
    rest = ThreadingHTTPServer(("0.0.0.0", D["sport"]), Rest)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certificate())
    rest.socket = ctx.wrap_socket(rest.socket, server_side=True)
    threading.Thread(target=rest.serve_forever, daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 9000), Record).serve_forever, daemon=True).start()
    await asyncssh.create_server(Auth, "0.0.0.0", 22, server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")], process_factory=shell, line_editor=False)
    print(f"mock FortiOS {D['ver']} ready", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
