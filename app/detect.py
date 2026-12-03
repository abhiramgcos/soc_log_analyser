"""Correlation engine: normalized events -> detections, IP profiles, timeline,
kill chain, story, IOCs and recommendations."""
from __future__ import annotations

import ipaddress
import math
from bisect import bisect_right
import time
from array import array
from collections import Counter, defaultdict
from functools import lru_cache
from statistics import mean, pstdev

from .knowledge import ATTACKS, SEV_RANK, SEV_WEIGHT, SEVERITIES, STAGE_LABEL, STAGE_ORDER, STAGES
from .signatures import SUSPICIOUS_PORTS, url_decode

NAN = float("nan")
INF = float("inf")

PORT_NAMES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp", 80: "http",
              88: "kerberos", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
              139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
              514: "syslog", 587: "submission", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
              1080: "socks", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
              3000: "dev-http", 3306: "mysql", 3389: "rdp", 5000: "http-alt", 5432: "postgres", 5601: "kibana",
              5672: "amqp", 5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "k8s-api",
              8000: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
              9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch",
              11211: "memcached", 27017: "mongodb"}
LATERAL_PORTS = {22, 135, 139, 445, 3389, 5985, 5986, 5900}
WEB_ATTACK_TYPES = ("sqli", "xss", "path_traversal", "rfi", "cmd_injection", "log4shell", "shellshock",
                    "ssrf", "xxe", "webshell")
ATTEMPT_NOUN = {"sqli": "SQL injection attempt", "xss": "cross-site scripting (XSS) payload",
                "path_traversal": "path traversal / LFI attempt", "rfi": "remote file inclusion attempt",
                "cmd_injection": "OS command injection attempt", "log4shell": "Log4Shell (JNDI) payload",
                "shellshock": "Shellshock payload", "ssrf": "SSRF attempt", "xxe": "XXE payload",
                "webshell": "web shell request"}
SEV_TO_NUM = {"info": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}
NUM_TO_SEV = {0: "normal", 1: "low", 2: "medium", 3: "high", 4: "critical"}
TAG_BASE = {"sqli": 3, "xss": 2, "path_traversal": 3, "rfi": 3, "cmd_injection": 3, "log4shell": 3,
            "shellshock": 3, "ssrf": 3, "xxe": 3, "webshell": 3, "sensitive_probe": 1, "admin_probe": 1,
            "scanner_tool": 2, "scanner_generic": 1, "method_abuse": 1, "malformed_request": 1,
            "cmd_download": 4, "cmd_reverse_shell": 4, "cmd_priv_esc": 3, "cmd_persistence": 3,
            "cmd_evasion": 3, "cmd_cred": 4, "cmd_miner": 3, "cmd_obfuscated": 3, "cmd_exec_tmp": 3,
            "cmd_discovery": 1, "suspicious_port": 2, "dns_suspicious": 2, "sudo_fail": 1, "waf_block": 2,
            "account_lockout": 2, "ssh_probe": 1, "explicit_creds": 1, "rate_limited": 1, "ids_like": 2}
CMD_TAG_TYPE = {"cmd_download": "malware_download", "cmd_reverse_shell": "reverse_shell",
                "cmd_priv_esc": "priv_esc", "sudo_fail": "priv_esc", "cmd_persistence": "persistence",
                "cmd_evasion": "defense_evasion", "cmd_cred": "credential_dumping", "cmd_miner": "crypto_miner",
                "cmd_obfuscated": "suspicious_execution", "cmd_exec_tmp": "suspicious_execution",
                "cmd_discovery": "suspicious_discovery", "account_lockout": "account_lockout"}
COMPROMISE_TYPES = {"account_compromise", "c2_beacon", "c2_connection", "malware_download", "reverse_shell",
                    "webshell", "credential_dumping", "sensitive_data_exposure", "persistence",
                    "defense_evasion", "crypto_miner", "lateral_movement", "data_exfil"}

# ------------------------------------------------------------------ IP class
_PRIV = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
_DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@lru_cache(maxsize=100_000)
def classify_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown", "Unknown"
    if a.is_loopback:
        return "internal", "Loopback (this machine)"
    for n in _PRIV:
        if a.version == n.version and a in n:
            return "internal", "Internal (RFC 1918)"
    if a.version == 4 and a in _CGNAT:
        return "internal", "Carrier-grade NAT (shared)"
    if a.is_link_local:
        return "internal", "Link-local"
    for n in _DOC:
        if a.version == n.version and a in n:
            return "external", "External (TEST-NET doc range)"
    if a.is_multicast:
        return "other", "Multicast"
    if a.is_reserved or a.is_unspecified:
        return "other", "Reserved"
    return "external", "External (public)"


def is_internal(ip):
    return bool(ip) and classify_ip(ip)[0] == "internal"


def map_ids(sig, cls=None):
    t = f"{sig or ''} {cls or ''}".lower()
    if "fail2ban" in t:
        return "brute_force" if " ban " in f" {t} " or "ban [" in t else None
    if any(k in t for k in ("brute", "ssh scan", "login attempt", "password guess", "auth fail",
                            "excessive login", "failed login", "credential stuffing")):
        return "brute_force"
    if "sql" in t and any(k in t for k in ("inject", "sqli", "sqlmap", "union select")):
        return "sqli"
    if "xss" in t or "cross site scripting" in t or "cross-site scripting" in t:
        return "xss"
    if "log4j" in t or "log4shell" in t or "jndi" in t:
        return "log4shell"
    if "shellshock" in t:
        return "shellshock"
    if "traversal" in t or "local file inclusion" in t or "/etc/passwd" in t:
        return "path_traversal"
    if "remote file inclusion" in t:
        return "rfi"
    if any(k in t for k in ("command injection", "cmd injection", "os command", "code injection")):
        return "cmd_injection"
    if "webshell" in t or "web shell" in t:
        return "webshell"
    if any(k in t for k in ("nikto", "web app scan", "webapp scan", "web scan", "nessus", "openvas", "acunetix",
                            "nuclei", "dirbuster", "gobuster", "wpscan", "w3af", "vulnerability scan", "scanner")):
        return "web_scan"
    if any(k in t for k in ("nmap", "portscan", "port scan", "port sweep", "masscan", "zmap", "syn scan", " scan")):
        return "port_scan"
    if any(k in t for k in ("malware", "cnc", "c&c", " c2", "command and control", "trojan", "backdoor",
                            "reverse shell", "botnet", "beacon", "cobalt", "meterpreter", " rat ", "coin min",
                            "cryptomin", "miner")):
        return "c2"
    if "exfil" in t or "data leak" in t:
        return "data_exfil"
    if "dns tunnel" in t or "dnscat" in t or "iodine" in t:
        return "dns_tunnel"
    if " dos " in f" {t} " or "ddos" in t or "flood" in t:
        return "dos"
    return None


def base_severity(ev):
    s = 0
    for tag, _ in ev.tags:
        v = TAG_BASE.get(tag, 0)
        if v > s:
            s = v
    if ev.kind == "ids":
        p = ev.prio or 3
        s = max(s, 3 if p == 1 else (2 if p == 2 else 1))
    elif ev.kind == "auth" and ev.outcome in ("fail", "fail_pam"):
        s = max(s, 1)
    elif ev.kind == "firewall" and ev.action == "block":
        s = max(s, 1)
    return s


def fmt_dur(sec):
    if sec is None or sec != sec:
        return "?"
    sec = max(0, int(round(sec)))
    if sec < 60:
        return f"{sec} s"
    if sec < 3600:
        m, s = divmod(sec, 60)
        return f"{m} min {s} s" if s else f"{m} min"
    if sec >= 2 * 86400:
        d, rem = divmod(sec, 86400)
        return f"{d} days {rem // 3600} h" if rem >= 3600 else f"{d} days"
    h, rem = divmod(sec, 3600)
    return f"{h} h {rem // 60} min"


def plural(n, word, pl=None):
    return f"{n:,} {word if n == 1 else (pl or word + 's')}"


def join_and(items, limit=6):
    items = [str(x) for x in items if x not in (None, "")]
    if len(items) > limit:
        items = items[:limit] + [f"{len(items) - limit} more"]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


class IPStat:
    __slots__ = ("as_src", "as_dst", "first", "last", "kinds", "status", "uas", "users", "dports",
                 "bytes_out", "web", "auth_fail", "auth_ok", "blocked", "hosts")

    def __init__(self):
        self.as_src = self.as_dst = self.web = self.auth_fail = self.auth_ok = self.blocked = 0
        self.bytes_out = 0
        self.first, self.last = INF, -INF
        self.kinds = Counter()
        self.status = Counter()
        self.uas = Counter()
        self.users = Counter()
        self.dports = Counter()
        self.hosts = set()


class Analyzer:
    RETAIN_MAX = 400_000
    MAX_IPS = 200_000

    def __init__(self):
        self.ev_ts = array("d")
        self.ev_sev = bytearray()
        self.retained = []
        self.n = 0
        self.kinds = Counter()
        self.fmts = Counter()
        self.ipstat = {}
        self.web_rate = defaultdict(Counter)
        self.hosts = Counter()
        self.dst_in = Counter()
        self.dropped = 0
        self.no_ts = 0
        self.dets = []

    # -------------------------------------------------------------- ingest
    def add(self, ev):
        idx = self.n
        self.n += 1
        ev.idx = idx
        ts = ev.ts
        if ts is None:
            self.no_ts += 1
        self.ev_ts.append(ts if ts is not None else NAN)
        base = base_severity(ev)
        self.ev_sev.append(base)
        self.kinds[ev.kind] += 1
        self.fmts[ev.fmt] += 1
        if ev.host:
            self.hosts[ev.host] += 1
        if ev.src:
            st = self._ip(ev.src)
            if st is not None:
                st.as_src += 1
                if ts is not None:
                    if ts < st.first:
                        st.first = ts
                    if ts > st.last:
                        st.last = ts
                st.kinds[ev.kind] += 1
                if ev.kind == "web":
                    st.web += 1
                    if ev.status:
                        st.status[ev.status] += 1
                    if ev.ua and len(st.uas) < 20:
                        st.uas[ev.ua[:160]] += 1
                    if ts is not None:
                        self.web_rate[ev.src][int(ts // 60)] += 1
                if ev.user and len(st.users) < 60:
                    st.users[ev.user] += 1
                if ev.dport is not None and len(st.dports) < 300:
                    st.dports[ev.dport] += 1
                if ev.kind == "auth":
                    if ev.outcome in ("fail", "fail_pam"):
                        st.auth_fail += 1
                    elif ev.outcome == "success":
                        st.auth_ok += 1
                if ev.action == "block":
                    st.blocked += 1
                if ev.bytes_out:
                    st.bytes_out += ev.bytes_out
                if ev.host and len(st.hosts) < 10:
                    st.hosts.add(ev.host)
        if ev.dst:
            st = self._ip(ev.dst)
            if st is not None:
                st.as_dst += 1
                if ts is not None:
                    if ts < st.first:
                        st.first = ts
                    if ts > st.last:
                        st.last = ts
                st.kinds[ev.kind] += 1
            if ev.direction != "out" and ev.kind in ("firewall", "ids", "flow"):
                self.dst_in[ev.dst] += 1
        if ev.kind == "generic" and not ev.tags:
            return
        if ev.kind == "web" and not ev.tags and (ev.status or 0) < 400:
            return
        if len(self.retained) < self.RETAIN_MAX:
            self.retained.append(ev)
        else:
            self.dropped += 1

    def _ip(self, ip):
        st = self.ipstat.get(ip)
        if st is None:
            if len(self.ipstat) >= self.MAX_IPS:
                return None
            st = self.ipstat[ip] = IPStat()
        return st

    # ------------------------------------------------------------ helpers
    def tfmt(self, ts):
        if ts is None or ts != ts:
            return "?"
        g = time.gmtime(ts)
        if self.multi_day:
            return time.strftime("%b %d %H:%M:%S", g)
        return time.strftime("%H:%M:%S", g)

    def host_label(self, ip_or_host):
        if not ip_or_host:
            return "?"
        if ip_or_host in self.ip2host:
            return f"{self.ip2host[ip_or_host]} ({ip_or_host})"
        if ip_or_host in self.host2ip:
            return f"{ip_or_host} ({self.host2ip[ip_or_host]})"
        return ip_or_host

    def det(self, dtype, events, attackers=(), victims=(), severity=None, confidence="high", name=None,
            summary="", details=None, users=(), hosts=(), extra_idx=()):
        kb = ATTACKS[dtype]
        evs = sorted({e.idx: e for e in events}.values(), key=lambda e: (e.ts if e.ts is not None else INF, e.idx))
        tss = [e.ts for e in evs if e.ts is not None]
        if len(evs) > 30:
            sample = evs[:20] + evs[-8:]
        else:
            sample = evs
        d = {
            "type": dtype, "name": name or kb["name"], "stage": kb["stage"], "stage_label": STAGE_LABEL[kb["stage"]],
            "category": kb["category"], "severity": severity or kb["severity"], "confidence": confidence,
            "mitre": kb["mitre"], "attackers": sorted({a for a in attackers if a}),
            "victims": sorted({v for v in victims if v}), "users": sorted({u for u in users if u})[:30],
            "hosts": sorted({h for h in hosts if h}), "first_seen": min(tss) if tss else None,
            "last_seen": max(tss) if tss else None, "count": len(evs), "summary": summary,
            "details": details or {}, "evidence": [e.as_dict() for e in sample],
            "evidence_total": len(evs), "_idx": [e.idx for e in evs] + list(extra_idx),
        }
        self.dets.append(d)
        return d

    # --------------------------------------------------------------- finish
    def finish(self):
        R = sorted(self.retained, key=lambda e: (e.ts if e.ts is not None else INF, e.idx))
        valid = [t for t in self.ev_ts if t == t]
        self.t0 = min(valid) if valid else None
        self.t1 = max(valid) if valid else None
        self.multi_day = bool(valid) and (time.gmtime(self.t0)[:3] != time.gmtime(self.t1)[:3])
        self._host_map()

        self.ids_by = defaultdict(lambda: defaultdict(list))
        self.ids_c2 = []
        self.ids_other = []
        for ev in R:
            if ev.kind != "ids":
                continue
            t = map_ids(ev.sig, ev.cls)
            if t == "c2":
                self.ids_c2.append(ev)
            elif t:
                self.ids_by[t][ev.src].append(ev)
            else:
                self.ids_other.append(ev)

        self.attacker_srcs = set()
        self.compromised_users = {}      # (host, user) -> (ts, ip)
        self.compromised_ips = {}        # ip -> ts
        self.download_hosts = {}         # host/ip -> detection

        self._rule_scan(R)
        self._rule_web(R)
        self._rule_auth(R)
        self._rule_host(R)
        self._rule_c2(R)
        self._rule_lateral(R)
        self._rule_dns(R)
        self._rule_exfil(R)
        self._rule_dos(R)
        self._rule_ids_rest(R)
        return self._finalize()

    def _host_map(self):
        self.ip2host, self.host2ip = {}, {}
        if len(self.hosts) == 1 and self.dst_in:
            host = next(iter(self.hosts))
            ip, n = self.dst_in.most_common(1)[0]
            if n >= 0.7 * sum(self.dst_in.values()) and is_internal(ip):
                self.ip2host[ip] = host
                self.host2ip[host] = ip

    # ---------------------------------------------------------------- scans
    def _rule_scan(self, R):
        per = defaultdict(lambda: {"ports": defaultdict(Counter), "evs": [], "blocked": 0})
        for ev in R:
            if ev.kind in ("firewall", "flow") and ev.src and ev.dport is not None and ev.direction != "out":
                if is_internal(ev.src) and not is_internal(ev.dst or "") and ev.dst:
                    continue          # outbound traffic logged without direction
                s = per[ev.src]
                s["ports"][ev.dst][ev.dport] += 1
                s["evs"].append(ev)
                if ev.action == "block":
                    s["blocked"] += 1
        ids_scan = self.ids_by.get("port_scan", {})
        for src in set(per) | set(ids_scan):
            s = per.get(src, {"ports": defaultdict(Counter), "evs": [], "blocked": 0})
            ports = defaultdict(Counter, {k: Counter(v) for k, v in s["ports"].items()})
            for ev in ids_scan.get(src, []):
                if ev.dport is not None:
                    ports[ev.dst][ev.dport] += 1
            if not ports and not ids_scan.get(src):
                continue
            best_dst, best = None, Counter()
            for dst, c in ports.items():
                if len(c) > len(best):
                    best_dst, best = dst, c
            all_ports = set()
            for c in ports.values():
                all_ports |= set(c)
            ids_evs = ids_scan.get(src, [])
            if len(best) >= 8 or (ids_evs and len(all_ports) >= 1):
                scanned = {p for p, k in best.items() if k <= 3} if len(best) >= 8 else set(all_ports)
                evs = [e for e in s["evs"] if e.action == "block" or e.dport in scanned] + ids_evs
                blocked = sum(1 for e in evs if e.kind != "ids" and e.action == "block")
                nmap = any("WINDOW=1024" in (e.msg or "") for e in s["evs"][:200])
                tss = [e.ts for e in evs if e.ts is not None]
                span = (max(tss) - min(tss)) if tss else None
                plist = sorted(all_ports)
                names = [f"{p}/{PORT_NAMES[p]}" if p in PORT_NAMES else str(p) for p in plist[:14]]
                sigs = Counter(e.sig for e in ids_evs)
                victims = [d for d in ports if d]
                text = (f"{src} probed {plural(len(all_ports), 'distinct port')} on {join_and([self.host_label(v) for v in victims], 3)}"
                        f" in {fmt_dur(span)} ({', '.join(names)}{', ...' if len(plist) > 14 else ''}).")
                if blocked:
                    text += f" The firewall blocked {plural(blocked, 'attempt')}."
                if nmap:
                    text += " SYN packets with TCP window 1024 are the Nmap -sS signature."
                if sigs:
                    text += f" IDS confirmed: '{sigs.most_common(1)[0][0]}' ({plural(len(ids_evs), 'alert')})."
                sev = "high" if len(all_ports) >= 100 else "medium"
                self.det("port_scan", evs, attackers=[src], victims=victims, severity=sev,
                         confidence="high" if (ids_evs or len(best) >= 15) else "medium", summary=text,
                         name="Port scan" + (" (Nmap SYN)" if nmap or any("nmap" in (k or "").lower() for k in sigs) else ""),
                         details={"ports": plist[:500], "port_count": len(all_ports), "blocked": blocked,
                                  "allowed": sum(1 for e in evs if e.kind != "ids" and e.action == "allow"),
                                  "ids_signatures": [[k, v] for k, v in sigs.most_common(5)],
                                  "services": names})
                self.attacker_srcs.add(src)
                continue
            # horizontal sweep
            by_port = defaultdict(set)
            for dst, c in ports.items():
                for p in c:
                    by_port[p].add(dst)
            sweep = [(p, d) for p, d in by_port.items() if len(d) >= 10]
            if sweep:
                p, dsts = max(sweep, key=lambda x: len(x[1]))
                evs = [e for e in s["evs"] if e.dport == p]
                self.det("network_sweep", evs, attackers=[src], victims=list(dsts)[:50],
                         summary=f"{src} contacted port {p} on {plural(len(dsts), 'different host')} - a horizontal sweep for live systems.",
                         details={"port": p, "hosts": sorted(dsts)[:100]})
                self.attacker_srcs.add(src)
            elif s["blocked"] >= 10:
                evs = [e for e in s["evs"] if e.action == "block"]
                self.det("fw_blocked", evs, attackers=[src], victims=list(ports),
                         summary=f"The firewall blocked {plural(s['blocked'], 'connection attempt')} from {src}.",
                         details={"blocked": s["blocked"]}, confidence="medium")
        # distributed scans: sibling IPs of one external /24, each probing only a few ports
        flagged = {a for d in self.dets if d["type"] in ("port_scan", "network_sweep") for a in d["attackers"]}
        nets = defaultdict(lambda: {"srcs": set(), "ports": set(), "evs": [], "dsts": set(), "max_per_ip": 0})
        for src, s in per.items():
            if src in flagged or ":" in src or is_internal(src):
                continue
            n = nets[src.rsplit(".", 1)[0]]
            n["srcs"].add(src)
            mine = set()
            for dst, c in s["ports"].items():
                mine |= set(c)
                n["dsts"].add(dst)
            n["ports"] |= mine
            n["max_per_ip"] = max(n["max_per_ip"], len(mine))
            n["evs"] += s["evs"]
        for net, n in nets.items():
            blocked = sum(1 for e in n["evs"] if e.action == "block")
            if len(n["srcs"]) >= 4 and len(n["ports"]) >= 8 and (blocked >= len(n["evs"]) / 2 or n["max_per_ip"] <= 3):
                plist = sorted(n["ports"])
                names = [f"{p}/{PORT_NAMES[p]}" if p in PORT_NAMES else str(p) for p in plist[:12]]
                tss = [e.ts for e in n["evs"] if e.ts is not None]
                span = (max(tss) - min(tss)) if tss else None
                self.det("port_scan", n["evs"], attackers=sorted(n["srcs"]), victims=n["dsts"], confidence="medium",
                         name=f"Distributed port scan from {net}.0/24",
                         summary=(f"{len(n['srcs'])} hosts from {net}.0/24 each probed a few ports, {plural(len(plist), 'distinct port')} together, "
                                  f"on {join_and([self.host_label(d) for d in n['dsts']], 3)} in {fmt_dur(span)} ({', '.join(names)}). "
                                  f"Spreading a scan across many IPs is used to dodge per-IP thresholds; {plural(blocked, 'attempt')} were blocked."),
                         details={"ports": plist[:500], "port_count": len(plist), "blocked": blocked, "source_ips": sorted(n["srcs"]),
                                  "services": names})
                self.attacker_srcs.update(n["srcs"])

    # ------------------------------------------------------------------ web
    def _rule_web(self, R):
        by_src = defaultdict(list)
        for ev in R:
            if ev.kind == "web" and ev.src:
                by_src[ev.src].append(ev)
        srcs = set(by_src)
        for t in WEB_ATTACK_TYPES + ("web_scan",):
            srcs |= {s for s in self.ids_by.get(t, {}) if s}
        for src in srcs:
            evs = by_src.get(src, [])
            attack = defaultdict(list)
            scan_evs, probes, admin, err4xx, methods, malformed = [], [], [], [], [], []
            tools, generic = Counter(), Counter()
            for ev in evs:
                tags = dict(ev.tags) if ev.tags else {}
                specific = [t for t in tags if t in WEB_ATTACK_TYPES]
                for t in specific:
                    attack[t].append(ev)
                if "scanner_tool" in tags and not specific:
                    tools[tags["scanner_tool"]] += 1
                    scan_evs.append(ev)
                elif "scanner_generic" in tags:
                    generic[tags["scanner_generic"]] += 1
                if not specific:
                    if "sensitive_probe" in tags:
                        probes.append(ev)
                    elif "admin_probe" in tags:
                        admin.append(ev)
                    if (ev.status or 0) >= 400:
                        err4xx.append(ev)
                if "method_abuse" in tags:
                    methods.append(ev)
                if "malformed_request" in tags:
                    malformed.append(ev)
            ids_scan = self.ids_by.get("web_scan", {}).get(src, [])
            st = self.ipstat.get(src)
            total_web = st.web if st else len(evs)
            n404 = st.status.get(404, 0) if st else 0
            exposed = [e for e in probes if e.status and 200 <= e.status < 300 and (e.size or 0) > 0]
            paths4xx = {e.path.split("?")[0] for e in err4xx if e.path}
            is_scan = bool(tools) or bool(ids_scan) or len(probes) + len(admin) >= 8
            if is_scan:
                ev_all = scan_evs + probes + admin + ids_scan + err4xx[:500] + methods + malformed
                tool_s = join_and(sorted(tools, key=lambda k: -tools[k])) or "an automated scanner"
                probed = Counter(e.path.split("?")[0] for e in probes + admin if e.path)
                tss = [e.ts for e in ev_all if e.ts is not None]
                span = (max(tss) - min(tss)) if tss else None
                text = f"{src} ran {tool_s} against the web server ({plural(len(scan_evs) or len(ev_all), 'request')} in {fmt_dur(span)})"
                if probed:
                    text += f", probing {plural(len(probed), 'sensitive path')} such as {join_and(list(probed)[:5])}"
                text += "."
                if n404 and total_web:
                    text += f" {round(100 * n404 / total_web)}% of its requests got 404 (nothing found)" + (
                        "." if not exposed else ", but some sensitive files were served (see below).")
                if ids_scan:
                    text += f" IDS confirmed: '{ids_scan[0].sig}' ({plural(len(ids_scan), 'alert')})."
                self.det("web_scan", ev_all, attackers=[src], victims=self._web_victims(ev_all),
                         summary=text, name=f"Web vulnerability scan ({tool_s})" if tools else None,
                         details={"tools": [[k, v] for k, v in tools.most_common()],
                                  "probed_paths": [[k, v] for k, v in probed.most_common(25)],
                                  "status": dict(Counter(e.status for e in scan_evs + probes + admin if e.status)),
                                  "ids_alerts": len(ids_scan), "requests": len(scan_evs)})
                self.attacker_srcs.add(src)
            elif probes or admin:
                ev_all = probes + admin
                probed = Counter(e.path.split("?")[0] for e in ev_all if e.path)
                what = ("sensitive file or admin path" if probes and admin else
                        "sensitive file" if probes else "admin / login page")
                codes = Counter(e.status for e in ev_all if e.status)
                n_found = sum(v for c, v in codes.items() if 200 <= c < 300)
                if codes and set(codes) <= {404, 410}:
                    outcome = f"All returned {join_and(sorted(str(c) for c in codes))} - nothing was found."
                elif n_found:
                    outcome = f"{plural(n_found, 'request')} returned HTTP 2xx - verify what was served."
                else:
                    outcome = None
                self.det("sensitive_file_probe", ev_all, attackers=[src], victims=self._web_victims(ev_all),
                         severity="medium" if len(ev_all) >= 5 else "low", confidence="medium",
                         name=None if probes else "Admin / login page probing",
                         summary=f"{src} requested {plural(len(ev_all), what)}: {join_and(list(probed)[:6])}."
                                 + (f" {outcome}" if outcome else ""),
                         details={"probed_paths": [[k, v] for k, v in probed.most_common(25)],
                                  "status": dict(codes), "kinds": (["sensitive"] if probes else []) + (["admin"] if admin else []),
                                  **({"outcome": outcome} if outcome else {})})
            elif len(err4xx) >= 30 and len(paths4xx) >= 20:
                self.det("dir_bruteforce", err4xx, attackers=[src], victims=self._web_victims(err4xx),
                         summary=f"{src} triggered {plural(len(err4xx), 'error response')} on {plural(len(paths4xx), 'distinct path')}: wordlist-based content discovery.",
                         details={"distinct_paths": len(paths4xx), "sample": sorted(paths4xx)[:20]})
                self.attacker_srcs.add(src)
            if exposed:
                files = Counter(e.path.split("?")[0] for e in exposed)
                self.det("sensitive_data_exposure", exposed, attackers=[src], victims=self._web_victims(exposed),
                         confidence="medium",
                         summary=f"Sensitive files were served to {src} with HTTP 2xx: {join_and(list(files)[:5])}. "
                                 f"Treat their contents (keys, passwords, source) as leaked - verify the server did not just return a generic page.",
                         details={"files": [[k, v] for k, v in files.most_common(20)]})
            for t in WEB_ATTACK_TYPES:
                evs_t = attack.get(t, []) + self.ids_by.get(t, {}).get(src, [])
                if evs_t:
                    self._web_attack(src, t, evs_t)
        self._merge_web_scans()

    def _merge_web_scans(self):
        """Sibling IPs of one /24 running the same scanner = one scanning operation."""
        groups = defaultdict(list)
        for d in self.dets:
            if d["type"] != "web_scan" or len(d["attackers"]) != 1 or not d["details"].get("tools") or ":" in d["attackers"][0]:
                continue
            key = (d["attackers"][0].rsplit(".", 1)[0], tuple(sorted(t for t, _ in d["details"]["tools"])))
            groups[key].append(d)
        for (net, tools), ds in groups.items():
            if len(ds) < 2:
                continue
            keep = ds[0]
            det = keep["details"]
            tool_c = Counter(dict(det["tools"]))
            probed = Counter(dict(det["probed_paths"]))
            for d in ds[1:]:
                self.dets.remove(d)
                keep["attackers"] = sorted(set(keep["attackers"]) | set(d["attackers"]))
                keep["victims"] = sorted(set(keep["victims"]) | set(d["victims"]))
                keep["_idx"] += d["_idx"]
                keep["count"] += d["count"]
                keep["evidence_total"] += d["evidence_total"]
                keep["evidence"] += d["evidence"]
                fs = [x for x in (keep["first_seen"], d["first_seen"]) if x is not None]
                ls = [x for x in (keep["last_seen"], d["last_seen"]) if x is not None]
                keep["first_seen"], keep["last_seen"] = (min(fs) if fs else None), (max(ls) if ls else None)
                det["requests"] += d["details"].get("requests", 0)
                det["ids_alerts"] += d["details"].get("ids_alerts", 0)
                tool_c.update(dict(d["details"]["tools"]))
                probed.update(dict(d["details"]["probed_paths"]))
            keep["evidence"] = sorted(keep["evidence"], key=lambda e: e.get("ts") or 0)[:30]
            det["tools"] = [[k, v] for k, v in tool_c.most_common()]
            det["probed_paths"] = [[k, v] for k, v in probed.most_common(25)]
            det["source_ips"] = keep["attackers"]
            span = (keep["last_seen"] - keep["first_seen"]) if keep["first_seen"] is not None else None
            tool_s = join_and(list(tools))
            keep["name"] = f"Web vulnerability scan ({tool_s}) from {net}.0/24"
            keep["summary"] = (f"{len(keep['attackers'])} hosts from {net}.0/24 ({join_and(keep['attackers'], 4)}) ran {tool_s} against "
                               f"the web server: {plural(det['requests'] or keep['count'], 'request')} in {fmt_dur(span)} - one scanning "
                               f"operation spread over several IPs." + (f" Paths probed include {join_and([p for p, _ in det['probed_paths'][:5]])}."
                                                                        if det["probed_paths"] else ""))

    def _web_victims(self, evs):
        v = {e.dst for e in evs if e.dst}
        if not v and len(self.host2ip) == 1:
            v = set(self.host2ip.values())
        return v

    def _web_attack(self, src, t, evs):
        web = [e for e in evs if e.kind == "web"]
        ids = [e for e in evs if e.kind == "ids"]
        endpoints = Counter((e.path or "").split("?")[0] for e in web if e.path)
        status = Counter(e.status for e in web if e.status)
        tools = Counter(dict(e.tags).get("scanner_tool") for e in web if dict(e.tags).get("scanner_tool"))
        payloads = []
        for e in web:
            p = url_decode(e.path or "")
            if p not in payloads:
                payloads.append(p[:160])
        name = ATTACKS[t]["name"]
        exploits = sorted({str(d)[9:] for e in web for tt, d in e.tags if tt == t and str(d).startswith("exploit: ")})
        if exploits:
            name = f"{join_and(exploits)} exploit attempt"
        text = f"{src} sent {plural(len(web) or len(ids), ATTEMPT_NOUN.get(t, 'attack attempt'))}"
        if tools:
            text += f" using {join_and(list(tools))}"
        if endpoints:
            text += f" to {join_and(list(endpoints)[:4])}"
        text += "."
        if exploits:
            text += f" Matches the known {join_and(exploits)} exploit pattern - patch the affected product."
        techniques = []
        if t == "sqli":
            low = " ".join(payloads).lower()
            for k, label in (("union", "UNION-based extraction"), ("sleep(", "time-based blind"),
                             ("benchmark(", "time-based blind"), ("waitfor", "time-based blind"),
                             ("or 1=1", "boolean / auth bypass"), ("'1'='1", "boolean / auth bypass"),
                             ("drop table", "destructive stacked query"), ("information_schema", "schema enumeration")):
                if k in low and label not in techniques:
                    techniques.append(label)
            if techniques:
                text += f" Techniques: {join_and(techniques)}."
        sev = None
        outcome = None
        possible_success = False
        if web:
            n = len(web)
            ok = [e for e in web if e.status and 200 <= e.status < 300]
            err = [e for e in web if e.status and 500 <= e.status < 600]
            n5, n2 = len(err), len(ok)
            nblk = sum(v for s, v in status.items() if s in (401, 403, 406, 418, 429, 444))
            parts = []
            if n5:
                parts.append(f"{'All' if n5 == n else n5} returned HTTP 500 - the payload reached the backend and broke it, "
                             "a strong sign the endpoint is injectable")
            if n2:
                err_sizes = {e.size for e in err if e.size}
                same = [e for e in ok if e.size and e.size in err_sizes]
                last = ok[-1]
                desc = f"`{url_decode(last.path or '')[:70]}` at {self.tfmt(last.ts)}"
                if same and len(same) == n2:
                    parts.append(f"{n2} returned HTTP 200 ({desc}) but with the same body size as the error pages "
                                 f"({last.size} bytes) - probably the same error page; verify in the app logs")
                else:
                    parts.append(f"{n2} returned HTTP 2xx ({desc}) with a different body - the attack may have SUCCEEDED")
                    possible_success = True
            if nblk:
                parts.append(f"{nblk} were blocked (HTTP {join_and(sorted({s for s in status if s in (401, 403, 406, 418, 429, 444)}))})")
            n4 = sum(v for s_, v in status.items() if 400 <= s_ < 500 and s_ not in (401, 403, 404, 406, 418, 429, 444))
            if not parts and status.get(404):
                parts.append("the targeted endpoints returned 404 (not present)")
            elif n4 and not n2:
                parts.append(f"{n4} were rejected with HTTP {join_and(sorted({s_ for s_ in status if 400 <= s_ < 500}))} - no sign of success")
            if parts:
                outcome = "; ".join(parts) + "."
                outcome = outcome[0].upper() + outcome[1:]
            if possible_success and t in ("sqli", "webshell", "cmd_injection", "log4shell", "path_traversal", "rfi", "xxe", "ssrf"):
                sev = "critical"
        if outcome:
            text += " " + outcome
        if ids:
            text += f" IDS confirmed: '{ids[0].sig}' ({plural(len(ids), 'alert')})."
        self.det(t, evs, attackers=[src], victims=self._web_victims(evs), severity=sev,
                 confidence="high" if (ids or len(web) >= 2) else "medium", summary=text,
                 name=(f"{name} ({join_and(list(tools))})" if tools else name) + (" - possible success" if possible_success else ""),
                 details={"endpoints": [[k, v] for k, v in endpoints.most_common(15)],
                          "payloads": payloads[:12], "status": {str(k): v for k, v in status.items()},
                          "techniques": techniques, "tools": [[k, v] for k, v in tools.most_common()],
                          "ids_alerts": len(ids), "outcome": outcome, "possible_success": possible_success,
                          "exploits": exploits})
        self.attacker_srcs.add(src)

    # ----------------------------------------------------------------- auth
    def _rule_auth(self, R):
        fails, pam, succ, probes, sessions = (defaultdict(list) for _ in range(5))
        api_use = defaultdict(list)       # successful cloud API calls (CloudTrail): proof someone holds valid credentials
        for ev in R:
            if ev.fmt == "cloudtrail" and ev.kind == "host" and ev.user and ev.src and not is_internal(ev.src):
                api_use[(ev.src, ev.user)].append(ev)
                continue
            if ev.kind not in ("auth", "windows") or not ev.outcome:
                continue
            if ev.outcome == "session":
                sessions[(ev.host, ev.user)].append(ev)
                continue
            if not ev.src:
                continue
            {"fail": fails, "fail_pam": pam, "success": succ, "probe": probes}.get(ev.outcome, probes)[ev.src].append(ev)
        for k, v in pam.items():
            if k not in fails:
                fails[k] = v
        ids_bf = self.ids_by.get("brute_force", {})
        self.fail_index = fails
        for src in set(fails) | set(ids_bf) | {s for s, v in probes.items() if len(v) >= 10}:
            f = fails.get(src, [])
            by_svc = defaultdict(list)
            for e in f:
                by_svc[e.service or "login"].append(e)
            ids = [e for e in ids_bf.get(src, [])]
            if not by_svc and ids:
                svc0 = next((e.service for e in ids if e.service), None)
                by_svc[svc0 or ("ssh" if any(e.dport == 22 for e in ids) else "login")] = []
            if not by_svc and len(probes.get(src, [])) >= 10:
                by_svc["ssh"] = []
            for svc, lst in by_svc.items():
                ids_s = [e for e in ids if (e.service or svc) == svc or (svc == "ssh" and e.dport == 22 and not e.service)]
                pr = probes.get(src, []) if svc == "ssh" else []
                if len(lst) < 5 and not (ids_s and len(lst) >= 2) and not (not lst and (ids_s or len(pr) >= 10)):
                    continue
                users = Counter(e.user for e in lst if e.user)
                invalid = sum(1 for e in lst if e.invalid_user)
                tss = [e.ts for e in lst if e.ts is not None]
                span = (max(tss) - min(tss)) if len(tss) > 1 else 0
                rate = len(lst) / max(span / 60.0, 1.0)
                hosts = {e.host for e in lst if e.host} or {e.dst for e in lst if e.dst}
                svc_l = {"ssh": "SSH", "ftp": "FTP", "mail": "mail (SMTP/IMAP)", "db": "database", "web": "web",
                         "windows": "Windows", "rdp": "RDP", "smb": "SMB", "vpn": "VPN", "aws": "AWS console"}.get(svc, svc)
                if lst:
                    if span < 1:
                        pace = "within 1 s"
                    elif span < 120:
                        pace = f"in {fmt_dur(span)}"
                    elif len(lst) / (span / 60.0) >= 1:
                        pace = f"in {fmt_dur(span)} (~{len(lst) / (span / 60.0):.0f}/min)"
                    elif len(lst) / (span / 3600.0) >= 1:
                        pace = f"in {fmt_dur(span)} (~{len(lst) / (span / 3600.0):.0f}/hour, slow and spread out)"
                    else:
                        pace = f"spread over {fmt_dur(span)}"
                    text = (f"{src} made {plural(len(lst), f'failed {svc_l} login')} {pace} "
                            f"against {join_and([self.host_label(h) for h in hosts], 3) or 'the server'}")
                    if len(users) >= 2:
                        text += f", rotating through {plural(len(users), 'username')} ({join_and([u for u, _ in users.most_common(12)], 12)})"
                    elif users:
                        text += f" for user '{next(iter(users))}'"
                    text += "."
                    if invalid:
                        text += f" {plural(invalid, 'attempt')} used accounts that do not exist (user enumeration)."
                    if users.get("root"):
                        text += f" Root was targeted {plural(users['root'], 'time')}."
                elif ids_s and any(e.fmt == "fail2ban" for e in ids_s):
                    text = (f"fail2ban banned {src} from {svc_l} after repeated failed logins "
                            f"({plural(sum(1 for e in ids_s if 'Ban' in (e.sig or '')), 'ban')}).")
                else:
                    text = f"{src} probed the {svc_l} service ({plural(len(pr), 'connection')} without completing a login)."
                if ids_s and not any(e.fmt == "fail2ban" for e in ids_s):
                    text += f" IDS confirmed: '{ids_s[0].sig}' ({plural(len(ids_s), 'alert')})."
                sev = "high" if (len(lst) >= 10 or (lst and not is_internal(src))) else ("medium" if (lst or ids_s) else "low")
                spray = len(users) >= 5 and max(users.values()) <= max(4, len(lst) // len(users) + 1)
                self.det("brute_force", lst + ids_s + pr[:200], attackers=[src], victims=hosts | {e.dst for e in ids_s if e.dst},
                         severity=sev, users=list(users), hosts=hosts,
                         name=f"{svc_l[0].upper() + svc_l[1:]} brute force" + (" (password spraying)" if spray and len(users) >= 8 else ""),
                         summary=text, confidence="high" if len(lst) >= 10 or ids_s else "medium",
                         details={"service": svc, "service_label": svc_l, "failures": len(lst),
                                  "usernames": [[u, c] for u, c in users.most_common(30)],
                                  "invalid_users": invalid, "rate_per_min": round(rate, 1), "ids_alerts": len(ids_s),
                                  "spraying": spray})
                self.attacker_srcs.add(src)
        # successful logins after failures / from attackers => compromise
        for src, lst in succ.items():
            done = set()
            fl = sorted((e for e in fails.get(src, []) if e.ts is not None), key=lambda e: e.ts)
            fl_ts = [e.ts for e in fl]
            for ev in lst:
                prior = fl[:bisect_right(fl_ts, ev.ts)] if ev.ts is not None else []
                hostile = src in self.attacker_srcs and not is_internal(src)
                if len(prior) < 3 and not hostile:
                    if ev.user == "root" and not is_internal(src) and ev.method == "password" and ("root", src) not in done:
                        done.add(("root", src))
                        self.det("root_login", [ev], attackers=[src], victims=[ev.host or ev.dst], users=["root"],
                                 hosts=[ev.host], confidence="medium",
                                 summary=f"Direct root login with a password from external IP {src} at {self.tfmt(ev.ts)}.")
                    continue
                key = (ev.user, src)
                if key in done:
                    continue
                done.add(key)
                sess = [s for s in sessions.get((ev.host, ev.user), [])
                        if s.ts is not None and ev.ts is not None and 0 <= s.ts - ev.ts <= 120]
                first_fail = prior[0].ts if prior else None
                method = {"password": "password", "publickey": "SSH key", "keyboard-interactive/pam": "password"}.get(
                    ev.method, ev.method or {"rdp": "RDP", "smb": "SMB", "windows": "Windows", "aws": "AWS console"}.get(ev.service, "login"))
                text = (f"SUCCESSFUL {method} login as '{ev.user}' from {src} on {self.host_label(ev.host or ev.dst)} at {self.tfmt(ev.ts)}")
                if prior:
                    text += f", right after {plural(len(prior), 'failed attempt')} over {fmt_dur(ev.ts - first_fail)}"
                    if any(e.user == ev.user for e in prior):
                        text += f" ({sum(1 for e in prior if e.user == ev.user)} on '{ev.user}' itself)"
                text += ". The attacker guessed valid credentials - the account is compromised."
                if sess:
                    text += f" A session was opened for '{ev.user}' {fmt_dur(sess[0].ts - ev.ts)} later."
                d = self.det("account_compromise", [ev] + sess[:3], attackers=[src],
                             victims=[ev.dst or self.host2ip.get(ev.host) or ev.host], users=[ev.user], hosts=[ev.host],
                             summary=text, name=f"Account compromised: '{ev.user}' ({method} brute force)" if prior
                             else f"Account compromised: '{ev.user}' (login from attacking IP)",
                             details={"user": ev.user, "method": method, "failures_before": len(prior),
                                      "guessing_time_s": (ev.ts - first_fail) if prior and ev.ts else None,
                                      "host": ev.host})
                # show the last failures as context, without counting them in this detection's time span
                ctx = [dict(e.as_dict(), context=True) for e in prior[-4:]]
                d["evidence"] = ctx + d["evidence"]
                self.compromised_users[(ev.host, ev.user)] = (ev.ts, src)
                vic = ev.dst or self.host2ip.get(ev.host)
                if vic:
                    self.compromised_ips.setdefault(vic, ev.ts)
        # AWS API calls made as a user from the IP that was brute-forcing that user's console login:
        # the IP holds working credentials (password or access keys) even though no console login succeeded
        for (src, user), calls in api_use.items():
            calls = sorted(calls, key=lambda e: e.ts or 0)
            ev = calls[0]
            fl = sorted((e for e in fails.get(src, []) if e.ts is not None), key=lambda e: e.ts)
            prior = [e for e in fl if ev.ts is None or e.ts <= ev.ts]
            if not (src in self.attacker_srcs or len(prior) >= 5) or (ev.host, user) in self.compromised_users:
                continue
            names = list(dict.fromkeys(e.sig for e in calls if e.sig))
            text = (f"'{user}' made {plural(len(calls), 'successful AWS API call')} ({join_and(names[:4])}) from {src} "
                    f"starting {self.tfmt(ev.ts)}")
            if prior:
                text += f", after {plural(len(prior), 'failed console login')} from the same IP over {fmt_dur((ev.ts or prior[-1].ts) - prior[0].ts)}"
            text += (f". Whoever controls {src} holds valid credentials for '{user}' (a password or access keys)"
                     " - the account is compromised.")
            d = self.det("account_compromise", calls[:20], attackers=[src], victims=[], users=[user], hosts=[],
                         summary=text, name=f"Account compromised: '{user}' (AWS API use from attacking IP)",
                         details={"user": user, "method": "AWS API", "failures_before": len(prior), "api_calls": names[:10]})
            d["evidence"] = [dict(e.as_dict(), context=True) for e in prior[-4:]] + d["evidence"]
            self.compromised_users[(ev.host, user)] = (ev.ts, src)

    # ------------------------------------------------------------ host level
    def _rule_host(self, R):
        logins = defaultdict(list)
        for ev in R:
            if ev.kind == "auth" and ev.outcome == "success" and ev.user and ev.src:
                logins[(ev.host, ev.user)].append((ev.ts or 0, ev.src))
        groups = defaultdict(list)
        for ev in R:
            if not ev.tags or ev.kind in ("web", "ids", "firewall", "flow", "dns"):
                continue
            for tag, detail in ev.tags:
                dtype = CMD_TAG_TYPE.get(tag)
                if dtype:
                    groups[(dtype, ev.host or ev.dst or "?", ev.user or "?")].append((ev, tag, detail))
        for (dtype, host, user), items in groups.items():
            evs = [e for e, _, _ in items]
            first = min((e.ts for e in evs if e.ts is not None), default=None)
            attrib = None
            for ts, ip in sorted(logins.get((None if host == "?" else host, user), [])):
                if first is None or ts <= first:
                    attrib = ip
            comp = self.compromised_users.get((None if host == "?" else host, user))
            after_comp = comp and first is not None and comp[0] is not None and first >= comp[0]
            hl = self.host_label(None if host == "?" else host)
            if hl == "?":
                hl = "the AWS account" if any(e.fmt == "cloudtrail" for e, _, _ in items) else "an unknown host"
            who = f"'{user}'" if user != "?" else "a user"
            actors = [attrib] if attrib else []
            if not actors:
                srcs = Counter(e.src for e in evs if e.src and not is_internal(e.src))
                if srcs:
                    actors = [srcs.most_common(1)[0][0]]
            victims = [self.host2ip.get(host) or (host if host != "?" else None)]
            if dtype == "suspicious_discovery" and not after_comp and len(evs) < 5:
                continue
            if dtype == "priv_esc":
                ok = [e for e, tag, _ in items if tag == "cmd_priv_esc"]
                fails = [e for e, tag, _ in items if tag == "sudo_fail"]
                if not ok and len(fails) < 3 and not any("NOT in sudoers" in str(d) for _, _, d in items):
                    continue
                if ok:
                    cmds = [e.cmd or dict(e.tags).get("cmd_priv_esc") for e in ok]
                    text = f"{who} on {hl} gained root: {join_and([f'`{c}`' for c in cmds[:3]])} at {self.tfmt(ok[0].ts)}"
                    if after_comp:
                        text += f", {fmt_dur(ok[0].ts - comp[0])} after the account was taken over from {comp[1]}"
                    text += "."
                    sev = "critical" if after_comp else "high"
                    name = "Privilege escalation to root" + (" by compromised account" if after_comp else "")
                else:
                    text = f"{who} on {hl} failed sudo/su {plural(len(fails), 'time')} ({join_and(sorted({str(d) for _, t, d in items if t == 'sudo_fail'}), 3)})."
                    sev, name = "medium", "Privilege escalation attempt"
                self.det("priv_esc", evs, attackers=actors, victims=victims, users=[user], hosts=[host],
                         severity=sev, name=name, summary=text,
                         details={"commands": [e.cmd for e in evs if e.cmd][:10], "after_compromise": bool(after_comp)})
                if ok:
                    self.compromised_ips.setdefault(victims[0], first)
                continue
            if dtype == "malware_download":
                d0 = [d for _, t, d in items if t == "cmd_download"]
                urls = [d["url"] for d in d0 if isinstance(d, dict)]
                outs = [d.get("out") for d in d0 if isinstance(d, dict) and d.get("out")]
                runas = {getattr(e, "runas", None) for e in evs} - {None}
                text = f"{who}{' (as ' + join_and(sorted(runas)) + ')' if runas else ''} on {hl} downloaded {join_and(urls[:3])}"
                if outs:
                    text += f" into {join_and(outs[:3])}"
                text += f" at {self.tfmt(first)}."
                flags = []
                if any(d.get("hidden") for d in d0 if isinstance(d, dict)):
                    flags.append("hidden file name (starts with '.') to evade casual listing")
                if any(d.get("to_tmp") for d in d0 if isinstance(d, dict)):
                    flags.append("written to a world-writable temp directory")
                if any(d.get("piped") for d in d0 if isinstance(d, dict)):
                    flags.append("piped straight into a shell")
                if flags:
                    text += " Red flags: " + "; ".join(flags) + "."
                if after_comp:
                    text += f" Performed by the account compromised from {comp[1]}."
                hosts_dl = []
                for u in urls:
                    h = u.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
                    hosts_dl.append(h)
                d = self.det("malware_download", evs, attackers=actors + [h for h in hosts_dl if _looks_ip(h)],
                             victims=victims, users=[user], hosts=[host], summary=text,
                             details={"urls": urls, "files": outs, "download_hosts": hosts_dl, "runas": sorted(runas),
                                      "after_compromise": bool(after_comp)})
                for h in hosts_dl:
                    self.download_hosts[h] = d
                self.compromised_ips.setdefault(victims[0], first)
                continue
            dets_text = sorted({str(dt if not isinstance(dt, dict) else dt.get("url")) for _, _, dt in items})
            cmds = [e.cmd for e in evs if e.cmd]
            base = {"reverse_shell": "ran a reverse-shell command", "persistence": "set up persistence",
                    "defense_evasion": "tampered with logs/defenses", "credential_dumping": "accessed credential stores",
                    "crypto_miner": "ran crypto-mining software", "suspicious_execution": "ran obfuscated / temp-dir commands",
                    "suspicious_discovery": "ran reconnaissance commands", "account_lockout": "had accounts locked out"}[dtype]
            text = f"{who} on {hl} {base}: {join_and([f'`{c[:90]}`' for c in (cmds or dets_text)[:3]], 3)}."
            if after_comp:
                text += f" Performed after the account was compromised from {comp[1]}."
            sev = "critical" if (after_comp and dtype in ("persistence", "defense_evasion", "suspicious_execution")) else None
            self.det(dtype, evs, attackers=actors, victims=victims, users=[user], hosts=[host], severity=sev,
                     summary=text, details={"commands": cmds[:10], "indicators": dets_text[:10]})
            if dtype in ("reverse_shell", "persistence", "credential_dumping", "crypto_miner", "defense_evasion"):
                self.compromised_ips.setdefault(victims[0], first)

    # ------------------------------------------------------------------- C2
    def _rule_c2(self, R):
        flows = defaultdict(list)
        ids_flag = set()
        for ev in self.ids_c2:
            if not (ev.src and ev.dst):
                continue
            if is_internal(ev.src) or not is_internal(ev.dst):
                key = (ev.src, ev.dst, ev.dport)
            else:
                key = (ev.dst, ev.src, ev.sport)
            flows[key].append(ev)
            ids_flag.add(key)
        for ev in R:
            if ev.kind not in ("firewall", "flow") or not (ev.src and ev.dst) or ev.dport is None:
                continue
            outbound = ev.direction == "out" or (ev.direction is None and is_internal(ev.src) and not is_internal(ev.dst))
            if not outbound or is_internal(ev.dst):
                continue
            key = (ev.src, ev.dst, ev.dport)
            if ev.dport in SUSPICIOUS_PORTS or key in ids_flag or ev.dport not in (80, 443, 53, 123, 853):
                flows[key].append(ev)
        for (victim, c2, port), evs in flows.items():
            ids = [e for e in evs if e.kind == "ids"]
            susp = port in SUSPICIOUS_PORTS
            times = sorted({round(e.ts) for e in evs if e.ts is not None})
            beacon = _beacon(times)
            if not (ids or susp or (beacon and len(times) >= 6)):
                continue
            blocked = sum(1 for e in evs if e.action == "block")
            dtype = "c2_beacon" if (beacon and (ids or susp or len(times) >= 6)) else "c2_connection"
            corroborated = bool(ids) or susp
            sev = "critical" if (corroborated and (beacon or any((e.prio or 3) == 1 for e in ids))) else "high"
            text = (f"{self.host_label(victim)} opened {plural(len(times) or len(evs), 'outbound connection')} to {c2}:{port}"
                    f" between {self.tfmt(times[0] if times else None)} and {self.tfmt(times[-1] if times else None)}")
            if beacon:
                text += f" - a regular beacon every ~{beacon['period']:.0f} s (jitter {beacon['jitter'] * 100:.0f}%), the heartbeat of a live remote-control session"
            text += "."
            if susp:
                text += f" Port {port} is a classic {SUSPICIOUS_PORTS[port]} port."
            if ids:
                text += f" IDS: '{ids[0].sig}' ({plural(len(ids), 'alert')})."
            if blocked:
                text += f" {plural(blocked, 'attempt')} were blocked."
            if c2 in self.download_hosts:
                text += f" {c2} is the same server the payload was downloaded from - one attacker infrastructure."
            if not corroborated:
                text += " No IDS alert or known-bad port backs this up: confirm the process behind it (it may be a legitimate agent heartbeat)."
            self.det(dtype, evs, attackers=[c2], victims=[victim], severity=sev, summary=text,
                     confidence="high" if corroborated else "medium",
                     name=("C2 beaconing / reverse shell" if dtype == "c2_beacon" and corroborated else
                           "Periodic beaconing (possible C2)" if dtype == "c2_beacon" else None),
                     details={"c2": c2, "port": port, "connections": len(times) or len(evs),
                              "beacon_period_s": round(beacon["period"], 1) if beacon else None,
                              "jitter_pct": round(beacon["jitter"] * 100, 1) if beacon else None,
                              "ids_alerts": len(ids), "port_reputation": SUSPICIOUS_PORTS.get(port),
                              "same_as_payload_host": c2 in self.download_hosts})
            first = times[0] if times else None
            self.compromised_ips.setdefault(victim, first)

    def _rule_lateral(self, R):
        if not self.compromised_ips:
            return
        per = defaultdict(list)
        for ev in R:
            if ev.src in self.compromised_ips and ev.dst and is_internal(ev.dst) and ev.dst != ev.src \
                    and ev.dport in LATERAL_PORTS and ev.kind in ("firewall", "flow", "ids", "auth"):
                since = self.compromised_ips[ev.src]
                if since is None or ev.ts is None or ev.ts >= since:
                    per[ev.src].append(ev)
        for src, evs in per.items():
            dsts = Counter(e.dst for e in evs)
            self.det("lateral_movement", evs, attackers=[src], victims=list(dsts),
                     summary=f"Compromised host {self.host_label(src)} connected to {plural(len(dsts), 'internal host')} over "
                             f"{join_and(sorted({PORT_NAMES.get(e.dport, str(e.dport)) for e in evs}))} after the compromise.",
                     details={"targets": [[k, v] for k, v in dsts.most_common(20)]})

    def _rule_dns(self, R):
        per = defaultdict(list)
        subs = defaultdict(set)
        for ev in R:
            if ev.kind != "dns" or not ev.query:
                continue
            labels = ev.query.split(".")
            base = ".".join(labels[-2:]) if len(labels) >= 2 else ev.query
            if any(t == "dns_suspicious" for t, _ in ev.tags):
                per[base].append(ev)
            if len(subs[base]) < 2000:
                subs[base].add(ev.query)
        for base, evs in per.items():
            if len(evs) < 10 and len(subs[base]) < 100:
                continue
            clients = Counter(e.src for e in evs if e.src)
            self.det("dns_tunnel", evs, attackers=[base] if _looks_ip(base) else [], victims=list(clients),
                     summary=f"{plural(len(evs), 'suspicious DNS query', 'suspicious DNS queries')} for random-looking subdomains of {base} "
                             f"({plural(len(subs[base]), 'unique name')}) from {join_and(list(clients)[:4])} - consistent with DNS tunneling.",
                     details={"domain": base, "unique_subdomains": len(subs[base]), "examples": [e.query for e in evs[:5]]})

    def _rule_exfil(self, R):
        per = defaultdict(lambda: [0, []])
        for ev in R:
            if ev.bytes_out and ev.src and ev.dst and is_internal(ev.src) and not is_internal(ev.dst):
                per[(ev.src, ev.dst)][0] += ev.bytes_out
                per[(ev.src, ev.dst)][1].append(ev)
        for ev_list in self.ids_by.get("data_exfil", {}).values():
            for ev in ev_list:
                per[(ev.src, ev.dst)][1].append(ev)
                per[(ev.src, ev.dst)][0] += 0
        for (src, dst), (total, evs) in per.items():
            ids = [e for e in evs if e.kind == "ids"]
            if total < 100 * 1024 * 1024 and not ids:
                continue
            self.det("data_exfil", evs, attackers=[dst], victims=[src], severity="high" if total >= 500 * 2**20 or ids else "medium",
                     summary=f"{self.host_label(src)} sent {total / 2**20:.0f} MB to external host {dst}." + (f" IDS: '{ids[0].sig}'." if ids else ""),
                     details={"bytes": total})

    def _rule_dos(self, R):
        for src, mins in self.web_rate.items():
            if not mins:
                continue
            minute, peak = max(mins.items(), key=lambda kv: kv[1])
            if peak < 300:
                continue
            evs = [e for e in R if e.src == src and e.kind == "web"][:300]
            self.det("dos", evs, attackers=[src], severity="high" if peak >= 600 else "medium",
                     confidence="medium", extra_idx=(),
                     summary=f"{src} sent up to {peak:,} HTTP requests per minute (peak at {self.tfmt(minute * 60)}) - flood or aggressive bot.",
                     details={"peak_per_min": peak, "total": sum(mins.values())})
        for src, evs in self.ids_by.get("dos", {}).items():
            self.det("dos", evs, attackers=[src], summary=f"IDS reported denial-of-service traffic from {src}: '{evs[0].sig}'.",
                     details={"ids_alerts": len(evs)})

    def _rule_ids_rest(self, R):
        groups = defaultdict(list)
        for ev in self.ids_other:
            groups[ev.sid or ev.sig].append(ev)
        flagged = set()
        for d in self.dets:
            flagged.update(d["attackers"])
        for key, evs in groups.items():
            sig = evs[0].sig
            prio = min((e.prio or 3) for e in evs)
            srcs = Counter(e.src for e in evs if e.src)
            dsts = Counter(e.dst for e in evs if e.dst)
            sev = {1: "high", 2: "medium", 3: "low"}.get(prio, "info")
            internal_srcs = [s for s in srcs if is_internal(s)]
            likely_fp = (prio >= 3 and len(srcs) >= 3 and len(internal_srcs) == len(srcs)
                         and not (set(srcs) & flagged))
            text = (f"IDS signature '{sig}' fired {plural(len(evs), 'time')} from {plural(len(srcs), 'source')} "
                    f"({join_and(list(srcs)[:5])}) to {join_and([self.host_label(d) for d in list(dsts)[:3]])}.")
            if "attack_response" in sig.lower().replace(" ", "_") and dsts and all((e.dport or 0) in (80, 443, 8080) for e in evs):
                text += (" It is a response-side rule, yet it fires on client->server traffic to the web port"
                         " during normal browsing.")
            if likely_fp:
                text += " Only internal hosts with otherwise normal activity trigger it - most likely a false positive; tune or suppress the rule."
                sev = "low"
            self.det("ids_alert", evs, attackers=list(srcs) if not likely_fp else [],
                     victims=list(dsts), severity=sev, confidence="low" if likely_fp else "medium",
                     name=f"IDS: {sig[:80]}" + (" (likely false positive)" if likely_fp else ""), summary=text,
                     details={"signature": sig, "sid": evs[0].sid, "priority": prio, "classification": evs[0].cls,
                              "sources": [[k, v] for k, v in srcs.most_common(20)], "likely_false_positive": likely_fp})
            if likely_fp:
                self.dets[-1]["noisy_sources"] = list(srcs)

    # ------------------------------------------------------------- finalize
    def _finalize(self):
        dets = self.dets
        for d in dets:
            if d["first_seen"] is None:
                d["first_seen"] = d["last_seen"] = None
        dets.sort(key=lambda d: (d["first_seen"] if d["first_seen"] is not None else INF, -SEV_RANK[d["severity"]]))
        for i, d in enumerate(dets, 1):
            d["id"] = f"D{i:02d}"
        # raise per-event severity to its detection's severity
        sev_arr = self.ev_sev
        for d in dets:
            s = SEV_TO_NUM[d["severity"]]
            if d["confidence"] == "low":
                s = min(s, 1)
            for i in d["_idx"]:
                if sev_arr[i] < s:
                    sev_arr[i] = s

        timeline = self._timeline(dets)
        ips = self._ips(dets)
        chain = self._kill_chain(dets)
        sev_counts = Counter(d["severity"] for d in dets)
        risk = self._risk(dets, chain)
        story = [{"id": d["id"], "ts": d["first_seen"], "end": d["last_seen"], "stage": d["stage"],
                  "stage_label": d["stage_label"], "severity": d["severity"], "title": d["name"], "text": d["summary"]}
                 for d in dets if d["confidence"] != "low" and SEV_RANK[d["severity"]] >= SEV_RANK["medium"]]
        iocs = self._iocs(dets)
        recs = self._recommendations(dets)
        notable = self._notable()
        for d in dets:
            d.pop("_idx", None)
        total_susp = sum(1 for s in self.ev_sev if s >= 1)
        return {
            "detections": dets, "ips": ips, "timeline": timeline, "kill_chain": chain, "risk": risk,
            "severity_counts": {s: sev_counts.get(s, 0) for s in reversed(SEVERITIES)}, "story": story,
            "iocs": iocs, "recommendations": recs, "notable_events": notable,
            "headline": self._headline(dets, ips),
            "assets": self._assets(dets),
            "stats": {"events": self.n, "retained": len(self.retained), "not_retained": self.dropped,
                      "suspicious_events": total_susp, "no_timestamp": self.no_ts, "kinds": dict(self.kinds),
                      "formats": dict(self.fmts.most_common()), "unique_ips": len(self.ipstat),
                      "time_start": self.t0, "time_end": self.t1, "multi_day": self.multi_day,
                      "host_map": self.ip2host},
        }

    def _timeline(self, dets):
        if self.t0 is None:
            return None
        span = max(1.0, self.t1 - self.t0)
        steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
                 172800, 604800, 2592000]
        step = next((s for s in steps if span / s <= 90), steps[-1])
        start = math.floor(self.t0 / step) * step
        n = int((self.t1 - start) // step) + 1
        series = {k: [0] * n for k in ("normal", "low", "medium", "high", "critical")}
        names = ("normal", "low", "medium", "high", "critical")
        ts_arr, sev_arr = self.ev_ts, self.ev_sev
        for i in range(self.n):
            t = ts_arr[i]
            if t != t:
                continue
            b = int((t - start) // step)
            if 0 <= b < n:
                series[names[sev_arr[i]]][b] += 1
        for d in dets:
            bins = Counter()
            for e in d["evidence"]:
                pass
            for i in d["_idx"]:
                t = ts_arr[i] if i < len(ts_arr) else NAN
                if t == t:
                    bins[int((t - start) // step)] += 1
            d["bins"] = sorted([b, c] for b, c in bins.items() if 0 <= b < n)
        return {"start": start, "step": step, "n": n, "series": series}

    def _ips(self, dets):
        roles = defaultdict(set)
        by_ip = defaultdict(list)
        for d in dets:
            noisy = set(d.get("noisy_sources") or [])
            for ip in d["attackers"]:
                if not _looks_ip(ip):
                    continue
                if d["type"] in ("c2_beacon", "c2_connection"):
                    roles[ip].add("c2 server")
                elif d["type"] == "malware_download" and ip in d["details"].get("download_hosts", []):
                    roles[ip].add("payload host")
                elif d["type"] == "data_exfil":
                    roles[ip].add("exfil destination")
                else:
                    roles[ip].add("attacker")
                by_ip[ip].append(d)
            for ip in d["victims"]:
                if not _looks_ip(ip):
                    continue
                roles[ip].add("compromised" if (d["type"] in COMPROMISE_TYPES or d["type"] == "priv_esc") else "target")
                by_ip[ip].append(d)
            for ip in noisy:
                roles[ip].add("noisy IDS source")
                by_ip[ip].append(d)
        out = []
        for ip, st in self.ipstat.items():
            cls, label = classify_ip(ip)
            r = roles.get(ip, set())
            ds = by_ip.get(ip, [])
            score = 0
            for d in ds:
                if ip in d["attackers"] or "c2 server" in r or "payload host" in r:
                    w = SEV_WEIGHT[d["severity"]] if d["confidence"] != "low" else 1
                    score += w
            if r & {"c2 server", "payload host"}:
                score = max(score, 85)
            if any(d["type"] == "account_compromise" and ip in d["attackers"] for d in ds):
                score += 20
            if "compromised" in r:
                score = max(score, 90)
            elif "target" in r and not (r & {"attacker", "c2 server"}):
                score = max(score, min(60, max((SEV_WEIGHT[d["severity"]] for d in ds), default=0)))
            score = min(100, score)
            if r & {"c2 server", "payload host"}:
                verdict = "Malicious - attacker infrastructure"
            elif "attacker" in r and score >= 60:
                verdict = "Malicious"
            elif "compromised" in r:
                verdict = "Compromised"
            elif "attacker" in r and score >= 20:
                verdict = "Suspicious"
            elif "attacker" in r:
                verdict = "Low risk"
            elif "target" in r:
                verdict = "Targeted"
            elif "noisy IDS source" in r:
                verdict = "Benign (noisy IDS rule)"
            else:
                verdict = "Benign"
            level = "critical" if score >= 80 else "high" if score >= 55 else "medium" if score >= 25 else "low" if score >= 8 else "info"
            if verdict.startswith("Benign"):
                level = "info"
            attacks = []
            for d in ds:
                if ip in d["attackers"] and d["name"] not in attacks:
                    attacks.append(d["name"])
            against = []
            for d in ds:
                if ip in d["victims"] and d["name"] not in against:
                    against.append(d["name"])
            rec = None
            if verdict.startswith("Malicious") or verdict == "Suspicious":
                rec = f"sudo ufw insert 1 deny from {ip}" if "attacker" in r else f"sudo ufw insert 1 deny out to {ip}"
            elif verdict == "Compromised":
                rec = "Isolate this host, preserve evidence, rebuild from a clean image"
            out.append({
                "ip": ip, "class": cls, "class_label": label, "roles": sorted(r), "verdict": verdict, "level": level,
                "score": score, "events": st.as_src + st.as_dst, "as_src": st.as_src, "as_dst": st.as_dst,
                "first_seen": st.first if st.first != INF else None, "last_seen": st.last if st.last != -INF else None,
                "detections": [d["id"] for d in ds], "attacks": attacks[:12], "attacked_by": against[:12],
                "users": [u for u, _ in st.users.most_common(10)], "ports": [p for p, _ in st.dports.most_common(15)],
                "user_agents": [u for u, _ in st.uas.most_common(4)], "sources": dict(st.kinds),
                "status": {str(k): v for k, v in st.status.most_common(8)}, "auth_fail": st.auth_fail,
                "auth_ok": st.auth_ok, "blocked": st.blocked, "hostname": self.ip2host.get(ip),
                "action": rec,
            })
        out.sort(key=lambda x: (-x["score"], -x["events"]))
        self.ip_total = len(out)
        return out[:500]

    def _kill_chain(self, dets):
        res = []
        for key, label, tid in STAGES:
            ds = [d for d in dets if d["stage"] == key and d["confidence"] != "low"]
            res.append({"stage": key, "label": label, "tactic": tid, "observed": bool(ds),
                        "severity": max((d["severity"] for d in ds), key=lambda s: SEV_RANK[s]) if ds else None,
                        "detections": [d["id"] for d in ds],
                        "first_seen": min((d["first_seen"] for d in ds if d["first_seen"] is not None), default=None)})
        return res

    def _risk(self, dets, chain):
        real = [d for d in dets if d["confidence"] != "low"]
        if not real:
            low = any(dets)
            return {"score": 8 if low else 0, "level": "low" if low else "info",
                    "verdict": "Only low-confidence alerts" if low else "No threats detected"}
        top = max(real, key=lambda d: SEV_RANK[d["severity"]])["severity"]
        base = {"critical": 85, "high": 65, "medium": 40, "low": 15, "info": 5}[top]
        stages = sum(1 for c in chain if c["observed"])
        ncrit = sum(1 for d in real if d["severity"] == "critical")
        cap = {"critical": 100, "high": 84, "medium": 64, "low": 39, "info": 14}[top]
        score = min(cap, base + min(14, 2 * stages + ncrit))
        compromise = any(d["type"] in COMPROMISE_TYPES for d in real)
        verdict = ("Active compromise detected" if compromise and top == "critical" else
                   {"critical": "Critical threats detected", "high": "High-risk attack activity",
                    "medium": "Suspicious activity", "low": "Low-risk anomalies", "info": "Informational"}[top])
        return {"score": score, "level": top, "verdict": verdict, "stages_observed": stages, "compromise": compromise}

    def _headline(self, dets, ips):
        attackers = [i for i in ips if "attacker" in i["roles"] and i["class"] == "external"] or \
                    [i for i in ips if "attacker" in i["roles"]]
        if not attackers:
            if dets:
                d = max(dets, key=lambda d: SEV_RANK[d["severity"]])
                return d["summary"]
            return "No attack activity found in these logs."
        a = attackers[0]["ip"]
        chain = [d for d in dets if a in d["attackers"] and d["confidence"] != "low"]
        comp_hosts = {v for d in chain if d["type"] == "account_compromise" for v in d["victims"]}
        if comp_hosts or any(d["type"] == "account_compromise" for d in chain):
            chain += [d for d in dets if d not in chain and d["type"] in ("c2_beacon", "c2_connection", "malware_download",
                                                                            "priv_esc", "persistence", "defense_evasion",
                                                                            "reverse_shell", "lateral_movement")]
        chain.sort(key=lambda d: d["first_seen"] if d["first_seen"] is not None else INF)
        phrases = []
        for d in chain:
            t = d["type"]
            det = d["details"]
            v = join_and([self.host_label(x) for x in d["victims"][:2]], 2)
            p = {
                "port_scan": f"port-scanned {v or 'the server'}",
                "network_sweep": "swept the network for live hosts",
                "web_scan": f"ran {join_and([k for k, _ in det.get('tools', [])]) or 'a web vulnerability scanner'}",
                "dir_bruteforce": "enumerated hidden web paths",
                "sensitive_file_probe": ("probed for secret files" if det.get("kinds") == ["sensitive"] else
                                         "probed for admin / login pages" if det.get("kinds") == ["admin"] else
                                         "probed for secret files and admin pages"),
                "sensitive_data_exposure": "downloaded exposed secret files",
                "brute_force": f"brute-forced {det.get('service_label') or det.get('service', 'logins')}"
                               + (f" ({det['failures']} failures)" if det.get("failures") else ""),
                "account_compromise": f"broke into account '{det.get('user')}'",
                "root_login": "logged in directly as root",
                "priv_esc": "escalated to root",
                "malware_download": f"downloaded {join_and(det.get('files') or det.get('urls') or ['a payload'], 2)}"
                                    + (f" from {join_and(det.get('download_hosts', []), 2)}" if det.get("download_hosts") else ""),
                "reverse_shell": "spawned a reverse shell",
                "c2_beacon": f"opened a C2 channel to {det.get('c2')}:{det.get('port')}"
                             + (f" (beacon every {det['beacon_period_s']:.0f} s)" if det.get("beacon_period_s") else ""),
                "c2_connection": f"connected out to {det.get('c2')}:{det.get('port')}",
                "persistence": "installed persistence", "defense_evasion": "tampered with logs",
                "credential_dumping": "dumped credentials", "lateral_movement": "moved laterally",
                "crypto_miner": "started a crypto-miner", "data_exfil": "exfiltrated data",
                "dns_tunnel": "tunneled data over DNS", "dos": "flooded the server",
            }.get(t)
            if t in WEB_ATTACK_TYPES:
                p = f"tried {ATTACKS[t]['name'].split(' (')[0]}" + (f" ({join_and([k for k, _ in det.get('tools', [])])})" if det.get("tools") else "")
            if p and p not in phrases:
                phrases.append(p)
        if not phrases:
            return f"{a} attacked the environment."
        if len(phrases) == 1:
            types_a = {d["type"] for d in chain}
            others = {x for d in dets if d["type"] in types_a and d["confidence"] != "low" for x in d["attackers"] if x != a}
            if len(others) >= 2:                    # internet background noise: many IPs doing the same thing
                return f"{a} {phrases[0]}; {len(others)} other IPs did the same."
            return f"{a} {phrases[0]}."
        return f"{a} " + ", ".join(phrases[:-1]) + ", then " + phrases[-1] + "."

    def _assets(self, dets):
        assets = {}
        for d in dets:
            for v in d["victims"]:
                a = assets.setdefault(v, {"asset": v, "label": self.host_label(v), "detections": [], "status": "Targeted"})
                a["detections"].append(d["id"])
                if d["type"] in COMPROMISE_TYPES or d["type"] == "priv_esc":
                    a["status"] = "Compromised"
        return sorted(assets.values(), key=lambda a: (a["status"] != "Compromised", -len(a["detections"])))[:50]

    def _iocs(self, dets):
        ips, urls, files, users, uas, sigs, domains = {}, [], [], [], [], [], []
        ranked = sorted(dets, key=lambda d: -SEV_RANK[d["severity"]])
        for d in ranked:
            if d["confidence"] == "low":
                continue
            for ip in d["attackers"]:
                if _looks_ip(ip) and not is_internal(ip):
                    lst = ips.setdefault(ip, [])
                    short = d["name"].split(" (")[0].split(":")[0]
                    if short not in lst:
                        lst.append(short)
            for e in d["evidence"]:
                if e.get("kind") == "ids" and e.get("sig") and e["sig"] not in sigs:
                    sigs.append(e["sig"])
        ips = {k: join_and(v, 4) for k, v in ips.items()}
        for d in dets:
            if d["confidence"] == "low":
                continue
            det = d["details"]
            for u in det.get("urls", []):
                if u not in urls:
                    urls.append(u)
            for f in det.get("files", []):
                f = f[0] if isinstance(f, list) else f
                if d["type"] == "malware_download" and f not in files:
                    files.append(f)
            if d["type"] in ("account_compromise", "priv_esc", "malware_download"):
                for u in d["users"]:
                    if u not in users:
                        users.append(u)
            for t, _ in det.get("tools", []):
                if t not in uas:
                    uas.append(t)
            if d["type"] == "dns_tunnel" and det.get("domain"):
                domains.append(det["domain"])
            for h in det.get("download_hosts", []):
                if not _looks_ip(h) and h not in domains:
                    domains.append(h)
        return {"ips": [{"value": k, "context": v} for k, v in ips.items()], "urls": urls[:50], "domains": domains[:50],
                "files": files[:50], "users": users[:50], "tools": uas[:30], "signatures": sigs[:30]}

    def _recommendations(self, dets):
        recs = []
        seen = set()

        def add(prio, key, title, detail, cmd=None, ref=None):
            if key in seen:
                for r in recs:
                    if r["key"] == key and prio < r["priority"]:
                        # a more urgent reason for the same action: show that reason
                        r.update(priority=prio, title=title, detail=detail,
                                 command=cmd or r["command"], detection=ref or r["detection"])
                return
            seen.add(key)
            recs.append({"priority": prio, "title": title, "detail": detail, "command": cmd, "detection": ref, "key": key})
        real = [d for d in dets if d["confidence"] != "low"]
        breachers = {ip for d in real if d["type"] == "account_compromise" for ip in d["attackers"]}
        for ip in sorted(breachers):
            add(1, f"block:{ip}", f"Block attacker {ip}", "It broke into an account on this network - block it everywhere (firewall, VPN, WAF).",
                f"sudo ufw insert 1 deny from {ip}", None)
        for d in real:
            t, det = d["type"], d["details"]
            if t in ("c2_beacon", "c2_connection", "reverse_shell"):
                v = join_and([self.host_label(x) for x in d["victims"]])
                add(1, f"isolate:{v}", f"Isolate {v} now",
                    f"It has an active command-and-control channel ({det.get('c2', '?')}:{det.get('port', '?')}). Cut its network "
                    "access but keep it powered on so memory can be captured for forensics.",
                    f"sudo ufw deny out to {det['c2']}" if det.get("c2") else None, d["id"])
            elif t == "account_compromise":
                u = det.get("user")
                add(1, f"acct:{u}", f"Lock the compromised account '{u}'",
                    "Lock it, kill its sessions, then rotate its password and SSH keys and review ~/.ssh/authorized_keys, crontab and sudo rights.",
                    f"sudo usermod -L {u} && sudo pkill -KILL -u {u}", d["id"])
            elif t == "malware_download":
                files = det.get("files") or []
                add(1, "payload", f"Quarantine the payload {join_and(files) or ''}".strip(),
                    "Hash it and move it out of reach (do not just delete it - it is evidence), then hunt for what it started "
                    "(ps auxf, ss -tpn, crontab -l, systemctl list-units).",
                    (f"sudo sha256sum {files[0]} && sudo mkdir -p /root/quarantine && sudo mv {files[0]} /root/quarantine/" if files else None), d["id"])
                for h in det.get("download_hosts", []):
                    add(1, f"block:{h}", f"Block payload host {h}", "Deny all traffic to and from the server that hosted the payload.",
                        f"sudo ufw deny out to {h} && sudo ufw insert 1 deny from {h}" if _looks_ip(h) else None, d["id"])
            elif t == "priv_esc" and det.get("after_compromise"):
                u = join_and(d["users"])
                add(2, f"sudo:{u}", f"Review sudo rights of {u}", "The compromised account could become root. Remove broad sudo rights (ALL / shells) and audit everything run as root since the break-in.",
                    f"sudo -l -U {d['users'][0]}" if d["users"] else None, d["id"])
            elif t == "brute_force":
                n_fail = det.get("failures") or 0
                for ip in d["attackers"]:
                    add(2, f"block:{ip}", f"Block {ip}",
                        f"It brute-forced {det.get('service_label') or det.get('service') or 'logins'}"
                        + (f" ({n_fail} failed logins)." if n_fail else "."),
                        f"sudo ufw insert 1 deny from {ip}", d["id"])
                if det.get("service") == "ssh":
                    add(2, "sshd", "Harden SSH", "Disable password logins and direct root login, then add fail2ban so guessing is blocked automatically.",
                        "sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl restart ssh && sudo apt install -y fail2ban", d["id"])
            elif t in WEB_ATTACK_TYPES:
                eps = [k for k, _ in det.get("endpoints", [])][:4]
                exploits = det.get("exploits") or []
                short = join_and(exploits) if exploits else ATTACKS[t]["name"].split(" (")[0]
                label = f"{join_and(exploits)} exploit" if exploits else ATTACKS[t]["name"]
                hit = bool(det.get("possible_success"))
                codes = [int(k) for k in (det.get("status") or {}) if str(k).isdigit()]
                # reached the app: any 2xx/5xx answer, or no HTTP status at all (IDS-only evidence)
                landed = hit or not codes or any(200 <= c < 300 or 500 <= c < 600 for c in codes)
                why = ". ".join(ATTACKS[t]["remediation"]) + "." + (f" Evidence: {det['outcome']}" if det.get("outcome") else "")
                if t == "webshell":
                    add(1 if hit else 2, f"fix:{t}",
                        f"Remove the web shell {join_and(eps)} and find how it was uploaded" if hit and eps
                        else f"Check {join_and(eps) or 'the web root'} for a web shell", why, None, d["id"])
                elif exploits:   # a named product exploit: the fix is a patch, not an endpoint change
                    why = (f"Install the vendor security update for {short}, then check the server for web shells, "
                           "new accounts and scheduled tasks created around the attempt time."
                           + (f" Evidence: {det['outcome']}" if det.get("outcome") else ""))
                    add(2 if landed else 3, f"fix:{t}:{short}",
                        f"Patch the server against {short}" if landed else f"Confirm the server is patched against {short}",
                        ("" if landed else "The attempts were rejected, so there is no sign of success. ") + why, None, d["id"])
                elif landed:
                    add(2, f"fix:{t}", f"Fix {short} in {join_and(eps) or 'the web app'}", why, None, d["id"])
                else:
                    add(3, f"fix:{t}", f"Confirm {join_and(eps) or 'the web app'} is not vulnerable to {short}",
                        "The attempts were rejected, so there is no sign of success. " + why, None, d["id"])
                for ip in d["attackers"]:
                    add(1 if hit else 2, f"block:{ip}", f"Block {ip}",
                        f"Source of {label} attempts" + (" that may have succeeded." if hit else "."),
                        f"sudo ufw insert 1 deny from {ip}", d["id"])
            elif t == "sensitive_data_exposure":
                add(1, "exposed", "Remove exposed secret files and rotate their secrets", d["summary"], None, d["id"])
                for ip in d["attackers"]:
                    add(2, f"block:{ip}", f"Block {ip}", "It downloaded exposed secret files.",
                        f"sudo ufw insert 1 deny from {ip}", d["id"])
            elif t in ("port_scan", "web_scan", "dir_bruteforce", "network_sweep"):
                atk = d["attackers"]
                nets = {a.rsplit(".", 1)[0] for a in atk if a.count(".") == 3}
                if len(atk) >= 3 and len(nets) == 1 and all(a.count(".") == 3 for a in atk):
                    # one coordinated scan from sibling IPs: block the /24 once instead of listing every host
                    net = next(iter(nets)) + ".0/24"
                    add(3, f"block:{net}", f"Block {net}",
                        f"{len(atk)} hosts from this /24 ran one coordinated {ATTACKS[t]['name'].lower()}.",
                        f"sudo ufw insert 1 deny from {net}", d["id"])
                else:
                    for ip in atk:
                        add(3, f"block:{ip}", f"Block {ip}", f"Source of {d['name'].lower()}.", f"sudo ufw insert 1 deny from {ip}", d["id"])
            elif t in ("persistence", "defense_evasion", "credential_dumping", "crypto_miner", "lateral_movement", "data_exfil", "dns_tunnel", "webshell"):
                title = ATTACKS[t]["remediation"][0]
                if t == "dns_tunnel" and det.get("domain"):
                    title += f" {det['domain']}"
                add(1, f"{t}", title, d["summary"], None, d["id"])
        if any(d["type"] in COMPROMISE_TYPES for d in real):
            add(2, "forensics", "Preserve evidence, then rebuild",
                "Take a disk image / VM snapshot and copy logs off the host before cleanup. A root-level compromise cannot be "
                "cleaned reliably - rebuild from a known-good image and rotate every credential that lived on it.", None, None)
        for d in dets:
            if d["details"].get("likely_false_positive"):
                add(4, f"tune:{d['details'].get('sid')}", f"Tune noisy IDS rule {d['details'].get('sid')}",
                    f"'{d['details'].get('signature')}' fires on normal internal traffic; suppress it for internal sources so real alerts stand out.", None, d["id"])
        recs.sort(key=lambda r: r["priority"])
        for r in recs:
            r.pop("key", None)
        return recs[:25]

    def _notable(self, cap=3000):
        sev = self.ev_sev
        evs = [e for e in self.retained if sev[e.idx] >= 1]
        if len(evs) > cap:
            hi = [e for e in evs if sev[e.idx] >= 2]
            lo = [e for e in evs if sev[e.idx] < 2]
            evs = hi[:cap] + lo[:max(0, cap - len(hi))]
        evs.sort(key=lambda e: (e.ts if e.ts is not None else INF, e.idx))
        out = []
        for e in evs:
            d = e.as_dict()
            d["sev"] = NUM_TO_SEV[sev[e.idx]]
            out.append(d)
        return out


def _beacon(times):
    if len(times) < 4:
        return None
    iv = [b - a for a, b in zip(times, times[1:]) if b - a >= 1]
    if len(iv) < 3:
        return None
    m = mean(iv)
    if m <= 0:
        return None
    cv = pstdev(iv) / m
    if cv <= 0.25 and 2 <= m <= 6 * 3600:
        return {"period": m, "jitter": cv}
    return None


def _looks_ip(s):
    if not s:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False
