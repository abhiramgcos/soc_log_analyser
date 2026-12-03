"""Scan orchestration: files -> events -> analysis result (plain dict)."""
from __future__ import annotations

import time

from .detect import Analyzer
from .parsers import Budget, LineParser, iter_events, iter_sources

FORMAT_LABELS = {
    "web_access": "Web access log (Apache/Nginx)", "web_error": "Web server error log", "iis_w3c": "IIS W3C log",
    "json_web": "Web log (JSON)", "snort_fast": "Snort/Suricata fast alerts", "suricata_eve": "Suricata EVE JSON",
    "syslog_auth": "SSH / auth log", "syslog_sudo": "sudo log", "syslog_su": "su log", "syslog_account": "account changes",
    "syslog_cron": "cron log", "syslog_ftp": "FTP auth log", "syslog_mail": "mail auth log", "syslog_db": "database auth log",
    "ufw": "UFW firewall", "netfilter": "iptables / netfilter", "cisco_asa": "Cisco ASA", "aws_vpc_flow": "AWS VPC flow logs",
    "kv": "key=value firewall (Fortinet/PAN)", "cef": "CEF events", "fail2ban": "fail2ban", "auditd": "Linux auditd",
    "windows_event": "Windows events (JSON)", "windows_xml": "Windows events (XML)", "windows_csv": "Windows events (CSV)",
    "windows_text": "Windows events (text)", "dns_query": "DNS query log", "json_dns": "DNS log (JSON)",
    "json_flow": "Network flows (JSON/Zeek)", "zeek_ssh": "Zeek ssh.log", "cloudtrail": "AWS CloudTrail",
    "csv": "CSV", "json": "JSON lines", "syslog": "Syslog (other programs)", "generic": "Unrecognized / free text",
}


class Progress:
    def __init__(self, total_bytes=0):
        self.total_bytes = total_bytes
        self.bytes = 0
        self.lines = 0
        self.events = 0
        self.stage = "queued"
        self.file = ""
        self.started = time.time()

    def as_dict(self):
        pct = None
        if self.stage == "parsing" and self.total_bytes:
            pct = min(99.0, 100.0 * self.bytes / self.total_bytes)
        elif self.stage in ("correlating", "saving"):
            pct = 99.0
        elif self.stage == "done":
            pct = 100.0
        return {"stage": self.stage, "file": self.file, "lines": self.lines, "events": self.events,
                "bytes": self.bytes, "total_bytes": self.total_bytes, "percent": pct,
                "elapsed": round(time.time() - self.started, 1)}


def scan(files, max_bytes=600 * 2**20, max_lines=3_000_000, progress: Progress | None = None):
    """files: iterable of (name, binary file object)."""
    t0 = time.time()
    progress = progress or Progress()
    progress.stage = "parsing"
    budget = Budget(max_bytes, max_lines)
    analyzer = Analyzer()
    parser = LineParser()
    warnings, file_stats = [], []
    for name, fobj in files:
        for display, stream in iter_sources(name, fobj, budget, warnings):
            progress.file = display
            stats = {"name": display}
            for ev in iter_events(display, stream, budget, parser, stats):
                analyzer.add(ev)
                if analyzer.n % 4000 == 0:
                    progress.lines = budget.lines
                    progress.events = analyzer.n
                    progress.bytes = budget.bytes
            stats.setdefault("lines", 0)
            stats["formats_named"] = {FORMAT_LABELS.get(k, k): v for k, v in stats.get("formats", {}).items()}
            file_stats.append(stats)
    progress.lines, progress.events, progress.bytes = budget.lines, analyzer.n, budget.bytes
    progress.stage = "correlating"
    result = analyzer.finish()
    if analyzer.dropped:
        warnings.append(f"Very large input: {analyzer.dropped:,} low-priority events were counted but not kept for correlation.")
    if budget.truncated:
        warnings.append(f"Input truncated at {budget.lines:,} lines / {budget.bytes / 2**20:.0f} MB (server limit).")
    if analyzer.n and analyzer.no_ts == analyzer.n:
        warnings.append("No timestamps recognized - the timeline is unavailable, detections are still listed.")
    result["files"] = file_stats
    result["warnings"] = warnings
    result["truncated"] = budget.truncated
    result["stats"]["lines"] = budget.lines
    result["stats"]["bytes"] = budget.bytes
    result["stats"]["formats_named"] = {FORMAT_LABELS.get(k, k): v for k, v in result["stats"]["formats"].items()}
    result["stats"]["ip_total"] = getattr(analyzer, "ip_total", len(result["ips"]))
    # syslog-style timestamps carry no year: the year shown is a guess (latest date not in the future)
    result["stats"]["year_assumed"] = any(fs.get("year_assumed") for fs in file_stats)
    result["duration_ms"] = int((time.time() - t0) * 1000)
    progress.stage = "done"
    return result
