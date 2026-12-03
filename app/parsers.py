"""Log readers and parsers.

Turns any supported log line into a normalized ``Event``. Unknown formats still
yield a generic event (timestamp + IPs + signature tags), so no line is ignored.
"""
from __future__ import annotations

import bz2
import calendar
import csv
import gzip
import io
import ipaddress
import itertools
import json
import lzma
import re
import tarfile
import time
import zipfile
from collections import Counter
from functools import lru_cache
from urllib.parse import unquote_plus

from . import signatures as sig

MAX_LINE = 8192
RAW_KEEP = 700

MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


class Event:
    """A normalized log event. Class attributes are defaults; instances only
    store what their parser set, which keeps memory low on big logs."""
    ts = None          # epoch seconds (UTC) or None
    src = None         # source IP
    dst = None         # destination IP
    sport = None
    dport = None
    proto = None
    user = None
    host = None        # reporting host name (syslog)
    prog = None        # program (sshd, sudo, kernel...)
    kind = "generic"   # web|auth|firewall|ids|host|windows|dns|flow|generic
    fmt = "generic"    # concrete format name
    method = None
    path = None
    status = None
    size = None
    ua = None
    action = None      # allow|block
    direction = None   # in|out
    msg = ""
    sig = None         # IDS signature / event title
    sid = None
    prio = None
    cls = None
    outcome = None     # fail|success (auth)
    service = None     # ssh|ftp|web|windows|rdp|mail|db|sudo|su
    cmd = None
    eid = None         # Windows event id
    bytes_out = None
    query = None       # DNS query name
    invalid_user = False
    pid = None
    raw = ""
    file = ""
    line = 0
    idx = 0
    tags = ()          # tuple[(tag, detail)]

    def as_dict(self):
        d = {"idx": self.idx, "file": self.file, "line": self.line, "ts": self.ts,
             "kind": self.kind, "fmt": self.fmt, "raw": self.raw}
        for k in ("src", "dst", "sport", "dport", "proto", "user", "host", "method", "path",
                  "status", "ua", "action", "direction", "sig", "prio", "outcome", "service",
                  "cmd", "eid", "query"):
            v = getattr(self, k)
            if v is not None:
                d[k] = v
        if self.tags:
            d["tags"] = sorted({t for t, _ in self.tags})
        return d


# --------------------------------------------------------------------------- time
@lru_cache(maxsize=4096)
def _epoch(y, mo, d, h=0, mi=0, s=0, frac=0.0, off=0):
    if not (1 <= mo <= 12 and 1 <= d <= 31 and 0 <= h < 24 and 0 <= mi < 60 and 0 <= s <= 61):
        return None
    if not (1970 <= y <= 2100):
        return None
    return calendar.timegm((y, mo, d, h, mi, min(s, 59), 0, 0, 0)) + frac - off


@lru_cache(maxsize=256)
def _tzoff(tz):
    if not tz or tz in ("Z", "z", "UTC", "GMT"):
        return 0
    tz = tz.replace(":", "")
    if len(tz) != 5 or tz[0] not in "+-":
        return 0
    sign = 1 if tz[0] == "+" else -1
    return sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)


RE_ISO = re.compile(r'(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})([.,]\d+)?\s?(Z|[+-]\d{2}:?\d{2}|UTC)?')
RE_APACHE_TS = re.compile(r'(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?')
RE_SYSLOG_TS = re.compile(r'([A-Z][a-z]{2})\s+(\d{1,2})(?:\s+(\d{4}))?\s+(\d{2}):(\d{2}):(\d{2})(\.\d+)?')
RE_SNORT_TS = re.compile(r'(\d{2})/(\d{2})(?:/(\d{2,4}))?-(\d{2}):(\d{2}):(\d{2})(\.\d+)?')
RE_SLASH_TS = re.compile(r'(\d{4})/(\d{2})/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})')
RE_US_TS = re.compile(r'\b(\d{1,2})/(\d{1,2})/(\d{4})[ ,T]+(\d{1,2}):(\d{2}):(\d{2})\s*([AaPp][Mm])?')
RE_APACHE_ERR_TS = re.compile(r'^\[(?:[A-Z][a-z]{2}) ([A-Z][a-z]{2}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2})(\.\d+)? (\d{4})\]')
RE_EPOCH = re.compile(r'^\d{9,10}(?:\.\d+)?$')
RE_YEAR_HINT = re.compile(r'(?:/(20\d\d):|\b(20\d\d)-\d\d-\d\d|\b\d\d/\d\d/(20\d\d)\b|\b[A-Z][a-z]{2} \d{1,2} (20\d\d) |\b(20\d\d)\.[01]\d\.[0-3]\d\b)')


def ts_iso(m):
    y, mo, d, h, mi, s, frac, tz = m.groups()
    f = float(frac.replace(",", ".")) if frac else 0.0
    return _epoch(int(y), int(mo), int(d), int(h), int(mi), int(s), f, _tzoff(tz))


def ts_apache(m):
    d, mon, y, h, mi, s, tz = m.groups()
    mo = MONTHS.get(mon.lower())
    if not mo:
        return None
    return _epoch(int(y), mo, int(d), int(h), int(mi), int(s), 0.0, _tzoff(tz))


def any_ts(text, ctx):
    """Best-effort timestamp search anywhere in a line."""
    m = RE_ISO.search(text)
    if m:
        return ts_iso(m)
    m = RE_APACHE_TS.search(text)
    if m:
        return ts_apache(m)
    m = RE_SYSLOG_TS.search(text)
    if m:
        return ctx.syslog_ts(m)
    m = RE_SLASH_TS.search(text)
    if m:
        y, mo, d, h, mi, s = map(int, m.groups())
        return _epoch(y, mo, d, h, mi, s)
    m = RE_US_TS.search(text)
    if m:
        return ts_us(m)
    return _extra_ts(text, ctx)


# application-log layouts: (regex, field order). y=4-digit year, yy=2-digit year, b=month name
RE_EXTRA_TS = (
    (re.compile(r'\b(\d{4})[.-](\d{2})[.-](\d{2})[ T_.-](\d{2})[:.](\d{2})[:.](\d{2})\b'), "y m d"),  # 2005.11.09 12:01:01, 2005-06-03-15.42.50
    (re.compile(r'\b(20\d{2})(\d{2})(\d{2})[-T ]?(\d{2}):?(\d{2}):?(\d{2})\b'), "y m d"),            # 20171223-22:15:29, 20240101T101500
    (re.compile(r'\b(\d{1,2})-([A-Za-z]{3})-(\d{4})[ :](\d{2}):(\d{2}):(\d{2})'), "d b y"),           # 01-Jan-2024 10:00:00 (Tomcat)
    (re.compile(r'^(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.\d{3}\b'), "m d"),                    # Android logcat 03-17 16:13:38.811
    (re.compile(r'^\[(\d{2})\.(\d{2}) (\d{2}):(\d{2}):(\d{2})\]'), "m d"),                           # Proxifier [10.30 16:49:06]
    (re.compile(r'^(\d{2})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})\b'), "yy m d"),                    # log4j / Spark 17/06/09 20:10:40
    (re.compile(r'^(\d{2})(\d{2})(\d{2}) (\d{2})(\d{2})(\d{2})\b'), "yy m d"),                        # HDFS 081109 203615
)


def _extra_ts(text, ctx):
    head = text[:160]
    for rx, order in RE_EXTRA_TS:
        m = rx.search(head)
        if not m:
            continue
        g = m.groups()
        h, mi, s = int(g[-3]), int(g[-2]), int(g[-1])
        if order == "y m d":
            y, mo, d = int(g[0]), int(g[1]), int(g[2])
        elif order == "d b y":
            y, mo, d = int(g[2]), MONTHS.get(g[1].lower()), int(g[0])
        elif order == "yy m d":
            y, mo, d = 2000 + int(g[0]), int(g[1]), int(g[2])
        else:                                   # month + day only: same year logic as syslog
            y, mo, d = None, int(g[0]), int(g[1])
        if not mo or not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 61):
            continue
        if y is None:
            ctx.year_guessed = True
            if ctx.last_mo == 12 and mo == 1:
                ctx.year += 1
            ctx.last_mo = mo
            y = ctx.year
        if not 1990 <= y <= 2100:
            continue
        return _epoch(y, mo, d, h, mi, s)
    return None


def ts_us(m):
    mo, d, y, h, mi, s, ampm = m.groups()
    h = int(h)
    if ampm:
        ampm = ampm.lower()
        if ampm == "pm" and h < 12:
            h += 12
        elif ampm == "am" and h == 12:
            h = 0
    return _epoch(int(y), int(mo), int(d), h, int(mi), int(s))


def ts_value(v, ctx):
    """Timestamp from a JSON/CSV field value (epoch number or string)."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        if x > 1e12:      # epoch millis
            x /= 1000.0
        return x if 0 < x < 4.2e9 else None
    s = str(v).strip()
    if RE_EPOCH.match(s):
        return float(s)
    if s.isdigit() and len(s) == 13:
        return int(s) / 1000.0
    return any_ts(s, ctx)


# ------------------------------------------------------------------ IP helpers
RE_IPV4 = re.compile(r'(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])')
RE_IPV6 = re.compile(r'(?<![:\w])((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?)(?![:\w])')


def clean_ip(v):
    if not v:
        return None
    v = str(v).strip().strip("[]")
    if len(v) > 64:      # longer than any IP: never valid, and not worth caching
        return None
    return _clean_ip(v)


@lru_cache(maxsize=8192)      # logs repeat the same few addresses
def _clean_ip(v):
    if v.startswith("::ffff:") and RE_IPV4.fullmatch(v[7:]):
        v = v[7:]
    if RE_IPV4.fullmatch(v):
        return v
    if ":" in v and RE_IPV6.fullmatch(v) and v not in ("::", "::1"):
        if "::" not in v and v.count(":") != 7:      # 12:01:01, 22:15:29:606, MAC addresses...
            return None
        try:
            ipaddress.IPv6Address(v)
        except ValueError:
            return None
        return v.lower()
    if v == "::1":
        return v
    return None


def split_hostport(s):
    """'1.2.3.4:80' / '[2001:db8::1]:443' / '1.2.3.4' -> (ip, port)."""
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else None
        return clean_ip(host), _int(port)
    if s.count(":") == 1:
        host, port = s.split(":")
        return clean_ip(host), _int(port)
    return clean_ip(s), None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def find_ips(text, limit=4):
    out = []
    for m in RE_IPV4.finditer(text):
        ip = m.group(1)
        if ip not in out and not ip.startswith("0."):
            out.append(ip)
            if len(out) >= limit:
                return out
    if not out and ":" in text:
        for m in RE_IPV6.finditer(text):
            ip = clean_ip(m.group(1))
            if ip and ip not in out and ip.count(":") >= 2:
                out.append(ip)
                if len(out) >= limit:
                    break
    return out


# ---------------------------------------------------------------- file context
class FileCtx:
    def __init__(self, name, year):
        self.name = name
        self.year = year
        self.year_explicit = False
        self.year_guessed = False   # a timestamp without a year got the guessed year
        self.last_mo = None
        self.fields = None          # column names for IIS / Zeek / CSV
        self.fields_kind = None
        self.sep = "\t"
        self.buf = None             # multi-line accumulator (XML / CSV)
        self.buf_kind = None
        self.first = True
        self.formats = Counter()
        self.now = time.time()

    def syslog_ts(self, m):
        mon, d, y, h, mi, s, frac = m.groups()
        mo = MONTHS.get(mon.lower())
        if not mo:
            return None
        if y:
            yr = int(y)
        else:
            self.year_guessed = True
            # year rollover inside a file (Dec -> Jan)
            if self.last_mo is not None and self.last_mo == 12 and mo == 1:
                self.year += 1
            self.last_mo = mo
            yr = self.year
        t = _epoch(yr, mo, int(d), int(h), int(mi), int(s), float(frac) if frac else 0.0)
        if t and not y and not self.year_explicit and t > self.now + 2 * 86400:
            t = _epoch(yr - 1, mo, int(d), int(h), int(mi), int(s), float(frac) if frac else 0.0)
        return t

    def snort_ts(self, m):
        mo, d, y, h, mi, s, frac = m.groups()
        if y:
            yr = int(y)
            if yr < 100:
                yr += 2000
        else:
            yr = self.year
        return _epoch(yr, int(mo), int(d), int(h), int(mi), int(s), float(frac) if frac else 0.0)


# -------------------------------------------------------------------- regexes
RE_TAG_PREFIX = re.compile(r'^\[([A-Za-z0-9_\-/]+(?:\.[A-Za-z0-9_\-]+)+|syslog|secure|messages|auth|kern|ufw|snort|suricata|apache|nginx|access|firewall|ids)\]\s*')

RE_ACCESS = re.compile(
    r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<req>(?:[^"\\]|\\.)*)"\s+(?P<status>\d{3}|-)\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<ref>(?:[^"\\]|\\.)*)"\s+"(?P<ua>(?:[^"\\]|\\.)*)")?')
RE_ACCESS_VHOST = re.compile(r'^[\w.\-]+(?::\d+)?\s+(?=\S+\s+\S+\s+\S+\s+\[)')
RE_REQ = re.compile(r'^(?P<method>[A-Za-z]{3,12})\s+(?P<path>\S+)(?:\s+(?P<proto>[A-Z]+/[\d.]+))?$')

RE_SNORT = re.compile(
    r'^(?P<ts>\d{2}/\d{2}(?:/\d{2,4})?-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+'
    r'\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<msg>.*?)\s*\[\*\*\]'
    r'(?:\s*\[Classification:\s*(?P<cls>[^\]]*)\])?(?:\s*\[Priority:\s*(?P<prio>\d+)\])?'
    r'\s*\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)')

RE_SYSLOG = re.compile(
    r'^(?:<\d{1,3}>\d?\s*)?'
    r'(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?'
    r'|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$')
RE_RFC5424 = re.compile(
    r'^<\d{1,3}>\d\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<prog>\S+)\s+(?P<pid>\S+)\s+\S+\s+(?:-|\[.*?\])\s?(?P<msg>.*)$')

# sshd / auth
RE_SSH_FAIL = re.compile(r'Failed (?P<m>password|publickey|keyboard-interactive/pam|none) for (?P<inv>invalid user )?(?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?')
# usernames with spaces ("user  0101"): take the LAST ' from <ip> port N', which sshd appends, so a crafted
# username containing ' from 1.2.3.4' cannot redirect the blame to another IP
RE_SSH_FAIL_TAIL = re.compile(r'Failed (?P<m>password|publickey|keyboard-interactive/pam|none) for (?P<inv>invalid user )?(?P<user>.{0,80}) from (?P<ip>[\da-fA-F.:]+) port (?P<port>\d+)(?: ssh2)?\s*$')
RE_SSH_INVALID_TAIL = re.compile(r'[Ii]nvalid user (?P<user>.{0,80}) from (?P<ip>[\da-fA-F.:]+)(?: port (?P<port>\d+))?\s*$')
RE_SSH_MAXAUTH_TAIL = re.compile(r'maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.{0,80}) from (?P<ip>[\da-fA-F.:]+) port \d+(?: ssh2)?(?: \[preauth\])?\s*$')
RE_SSH_CLOSED_TAIL = re.compile(r'(?:Connection closed|Disconnected) (?:by|from) (?P<what>authenticating|invalid) user (?P<user>.{0,80}) (?P<ip>[\d.a-fA-F:]+) port \d+(?: \[preauth\])?\s*$')
RE_SSH_OK = re.compile(r'Accepted (?P<m>password|publickey|keyboard-interactive/pam|gssapi-with-mic|hostbased) for (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?')
RE_SSH_INVALID = re.compile(r'[Ii]nvalid user (?P<user>\S*) from (?P<ip>\S+)')
RE_SSH_MAXAUTH = re.compile(r'maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)')
RE_SSH_CLOSED = re.compile(r'(?:Connection closed|Disconnected) (?:by|from) (?P<what>authenticating|invalid) user (?P<user>\S*) (?P<ip>[\d.a-fA-F:]+)')
RE_SSH_NOIDENT = re.compile(r'(?:Did not receive identification string|banner exchange: Connection from|kex_exchange_identification|Bad protocol version identification).*?(?P<ip>\d+\.\d+\.\d+\.\d+)')
RE_PAM_FAIL = re.compile(r'authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?')
RE_PAM_FAIL_USER = re.compile(r'authentication failure;.*?\buser=(?P<user>\S+)')
RE_SESSION_OPEN = re.compile(r'session opened for user (?P<user>[^\s(]+)')
RE_BREAKIN = re.compile(r'POSSIBLE BREAK-IN ATTEMPT.*?\[(?P<ip>[\d.]+)\]')
RE_SUDO = re.compile(r'^\s*(?P<user>\S+)\s*:\s*(?:(?P<fail>[^;]*?(?:incorrect password attempt|NOT in sudoers|authentication failure|command not allowed)[^;]*);\s*)?(?:TTY=(?P<tty>\S+)\s*;\s*)?PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<runas>\S+)\s*;\s*(?:[A-Z]+=\S+\s*;\s*)*COMMAND=(?P<cmd>.*)$')
RE_SU_FAIL = re.compile(r"(?:FAILED su|FAILED SU) (?:for (?P<target>\S+) )?by (?P<user>\S+)")
RE_SU_OK = re.compile(r"(?:Successful su for (?P<target>\S+) by (?P<user>\S+))|(?:\(to (?P<target2>\S+)\) (?P<user2>\S+) on)")
RE_NEWUSER = re.compile(r"new user: name=(?P<user>[^,\s]+)")
RE_ADDGROUP = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
RE_CRON_CMD = re.compile(r'\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)\s*$')
RE_FTP_FAIL = re.compile(r'(?:FAIL LOGIN: Client "(?P<ip>[^"]+)")|(?:USER (?P<user>\S+).*?Login failed)|(?:authentication failed.*?\[(?P<ip2>[\d.]+)\])', re.I)
RE_MAIL_FAIL = re.compile(r'(?:SASL \w+ authentication failed.*?\[(?P<ip>[\d.a-fA-F:]+)\])|(?:auth failed.*?rip=(?P<ip2>[\d.a-fA-F:]+))|(?:authentication failure.*?rip=(?P<ip3>[\d.]+))', re.I)
RE_MYSQL_FAIL = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<ip>[^']*)'")
RE_PG_FAIL = re.compile(r'password authentication failed for user "(?P<user>[^"]+)"')
RE_DNS_QUERY = re.compile(r'query\[(?P<qt>\w+)\]\s+(?P<q>\S+)\s+from\s+(?P<ip>[\d.a-fA-F:]+)|client (?:@\S+ )?(?P<ip2>[\d.]+)#\d+.*?query: (?P<q2>\S+)')
RE_FAIL2BAN = re.compile(r'fail2ban\.\w+.*?\[(?P<jail>[^\]]+)\]\s+(?P<act>Ban|Unban|Found)\s+(?P<ip>[\d.a-fA-F:]+)')

# firewall
RE_FW = re.compile(r'\bIN=(?P<in>\S*)\s+OUT=(?P<out>\S*).*?\bSRC=(?P<src>[\da-fA-F.:]+)\s+DST=(?P<dst>[\da-fA-F.:]+).*?\bPROTO=(?P<proto>\w+)(?:.*?\bSPT=(?P<spt>\d+)\s+DPT=(?P<dpt>\d+))?')
RE_FW_ACTION = re.compile(r'\[UFW ([A-Z ]+?)\]|\b(DROP|DROPPED|REJECT|REJECTED|DENY|DENIED|BLOCK|BLOCKED|ACCEPT|ACCEPTED|ALLOW|ALLOWED)\b', re.I)
RE_ASA = re.compile(r'%(?:ASA|FTD|PIX)-\d-(?P<code>\d{6}):\s*(?P<msg>.*)')
RE_ASA_CONN = re.compile(r'(?P<act>Deny|Denied|Built|Teardown|permitted|denied)\s.*?(?P<proto>tcp|udp|icmp)?.*?(?:src|from|for)\s+\S*?:?(?P<src>\d+\.\d+\.\d+\.\d+)(?:/(?P<spt>\d+))?.*?(?:dst|to)\s+\S*?:?(?P<dst>\d+\.\d+\.\d+\.\d+)(?:/(?P<dpt>\d+))?', re.I)
RE_VPC = re.compile(r'^\d+\s+\S+\s+eni-\S+\s+(?P<src>\S+)\s+(?P<dst>\S+)\s+(?P<spt>\d+)\s+(?P<dpt>\d+)\s+(?P<proto>\d+)\s+(?P<pk>\d+)\s+(?P<by>\d+)\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<act>ACCEPT|REJECT)')
RE_KV = re.compile(r'(\w[\w.\-]*)=("(?:[^"\\]|\\.)*"|\S+)')
RE_AUDIT = re.compile(r'type=(?P<type>\w+)\s+msg=audit\((?P<ts>\d+\.\d+):\d+\):\s*(?P<body>.*)')
RE_APACHE_ERR_CLIENT = re.compile(r'\[client (?P<ip>[\da-fA-F.:]+?)(?::\d+)?\]')
RE_NGINX_ERR = re.compile(r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<lvl>\w+)\].*?client: (?P<ip>[\da-fA-F.:]+)')
RE_WIN_EID_TEXT = re.compile(r'\b(?:Event ?ID|EventCode|EventID)[\s:=]+["\']?(?P<eid>\d{3,5})\b', re.I)
RE_WIN_FIELD = re.compile(r'(?:Source Network Address|IpAddress|Client Address|Source Address)[\s:=]+["\']?(?P<ip>[\d.a-fA-F:]+)', re.I)
RE_WIN_USER = re.compile(r'(?:Account Name|TargetUserName)[\s:=]+["\']?(?P<user>[^\s"\',;]+)', re.I)
RE_XML_DATA = re.compile(r"<Data Name=['\"](?P<k>\w+)['\"]\s*>(?P<v>[^<]*)</Data>")
RE_XML_EID = re.compile(r'<EventID[^>]*>(\d+)</EventID>')
RE_XML_TIME = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]+)['\"]")
RE_XML_COMPUTER = re.compile(r'<Computer>([^<]+)</Computer>')

KNOWN_CSV_HINTS = ("ip", "src", "source", "dst", "dest", "time", "date", "user", "event", "url", "status", "action", "message", "host", "port", "level", "client")


# ---------------------------------------------------------------- the parser
class LineParser:
    """Stateful per-file parser. ``parse(ctx, text)`` -> Event | None."""

    def parse(self, ctx: FileCtx, text: str):
        if len(text) > MAX_LINE:
            text = text[:MAX_LINE]
        line = text.strip().lstrip("\ufeff")
        if not line:
            return None

        # multi-line accumulators (Windows XML events / quoted CSV)
        if ctx.buf is not None:
            ctx.buf.append(line)
            joined = "\n".join(ctx.buf) if ctx.buf_kind == "csv" else " ".join(ctx.buf)
            if ctx.buf_kind == "xml" and "</Event>" in line:
                ctx.buf = None
                return self._win_xml(ctx, joined)
            if ctx.buf_kind == "csv" and joined.count('"') % 2 == 0:
                ctx.buf = None
                return self._csv_row(ctx, joined)
            if len(ctx.buf) > 400:          # runaway: flush as generic
                ctx.buf = None
                return self._generic(ctx, joined[:MAX_LINE])
            return None

        source = None
        m = RE_TAG_PREFIX.match(line)
        if m:
            source = m.group(1)
            line = line[m.end():].lstrip()
            if not line:
                return None

        ev = self._dispatch(ctx, line)
        if ev is not None and source:
            ev.source = source
        return ev

    # ------------------------------------------------------------------ dispatch
    def _dispatch(self, ctx, line):
        c0 = line[0]
        first = ctx.first
        ctx.first = False

        if c0 == "#":
            return self._directive(ctx, line)
        if ctx.fields_kind in ("iis", "zeek"):
            return self._columns(ctx, line)
        if c0 == "{":
            ev = self._json(ctx, line)
            if ev is not None:
                return ev
        if c0 == "<" and "<Event" in line:
            if "</Event>" in line:
                return self._win_xml(ctx, line)
            ctx.buf, ctx.buf_kind = [line], "xml"
            return None
        if ctx.fields_kind == "csv":
            if line.count('"') % 2 == 1:
                ctx.buf, ctx.buf_kind = [line], "csv"
                return None
            return self._csv_row(ctx, line)
        if first and self._maybe_csv_header(ctx, line):
            return None

        if "[**]" in line:
            ev = self._snort(ctx, line)
            if ev:
                return ev
        if '"' in line and "[" in line:
            ev = self._access(ctx, line)
            if ev:
                return ev
        if c0 == "[" and line.startswith("[") and "] [" in line[:60]:
            ev = self._apache_error(ctx, line)
            if ev:
                return ev
        if "%ASA-" in line or "%FTD-" in line or "%PIX-" in line:
            ev = self._asa(ctx, line)
            if ev:
                return ev
        if line.startswith("type=") and "msg=audit(" in line:
            ev = self._audit(ctx, line)
            if ev:
                return ev
        if "CEF:" in line:
            ev = self._cef(ctx, line)
            if ev:
                return ev
        if c0 == "<" or c0.isalpha() or c0.isdigit():
            m = RE_SYSLOG.match(line)
            if m:
                return self._syslog(ctx, line, m)
            if c0 == "<":
                m = RE_RFC5424.match(line)
                if m:
                    return self._syslog(ctx, line, m)
        if c0.isdigit():
            m = RE_VPC.match(line)
            if m:
                return self._vpc(ctx, line, m)
            m = RE_NGINX_ERR.match(line)
            if m:
                return self._nginx_err(ctx, line, m)
        if "fail2ban" in line:
            m = RE_FAIL2BAN.search(line)
            if m:
                return self._fail2ban(ctx, line, m)
        if ("srcip=" in line or "src=" in line or "src_ip=" in line) and "=" in line:
            ev = self._kv(ctx, line)
            if ev:
                return ev
        if "IN=" in line and "SRC=" in line:
            ev = self._firewall(ctx, line, any_ts(line, ctx), None, None)
            if ev:
                return ev
        sm = RE_SYSLOG_TS.search(line, 1, 140)
        if sm:
            m = RE_SYSLOG.match(line[sm.start():])
            if m:
                return self._syslog(ctx, line[sm.start():], m)
        return self._generic(ctx, line)

    # ----------------------------------------------------------------- formats
    def _access(self, ctx, line):
        m = RE_ACCESS.match(line)
        if not m:
            v = RE_ACCESS_VHOST.match(line)
            if not v:
                return None
            m = RE_ACCESS.match(line[v.end():])
            if not m:
                return None
        ip = clean_ip(m.group("ip"))
        tsm = RE_APACHE_TS.search(m.group("ts"))
        ev = Event()
        ev.kind, ev.fmt = "web", "web_access"
        ev.src = ip
        ev.ts = ts_apache(tsm) if tsm else any_ts(m.group("ts"), ctx)
        req = m.group("req")
        rm = RE_REQ.match(req)
        if rm:
            ev.method = rm.group("method").upper()
            ev.path = rm.group("path")
        else:
            ev.method = None
            ev.path = req[:300] or "-"
            if req and req != "-":
                ev.tags = (("malformed_request", req[:80]),)
        st = m.group("status")
        ev.status = int(st) if st and st != "-" else None
        sz = m.group("size")
        ev.size = int(sz) if sz and sz != "-" else None
        ua = m.group("ua")
        ev.ua = ua if ua and ua != "-" else None
        user = m.group("user")
        if user and user != "-":
            ev.user = user
        ev.service = "web"
        ctx.formats["web_access"] += 1
        sig.tag_web(ev, m.group("ref"))
        return ev

    def _apache_error(self, ctx, line):
        m = RE_APACHE_ERR_TS.match(line)
        if not m:
            return None
        mon, d, h, mi, s, frac, y = m.groups()
        ev = Event()
        ev.kind, ev.fmt = "web", "web_error"
        ev.ts = _epoch(int(y), MONTHS.get(mon.lower(), 1), int(d), int(h), int(mi), int(s), float(frac or 0))
        cm = RE_APACHE_ERR_CLIENT.search(line)
        ev.src = clean_ip(cm.group("ip")) if cm else None
        ev.msg = line[m.end():].strip()[:500]
        ctx.formats["web_error"] += 1
        sig.tag_text(ev, ev.msg, web=True)
        return ev

    def _nginx_err(self, ctx, line, m):
        ev = Event()
        ev.kind, ev.fmt = "web", "web_error"
        y, mo, d = m.group("ts")[:10].split("/")
        h, mi, s = m.group("ts")[11:].split(":")
        ev.ts = _epoch(int(y), int(mo), int(d), int(h), int(mi), int(s))
        ev.src = clean_ip(m.group("ip"))
        ev.msg = line[:500]
        if "limiting requests" in line or "limiting connections" in line:
            ev.tags = (("rate_limited", "nginx limit_req"),)
        ctx.formats["web_error"] += 1
        sig.tag_text(ev, line, web=True)
        return ev

    def _snort(self, ctx, line):
        m = RE_SNORT.match(line)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt = "ids", "snort_fast"
        tm = RE_SNORT_TS.match(m.group("ts"))
        ev.ts = ctx.snort_ts(tm) if tm else None
        ev.sig = m.group("msg").strip()
        ev.sid = f'{m.group("gid")}:{m.group("sid")}:{m.group("rev")}'
        ev.cls = (m.group("cls") or "").strip() or None
        ev.prio = _int(m.group("prio"))
        ev.proto = m.group("proto").strip().upper()
        ev.src, ev.sport = split_hostport(m.group("src"))
        ev.dst, ev.dport = split_hostport(m.group("dst"))
        ev.msg = ev.sig
        ctx.formats["snort_fast"] += 1
        return ev

    def _syslog(self, ctx, line, m):
        tstr = m.group("ts")
        if tstr[0].isdigit():
            im = RE_ISO.match(tstr)
            ts = ts_iso(im) if im else None
        else:
            sm = RE_SYSLOG_TS.match(tstr)
            ts = ctx.syslog_ts(sm) if sm else None
        prog = m.group("prog")
        msg = m.group("msg")
        host = m.group("host")
        pid = m.group("pid")
        pl = prog.lower()
        if pl.startswith("sshd") or pl in ("dropbear",):
            ev = self._sshd(ctx, msg, ts)
        elif pl == "sudo":
            ev = self._sudo(ctx, msg, ts)
        elif pl in ("su", "su-l") or pl.startswith("su["):
            ev = self._su(ctx, msg, ts)
        elif pl == "kernel" and "SRC=" in msg:
            ev = self._firewall(ctx, msg, ts, host, prog)
        elif pl in ("useradd", "usermod", "groupadd", "adduser", "gpasswd", "passwd", "chpasswd", "userdel"):
            ev = self._account(ctx, pl, msg, ts)
        elif pl in ("cron", "crond", "anacron"):
            ev = self._cron(ctx, msg, ts)
        elif pl in ("vsftpd", "proftpd", "pure-ftpd", "ftpd"):
            ev = self._auth_generic(ctx, msg, ts, "ftp", RE_FTP_FAIL)
        elif pl.startswith("postfix") or pl in ("dovecot", "sendmail", "exim", "saslauthd"):
            ev = self._auth_generic(ctx, msg, ts, "mail", RE_MAIL_FAIL)
        elif pl in ("mysqld", "mariadbd", "mysql"):
            ev = self._auth_generic(ctx, msg, ts, "db", RE_MYSQL_FAIL)
        elif pl.startswith("postgres"):
            ev = self._auth_generic(ctx, msg, ts, "db", RE_PG_FAIL)
        elif pl in ("dnsmasq", "named", "unbound", "pihole-ftl"):
            ev = self._dns(ctx, msg, ts)
        elif "SRC=" in msg and "DST=" in msg:
            ev = self._firewall(ctx, msg, ts, host, prog)
        else:
            ev = None
        if ev is None:
            ev = Event()
            ev.kind, ev.fmt = "generic", "syslog"
            ev.ts = ts
            ev.msg = msg[:600]
            ips = find_ips(msg, 2)
            if ips:
                ev.src = ips[0]
                if len(ips) > 1:
                    ev.dst = ips[1]
            ctx.formats["syslog"] += 1
            sig.tag_text(ev, msg)
        ev.host = host
        ev.prog = prog
        if pid:
            ev.pid = pid
        return ev

    def _sshd(self, ctx, msg, ts):
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts, ev.msg = "auth", "syslog_auth", "ssh", ts, msg[:400]
        ctx.formats["syslog_auth"] += 1
        m = RE_SSH_FAIL_TAIL.search(msg) or RE_SSH_FAIL.search(msg)
        if m:
            ev.outcome = "fail"
            ev.user = m.group("user") or "(none)"
            ev.invalid_user = bool(m.group("inv"))
            ev.src = clean_ip(m.group("ip"))
            ev.sport = _int(m.group("port"))
            ev.method = m.group("m")
            return ev
        m = RE_SSH_OK.search(msg)
        if m:
            ev.outcome = "success"
            ev.user = m.group("user")
            ev.src = clean_ip(m.group("ip"))
            ev.sport = _int(m.group("port"))
            ev.method = m.group("m")
            return ev
        m = RE_SSH_MAXAUTH_TAIL.search(msg) or RE_SSH_MAXAUTH.search(msg)
        if m:
            ev.outcome, ev.user, ev.src = "fail", m.group("user"), clean_ip(m.group("ip"))
            return ev
        m = RE_SSH_INVALID_TAIL.search(msg) or RE_SSH_INVALID.search(msg)
        if m:
            ev.outcome, ev.user, ev.src, ev.invalid_user = "probe", m.group("user") or "(none)", clean_ip(m.group("ip")), True
            return ev
        m = RE_PAM_FAIL.search(msg)
        if m:
            ev.outcome = "fail_pam"
            ev.src = clean_ip(m.group("ip"))
            ev.user = m.group("user")
            return ev
        m = RE_SSH_CLOSED_TAIL.search(msg) or RE_SSH_CLOSED.search(msg)
        if m:
            ev.outcome = "probe"
            ev.user = m.group("user") or None
            ev.invalid_user = m.group("what") == "invalid"
            ev.src = clean_ip(m.group("ip"))
            return ev
        m = RE_SSH_NOIDENT.search(msg)
        if m:
            ev.outcome = "probe"
            ev.src = clean_ip(m.group("ip"))
            ev.tags = (("ssh_probe", "no identification / bad banner"),)
            return ev
        m = RE_BREAKIN.search(msg)
        if m:
            ev.outcome = "probe"
            ev.src = clean_ip(m.group("ip"))
            return ev
        m = RE_SESSION_OPEN.search(msg)
        if m:
            ev.outcome = "session"
            ev.user = m.group("user")
            return ev
        ips = find_ips(msg, 1)
        if ips:
            ev.src = ips[0]
        return ev

    def _sudo(self, ctx, msg, ts):
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts, ev.msg = "host", "syslog_sudo", "sudo", ts, msg[:500]
        ctx.formats["syslog_sudo"] += 1
        m = RE_SUDO.match(msg)
        if m:
            ev.user = m.group("user")
            ev.cmd = m.group("cmd").strip()
            ev.runas = m.group("runas")
            ev.cwd = m.group("pwd")
            if m.group("fail"):
                ev.outcome = "fail"
                ev.tags = (("sudo_fail", m.group("fail").strip()),)
            else:
                ev.outcome = "success"
            sig.tag_command(ev, ev.cmd, runas=ev.runas)
        else:
            m2 = RE_PAM_FAIL_USER.search(msg)
            if "authentication failure" in msg:
                ev.outcome = "fail"
                ev.user = m2.group("user") if m2 else None
                ev.tags = (("sudo_fail", "authentication failure"),)
        return ev

    def _su(self, ctx, msg, ts):
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts, ev.msg = "host", "syslog_su", "su", ts, msg[:400]
        ctx.formats["syslog_su"] += 1
        m = RE_SU_FAIL.search(msg)
        if m or "authentication failure" in msg:
            ev.outcome = "fail"
            ev.user = m.group("user") if m else None
            ev.runas = (m.group("target") if m else None) or "root"
            ev.tags = (("sudo_fail", "su failure"),)
            return ev
        m = RE_SU_OK.search(msg)
        if m:
            ev.outcome = "success"
            ev.user = m.group("user") or m.group("user2")
            ev.runas = m.group("target") or m.group("target2")
            if ev.runas == "root":
                ev.tags = (("cmd_priv_esc", "su to root"),)
        return ev

    def _account(self, ctx, prog, msg, ts):
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts, ev.msg = "host", "syslog_account", prog, ts, msg[:400]
        ctx.formats["syslog_account"] += 1
        m = RE_NEWUSER.search(msg)
        if m:
            ev.user = m.group("user")
            ev.tags = (("cmd_persistence", f"new user '{ev.user}' created"),)
            return ev
        m = RE_ADDGROUP.search(msg)
        if m:
            ev.user = m.group("user")
            grp = m.group("group")
            if grp in ("sudo", "wheel", "admin", "root", "adm", "docker", "lxd"):
                ev.tags = (("cmd_priv_esc", f"'{ev.user}' added to privileged group '{grp}'"),
                           ("cmd_persistence", f"'{ev.user}' added to group '{grp}'"))
            return ev
        if "password changed" in msg or "changed password" in msg:
            ev.tags = (("cmd_persistence", "password changed"),)
        return ev

    def _cron(self, ctx, msg, ts):
        m = RE_CRON_CMD.search(msg)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts = "host", "syslog_cron", "cron", ts
        ev.user, ev.cmd, ev.msg = m.group("user"), m.group("cmd"), msg[:400]
        ctx.formats["syslog_cron"] += 1
        sig.tag_command(ev, ev.cmd, from_cron=True)
        return ev

    def _auth_generic(self, ctx, msg, ts, service, rx):
        m = rx.search(msg)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt, ev.service, ev.ts, ev.msg = "auth", f"syslog_{service}", service, ts, msg[:400]
        ev.outcome = "fail"
        gd = m.groupdict()
        ev.src = clean_ip(gd.get("ip") or gd.get("ip2") or gd.get("ip3"))
        if not ev.src:
            ips = find_ips(msg, 1)
            ev.src = ips[0] if ips else None
        ev.user = gd.get("user")
        ctx.formats[f"syslog_{service}"] += 1
        return ev

    def _dns(self, ctx, msg, ts):
        m = RE_DNS_QUERY.search(msg)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt, ev.ts, ev.msg = "dns", "dns_query", ts, msg[:300]
        ev.query = (m.group("q") or m.group("q2") or "").rstrip(".").lower()
        ev.src = clean_ip(m.group("ip") or m.group("ip2"))
        ctx.formats["dns_query"] += 1
        sig.tag_dns(ev)
        return ev

    def _firewall(self, ctx, msg, ts, host, prog):
        m = RE_FW.search(msg)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt, ev.ts = "firewall", "netfilter", ts
        pre = msg[:m.start()]
        am = RE_FW_ACTION.search(pre) or RE_FW_ACTION.search(msg[:200])
        act = (am.group(1) or am.group(2)).upper() if am else ""
        if "UFW" in pre and am and am.group(1):
            ev.fmt = "ufw"
        ev.action = "block" if any(k in act for k in ("BLOCK", "DROP", "REJECT", "DENY")) else ("allow" if act else None)
        i, o = m.group("in"), m.group("out")
        ev.direction = "out" if (o and not i) else ("in" if i and not o else ("fwd" if i and o else None))
        ev.src, ev.dst = clean_ip(m.group("src")), clean_ip(m.group("dst"))
        ev.proto = m.group("proto").upper()
        ev.sport, ev.dport = _int(m.group("spt")), _int(m.group("dpt"))
        ev.msg = msg[:400]
        ev.syn = " SYN " in msg or msg.endswith(" SYN") or " SYN URGP" in msg
        ctx.formats[ev.fmt] += 1
        sig.tag_flow(ev)
        return ev

    def _asa(self, ctx, line):
        m = RE_ASA.search(line)
        if not m:
            return None
        ev = Event()
        ev.kind, ev.fmt = "firewall", "cisco_asa"
        ev.ts = any_ts(line[:m.start()] or line, ctx)
        body = m.group("msg")
        ev.msg = body[:400]
        code = m.group("code")
        cm = RE_ASA_CONN.search(body)
        if cm:
            ev.src, ev.dst = clean_ip(cm.group("src")), clean_ip(cm.group("dst"))
            ev.sport, ev.dport = _int(cm.group("spt")), _int(cm.group("dpt"))
            ev.proto = (cm.group("proto") or "").upper() or None
            act = cm.group("act").lower()
            ev.action = "block" if act.startswith("den") else "allow"
            ev.direction = "in" if "inbound" in body.lower() or "outside" in body.lower().split("dst")[0] else None
        elif code in ("113015", "605004", "611102"):    # AAA / login failures
            ev.kind, ev.outcome, ev.service = "auth", "fail", "vpn"
            ips = find_ips(body, 1)
            ev.src = ips[0] if ips else None
            um = re.search(r"user\s*=?\s*'?([^\s:',]+)", body)
            ev.user = um.group(1) if um else None
        else:
            ips = find_ips(body, 2)
            if ips:
                ev.src = ips[0]
                ev.dst = ips[1] if len(ips) > 1 else None
        ctx.formats["cisco_asa"] += 1
        if code == "733100":
            ev.tags = (("ids_like", "ASA threat detection rate exceeded"),)
        sig.tag_flow(ev)
        return ev

    def _vpc(self, ctx, line, m):
        ev = Event()
        ev.kind, ev.fmt = "flow", "aws_vpc_flow"
        ev.src, ev.dst = clean_ip(m.group("src")), clean_ip(m.group("dst"))
        ev.sport, ev.dport = _int(m.group("spt")), _int(m.group("dpt"))
        ev.proto = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(m.group("proto"), m.group("proto"))
        ev.ts = float(m.group("start"))
        ev.action = "block" if m.group("act") == "REJECT" else "allow"
        ev.bytes_out = int(m.group("by"))
        ev.msg = line[:300]
        ctx.formats["aws_vpc_flow"] += 1
        sig.tag_flow(ev)
        return ev

    def _audit(self, ctx, line):
        m = RE_AUDIT.match(line)
        if not m:
            return None
        ev = Event()
        ev.fmt = "auditd"
        ev.ts = float(m.group("ts"))
        t = m.group("type")
        body = m.group("body")
        kv = dict((k, v.strip('"')) for k, v in RE_KV.findall(body))
        ctx.formats["auditd"] += 1
        if t == "EXECVE":
            args = []
            for i in range(int(kv.get("argc", "0") or 0)):
                a = kv.get(f"a{i}", "")
                if a and re.fullmatch(r"[0-9A-F]+", a) and len(a) % 2 == 0 and len(a) > 6:
                    try:
                        a = bytes.fromhex(a).decode("utf-8", "replace")
                    except ValueError:
                        pass
                args.append(a)
            ev.kind, ev.service = "host", "exec"
            ev.cmd = " ".join(args)[:1000]
            ev.msg = ev.cmd
            sig.tag_command(ev, ev.cmd)
        elif t in ("USER_LOGIN", "USER_AUTH", "USER_ERR"):
            ev.kind, ev.service = "auth", (kv.get("exe", "").rsplit("/", 1)[-1] or "login").replace("sshd", "ssh")
            ev.outcome = "fail" if kv.get("res") in ("failed", "fail") else "success"
            ev.src = clean_ip(kv.get("addr"))
            ev.user = kv.get("acct") or kv.get("id")
            ev.msg = body[:300]
        else:
            ev.kind = "generic"
            ev.msg = body[:300]
            sig.tag_text(ev, body)
        return ev

    def _cef(self, ctx, line):
        i = line.find("CEF:")
        parts = line[i:].split("|", 7)
        if len(parts) < 8:
            return None
        ev = Event()
        ev.kind, ev.fmt = "ids", "cef"
        ev.sig = parts[5][:200]
        ev.sid = parts[4][:40]
        sev = parts[6].strip()
        try:
            n = float(sev)
            ev.prio = 1 if n >= 8 else (2 if n >= 5 else 3)
        except ValueError:
            ev.prio = {"very-high": 1, "high": 1, "medium": 2, "low": 3}.get(sev.lower(), 3)
        kv = {k: v.strip('"') for k, v in RE_KV.findall(parts[7])}
        ev.src = clean_ip(kv.get("src") or kv.get("sourceAddress"))
        ev.dst = clean_ip(kv.get("dst") or kv.get("destinationAddress"))
        ev.sport, ev.dport = _int(kv.get("spt")), _int(kv.get("dpt"))
        ev.user = kv.get("suser") or kv.get("duser")
        ev.ts = ts_value(kv.get("rt") or kv.get("start"), ctx) or any_ts(line[:i], ctx)
        act = (kv.get("act") or "").lower()
        if act:
            ev.action = "block" if any(k in act for k in ("block", "deny", "drop", "reject")) else "allow"
        req = kv.get("request")
        ev.msg = ev.sig
        ctx.formats["cef"] += 1
        if req:
            ev.path = req
            sig.tag_web(ev, None)
        return ev

    def _kv(self, ctx, line):
        kv = {}
        for k, v in RE_KV.findall(line):
            kv[k.lower()] = v.strip('"')
        src = clean_ip(kv.get("srcip") or kv.get("src") or kv.get("src_ip") or kv.get("source"))
        if not src:
            return None
        ev = Event()
        ev.kind, ev.fmt = "firewall", "kv"
        ev.src = src
        ev.dst = clean_ip(kv.get("dstip") or kv.get("dst") or kv.get("dst_ip") or kv.get("destination"))
        ev.sport = _int(kv.get("srcport") or kv.get("spt") or kv.get("sport") or kv.get("src_port"))
        ev.dport = _int(kv.get("dstport") or kv.get("dpt") or kv.get("dport") or kv.get("dst_port"))
        ev.proto = (kv.get("proto") or kv.get("protocol") or kv.get("service") or "").upper() or None
        if ev.proto and ev.proto.isdigit():
            ev.proto = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(ev.proto, ev.proto)
        act = (kv.get("action") or kv.get("act") or kv.get("disposition") or "").lower()
        if act:
            ev.action = "block" if any(k in act for k in ("block", "deny", "drop", "reject", "close-rst")) else "allow"
        ev.user = kv.get("user") or kv.get("srcuser") or kv.get("usrname")
        d, t = kv.get("date"), kv.get("time")
        ev.ts = any_ts(f"{d} {t}", ctx) if d and t else (ts_value(kv.get("eventtime") or kv.get("timestamp"), ctx) or any_ts(line, ctx))
        sent = kv.get("sentbyte") or kv.get("bytes_sent") or kv.get("bytes")
        ev.bytes_out = _int(sent)
        attack = kv.get("attack") or kv.get("threat") or kv.get("signature") or kv.get("msg")
        if attack and (kv.get("type") in ("utm", "attack", "ips", "threat") or "attack" in kv or "threat" in kv):
            ev.kind, ev.sig = "ids", attack[:200]
            lvl = (kv.get("level") or kv.get("severity") or "").lower()
            ev.prio = 1 if lvl in ("critical", "high", "alert", "emergency") else (2 if lvl in ("medium", "warning") else 3)
        ev.msg = line[:400]
        ctx.formats["kv"] += 1
        sig.tag_flow(ev)
        if ev.kind == "firewall":
            sig.tag_text(ev, line)
        return ev

    def _fail2ban(self, ctx, line, m):
        ev = Event()
        ev.kind, ev.fmt = "ids", "fail2ban"
        ev.src = clean_ip(m.group("ip"))
        ev.sig = f'fail2ban {m.group("act")} [{m.group("jail")}]'
        jail = m.group("jail").lower()
        ev.service = "ssh" if "ssh" in jail else ("web" if any(k in jail for k in ("nginx", "apache", "http", "wordpress")) else
                     "mail" if any(k in jail for k in ("postfix", "dovecot", "sasl", "exim")) else jail[:20])
        ev.prio = 2 if m.group("act") == "Ban" else 4
        ev.ts = any_ts(line, ctx)
        ev.msg = line[:300]
        ctx.formats["fail2ban"] += 1
        return ev

    # ------------------------------------------------------- JSON / Windows
    def _json(self, ctx, line):
        try:
            obj = json.loads(line)
        except ValueError:
            return None
        if not isinstance(obj, dict):
            return None
        flat = {}
        _flatten(obj, "", flat, 0)
        low = {k.lower(): v for k, v in flat.items()}

        def g(*keys):
            for k in keys:
                v = low.get(k.lower())
                if v not in (None, "", "-"):
                    return v
            return None

        ev = Event()
        ev.fmt = "json"
        ev.ts = ts_value(g("@timestamp", "timestamp", "time", "ts", "eventtime", "event_time", "datetime",
                           "date", "timecreated", "timegenerated", "timecreated.systemtime", "created",
                           "_time", "log_time", "start_time", "start"), ctx)
        ev.src = clean_ip(g("src_ip", "source.ip", "srcip", "src", "client_ip", "client.ip", "clientip",
                            "remote_addr", "remoteaddr", "remote_ip", "source_ip", "sourceipaddress",
                            "sourceip", "ipaddress", "id.orig_h", "srcaddr", "c-ip", "ip", "client",
                            "eventdata.ipaddress", "winlog.event_data.ipaddress", "data.srcip", "agent.ip"))
        ev.dst = clean_ip(g("dest_ip", "dst_ip", "destination.ip", "dstip", "dst", "server_ip",
                            "destinationip", "id.resp_h", "dstaddr", "dest", "data.dstip"))
        ev.sport = _int(g("src_port", "source.port", "srcport", "sport", "spt", "sourceport", "id.orig_p"))
        ev.dport = _int(g("dest_port", "dst_port", "destination.port", "dstport", "dport", "dpt",
                          "destinationport", "id.resp_p"))
        ev.proto = g("proto", "protocol", "network.transport", "transport")
        if ev.proto is not None:
            ev.proto = str(ev.proto).upper()
        user = g("user", "username", "user.name", "username", "targetusername", "eventdata.targetusername",
                 "winlog.event_data.targetusername", "usr", "account", "login", "useridentity.username",
                 "data.dstuser", "srcuser")
        ev.user = str(user)[:80] if user is not None else None
        ev.msg = str(g("message", "msg", "log", "event.original", "description", "rule.description",
                       "full_log") or "")[:600]
        eid = g("eventid", "event_id", "winlog.event_id", "event.code", "eventcode", "id", "system.eventid")
        etype = str(g("event_type", "type", "event.dataset") or "").lower()

        # Suricata EVE
        if etype == "alert" or g("alert.signature"):
            ev.kind, ev.fmt = "ids", "suricata_eve"
            ev.sig = str(g("alert.signature", "rule.description", "signature") or "IDS alert")[:200]
            ev.sid = str(g("alert.signature_id", "rule.id") or "")
            sv = g("alert.severity", "severity", "rule.level")
            try:
                n = int(sv)
                ev.prio = n if n <= 4 and "rule.level" not in low else (1 if n >= 10 else 2 if n >= 6 else 3)
            except (TypeError, ValueError):
                ev.prio = 3
            ev.cls = g("alert.category")
            act = str(g("alert.action") or "").lower()
            if act:
                ev.action = "block" if act in ("blocked", "drop") else "allow"
            ctx.formats["suricata_eve"] += 1
            return ev
        url = g("url", "uri", "request", "request_uri", "url.original", "http.url", "cs-uri-stem",
                "http.uri", "path", "url.path")
        method = g("method", "http_method", "request_method", "http.request.method", "cs-method",
                   "http.http_method")
        status = g("status", "status_code", "http.response.status_code", "sc-status", "http.status",
                   "response", "http.status_code")
        if url and (method or status) and not eid:
            ev.kind, ev.fmt = "web", "json_web"
            u = str(url)
            if u.count(" ") >= 1 and u.split(" ")[0].isupper():      # "GET /x HTTP/1.1"
                parts = u.split(" ")
                method = method or parts[0]
                u = parts[1] if len(parts) > 1 else u
            q = g("query", "url.query", "cs-uri-query")
            if q and "?" not in u and isinstance(q, str) and q != "-":
                u = f"{u}?{q}"
            ev.path = u[:2000]
            ev.method = str(method).upper() if method else None
            ev.status = _int(status)
            ev.size = _int(g("bytes", "body_bytes_sent", "http.response.body.bytes", "sc-bytes", "size"))
            ua = g("user_agent", "useragent", "http_user_agent", "user_agent.original",
                   "http.http_user_agent", "agent", "cs(user-agent)")
            ev.ua = str(ua)[:400] if ua else None
            ev.service = "web"
            ctx.formats["json_web"] += 1
            sig.tag_web(ev, g("referer", "http.http_refer", "referrer"))
            return ev
        q = g("query", "dns.question.name", "qname", "dns.rrname", "question.name", "dns.query")
        if q and (etype in ("dns", "query") or "dns" in "".join(low.keys())[:2000]):
            ev.kind, ev.fmt = "dns", "json_dns"
            ev.query = str(q).rstrip(".").lower()
            ctx.formats["json_dns"] += 1
            sig.tag_dns(ev)
            return ev
        if eid is not None and str(eid).isdigit() and (
                "winlog" in line or "EventID" in line or "Channel" in line or "EventData" in line
                or "ProviderName" in line or "event_id" in line or "EventCode" in line):
            return self._windows(ctx, ev, int(eid), low, line)
        # CloudTrail
        en = g("eventname")
        if en and g("eventsource"):
            return self._cloudtrail(ctx, ev, str(en), low)
        # Zeek ssh.log
        if "auth_success" in low and (ev.src or ev.dst):
            ev.kind, ev.fmt, ev.service = "auth", "zeek_ssh", "ssh"
            ev.outcome = "success" if str(low.get("auth_success")).lower() == "true" else "fail"
            ctx.formats["zeek_ssh"] += 1
            return ev
        # flows (Zeek conn, VPC JSON, netflow)
        if ev.src and ev.dst and (ev.dport or "conn_state" in low or "orig_bytes" in low):
            ev.kind, ev.fmt = "flow", "json_flow"
            ev.bytes_out = _int(g("orig_bytes", "bytes_out", "bytes_toserver", "flow.bytes_toserver",
                                  "network.bytes", "sent_bytes", "bytes"))
            act = str(g("action", "event.action", "disposition", "conn_state") or "").lower()
            if act:
                ev.action = "block" if any(k in act for k in ("block", "deny", "drop", "reject", "rej")) else "allow"
            ctx.formats["json_flow"] += 1
            sig.tag_flow(ev)
            return ev
        ev.kind = "generic"
        outcome = str(g("outcome", "event.outcome", "result", "status") or "").lower()
        if ev.user and ev.src and outcome in ("failure", "failed", "fail", "denied"):
            ev.kind, ev.outcome, ev.service = "auth", "fail", str(g("service", "app", "program") or "app")[:20]
        elif ev.user and ev.src and outcome in ("success", "succeeded", "ok", "accepted"):
            ev.kind, ev.outcome, ev.service = "auth", "success", str(g("service", "app", "program") or "app")[:20]
        cmd = g("commandline", "process.command_line", "cmdline", "command", "cmd", "process.args")
        if cmd:
            ev.kind, ev.cmd = "host", str(cmd)[:1000]
            sig.tag_command(ev, ev.cmd)
        ctx.formats["json"] += 1
        sig.tag_text(ev, ev.msg or line[:1500])
        if ev.src is None:
            ips = find_ips(line, 2)
            if ips:
                ev.src = ips[0]
        return ev

    def _cloudtrail(self, ctx, ev, en, low):
        ev.kind, ev.fmt, ev.service = "auth", "cloudtrail", "aws"
        ev.sig = en
        err = str(low.get("errorcode") or low.get("errormessage") or "")
        ev.user = ev.user or low.get("useridentity.arn")
        resp = str(low.get("responseelements.consolelogin") or "")
        if en == "ConsoleLogin":
            ev.outcome = "fail" if resp == "Failure" or err else "success"
        elif err in ("AccessDenied", "UnauthorizedOperation") or "denied" in err.lower():
            ev.outcome = "fail"
            ev.kind = "generic"
        else:
            ev.kind = "host"
            ev.outcome = None
        if en in ("StopLogging", "DeleteTrail", "UpdateTrail", "DeleteFlowLogs", "DeleteDetector", "PutEventSelectors"):
            ev.tags = (("cmd_evasion", f"AWS {en}"),)
        elif en in ("CreateUser", "CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "CreateLoginProfile", "AddUserToGroup"):
            ev.tags = (("cmd_persistence", f"AWS {en}"),)
        ev.msg = f"{en} {err}".strip()
        ctx.formats["cloudtrail"] += 1
        return ev

    def _windows(self, ctx, ev, eid, low, line):
        ev.kind, ev.fmt, ev.eid, ev.service = "windows", "windows_event", eid, "windows"
        ctx.formats["windows_event"] += 1

        def g(*keys):
            for k in keys:
                for pref in ("", "eventdata.", "winlog.event_data.", "event_data.", "data."):
                    v = low.get(pref + k.lower())
                    if v not in (None, "", "-"):
                        return v
            return None
        ev.host = g("computer", "computername", "winlog.computer_name", "host.name", "hostname")
        ip = clean_ip(g("ipaddress", "sourceaddress", "sourceip", "clientaddress"))
        if ip and ip not in ("127.0.0.1", "::1"):
            ev.src = ip
        lt = g("logontype")
        user = g("targetusername", "username", "subjectusername", "user")
        if user is not None:
            ev.user = str(user)
        cmd = g("commandline", "scriptblocktext", "imagepath", "servicefilename", "taskcontent")
        _windows_semantics(ev, eid, lt, cmd, g)
        ev.msg = (ev.msg or str(g("message") or "") or f"Windows event {eid}")[:500]
        return ev

    def _win_xml(self, ctx, xml):
        m = RE_XML_EID.search(xml)
        if not m:
            return self._generic(ctx, xml[:MAX_LINE])
        eid = int(m.group(1))
        data = {k.lower(): v for k, v in RE_XML_DATA.findall(xml)}
        tm = RE_XML_TIME.search(xml)
        ev = Event()
        ev.kind, ev.fmt, ev.eid, ev.service = "windows", "windows_xml", eid, "windows"
        ev.ts = ts_value(tm.group(1), ctx) if tm else any_ts(xml, ctx)
        cm = RE_XML_COMPUTER.search(xml)
        ev.host = cm.group(1) if cm else None
        ip = clean_ip(data.get("ipaddress") or data.get("sourceaddress") or data.get("sourceip"))
        if ip and ip not in ("127.0.0.1", "::1"):
            ev.src = ip
        user = data.get("targetusername") or data.get("subjectusername")
        ev.user = user if user and user != "-" else None
        cmd = data.get("commandline") or data.get("scriptblocktext") or data.get("imagepath") or data.get("taskcontent")

        def g(*keys):
            for k in keys:
                v = data.get(k.lower())
                if v not in (None, "", "-"):
                    return v
            return None
        _windows_semantics(ev, eid, data.get("logontype"), cmd, g)
        ev.msg = ev.msg or f"Windows event {eid}"
        ctx.formats["windows_xml"] += 1
        return ev

    # ------------------------------------------------------ columnar formats
    def _directive(self, ctx, line):
        low = line.lower()
        if low.startswith("#fields:"):              # IIS W3C
            ctx.fields = line.split(":", 1)[1].split()
            ctx.fields_kind = "iis"
        elif low.startswith("#fields"):             # Zeek TSV
            ctx.fields = line.split(ctx.sep)[1:] if ctx.sep in line else line.split()[1:]
            ctx.fields_kind = "zeek"
        elif low.startswith("#separator"):
            val = line.split(None, 1)[1].strip() if " " in line else "\\x09"
            ctx.sep = val.encode().decode("unicode_escape") if val.startswith("\\x") else val
        return None

    def _columns(self, ctx, line):
        cols = line.split(ctx.sep) if ctx.fields_kind == "zeek" else line.split()
        if len(cols) < max(2, len(ctx.fields) // 2):
            return self._generic(ctx, line)
        rec = {k: (v if v not in ("-", "(empty)") else None) for k, v in zip(ctx.fields, cols)}
        if ctx.fields_kind == "iis":
            ev = Event()
            ev.kind, ev.fmt, ev.service = "web", "iis_w3c", "web"
            d, t = rec.get("date"), rec.get("time")
            ev.ts = any_ts(f"{d} {t}", ctx) if d and t else None
            ev.src = clean_ip(rec.get("c-ip") or rec.get("x-forwarded-for"))
            ev.method = (rec.get("cs-method") or "").upper() or None
            path = rec.get("cs-uri-stem") or "/"
            q = rec.get("cs-uri-query")
            ev.path = f"{path}?{q}" if q else path
            ev.status = _int(rec.get("sc-status"))
            ev.size = _int(rec.get("sc-bytes"))
            ua = rec.get("cs(User-Agent)")
            ev.ua = ua.replace("+", " ") if ua else None
            ev.user = rec.get("cs-username")
            ctx.formats["iis_w3c"] += 1
            sig.tag_web(ev, rec.get("cs(Referer)"))
            return ev
        # Zeek TSV -> reuse the JSON mapper, counted as Zeek
        before = ctx.formats.copy()
        ev = self._json(ctx, json.dumps(rec))
        if ev is None:
            return self._generic(ctx, line)
        ctx.formats = before
        ctx.formats["zeek"] += 1
        return ev

    def _maybe_csv_header(self, ctx, line):
        if line.count(",") < 2 or any(ch.isdigit() for ch in line[:1]):
            return False
        try:
            cols = next(csv.reader([line]))
        except (csv.Error, StopIteration):
            return False
        low = [c.strip().lower() for c in cols]
        if sum(1 for c in low if any(h in c for h in KNOWN_CSV_HINTS)) < 2:
            return False
        if any(RE_IPV4.search(c) for c in cols):
            return False
        ctx.fields = [c.strip() for c in cols]
        ctx.fields_kind = "csv"
        ctx.formats["csv"] += 0
        return True

    def _csv_row(self, ctx, line):
        try:
            cols = next(csv.reader(io.StringIO(line)))
        except (csv.Error, StopIteration):
            return self._generic(ctx, line)
        rec = {}
        for k, v in zip(ctx.fields, cols):
            if v not in ("", "-"):
                rec[k] = v
        low = {k.lower(): v for k, v in rec.items()}
        eid = low.get("event id") or low.get("eventid") or low.get("event_id") or low.get("eventcode")
        if eid and str(eid).isdigit():
            ev = Event()
            ev.ts = ts_value(low.get("date and time") or low.get("timecreated") or low.get("time") or low.get("date"), ctx)
            text = " ".join(str(v) for v in rec.values())
            ip = RE_WIN_FIELD.search(text)
            if ip:
                ev.src = clean_ip(ip.group("ip"))
            um = RE_WIN_USER.findall(text)
            ev.user = um[-1] if um else None
            lt = re.search(r"Logon Type:\s*(\d+)", text)
            cm = re.search(r"(?:Process Command Line|CommandLine):\s*(.+?)(?:\s{2,}|$)", text)
            ev.kind, ev.fmt, ev.eid, ev.service = "windows", "windows_csv", int(eid), "windows"
            _windows_semantics(ev, int(eid), lt.group(1) if lt else None, cm.group(1) if cm else None, lambda *a: None)
            ev.msg = ev.msg or text[:500]
            ctx.formats["windows_csv"] += 1
            return ev
        before = ctx.formats.copy()
        ev = self._json(ctx, json.dumps(rec))
        if ev is not None:
            ctx.formats = before
            ctx.formats["csv"] += 1
            ev.fmt = "csv" if ev.fmt == "json" else ev.fmt
            return ev
        return self._generic(ctx, line)

    # --------------------------------------------------------------- generic
    def _generic(self, ctx, line):
        ev = Event()
        ev.kind, ev.fmt = "generic", "generic"
        ev.ts = any_ts(line, ctx)
        ips = find_ips(line, 2)
        if ips:
            ev.src = ips[0]
            if len(ips) > 1:
                ev.dst = ips[1]
        ev.msg = line[:600]
        m = RE_WIN_EID_TEXT.search(line)
        if m and ("Security" in line or "Microsoft" in line or "Logon" in line or "EventID" in line):
            eid = int(m.group("eid"))
            ip = RE_WIN_FIELD.search(line)
            if ip:
                ev.src = clean_ip(ip.group("ip"))
            um = RE_WIN_USER.search(line)
            if um:
                ev.user = um.group("user")
            ev.kind, ev.fmt, ev.eid, ev.service = "windows", "windows_text", eid, "windows"
            _windows_semantics(ev, eid, None, None, lambda *a: None)
            ctx.formats["windows_text"] += 1
            return ev
        ctx.formats["generic"] += 1
        sig.tag_text(ev, line)
        sig.tag_command(ev, line, generic=True)
        return ev


def _windows_semantics(ev, eid, logon_type, cmd, g):
    """Shared Windows Security / Sysmon event-id semantics."""
    lt = str(logon_type) if logon_type is not None else None
    tags = list(ev.tags)
    if eid in (4625, 4771, 4776) and eid != 4776 or (eid == 4776 and str(g("status") or "") not in ("", "0x0")):
        ev.outcome = "fail"
        ev.kind = "auth"
        ev.service = "rdp" if lt == "10" else ("smb" if lt == "3" else "windows")
        ev.msg = ev.msg or "An account failed to log on"
    elif eid == 4624:
        ev.outcome = "success"
        ev.kind = "auth"
        ev.service = "rdp" if lt == "10" else ("smb" if lt == "3" else "windows")
        ev.msg = ev.msg or f"An account was successfully logged on (type {lt})"
        if lt not in ("3", "10", "8") or not ev.src:
            ev.outcome = "session"        # local / service logons are not remote auth
    elif eid == 4740:
        tags.append(("account_lockout", f"account '{ev.user}' locked out"))
    elif eid == 4648:
        tags.append(("explicit_creds", "logon with explicit credentials"))
    elif eid == 4672:
        ev.msg = ev.msg or "Special privileges assigned to new logon"
    elif eid in (4720, 4722, 4724):
        tags.append(("cmd_persistence", {4720: "user account created", 4722: "user account enabled", 4724: "password reset"}[eid]))
    elif eid in (4728, 4732, 4756):
        tags.append(("cmd_priv_esc", "member added to a security-enabled group"))
        tags.append(("cmd_persistence", "member added to a security-enabled group"))
    elif eid in (1102, 104):
        tags.append(("cmd_evasion", "Windows event log cleared"))
    elif eid in (7045, 4697):
        tags.append(("cmd_persistence", "service installed"))
    elif eid in (4698, 4702):
        tags.append(("cmd_persistence", "scheduled task created/updated"))
    elif eid == 5157:
        ev.kind, ev.action = "firewall", "block"
    elif eid == 3 and g("destinationip"):
        ev.kind = "flow"
        ev.dst = clean_ip(g("destinationip"))
        ev.dport = _int(g("destinationport"))
        ev.src = clean_ip(g("sourceip")) or ev.src
        ev.direction = "out"
    ev.tags = tuple(tags)
    if cmd:
        ev.cmd = str(cmd)[:1000]
        sig.tag_command(ev, ev.cmd)


def _flatten(obj, prefix, out, depth):
    if depth > 5:
        return
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            _flatten(v, key + ".", out, depth + 1)
        elif isinstance(v, list):
            if v and all(not isinstance(x, (dict, list)) for x in v):
                out[key] = " ".join(str(x) for x in v[:20])
            elif v and isinstance(v[0], dict):
                _flatten(v[0], key + ".", out, depth + 1)
        else:
            out[key] = v


# ------------------------------------------------------------- file reading
class Budget:
    def __init__(self, max_bytes, max_lines):
        self.max_bytes = max_bytes
        self.max_lines = max_lines
        self.bytes = 0
        self.lines = 0
        self.truncated = False


class _Prefixed(io.RawIOBase):
    """Raw stream that replays ``head`` then continues with ``f``; counts bytes."""

    def __init__(self, head, f, budget):
        self._head = head
        self._f = f
        self._b = budget

    def readable(self):
        return True

    def readinto(self, b):
        if self._b.bytes >= self._b.max_bytes:
            self._b.truncated = True
            return 0
        n = len(b)
        if self._head:
            data, self._head = self._head[:n], self._head[n:]
        else:
            data = self._f.read(n)
        k = len(data)
        b[:k] = data
        self._b.bytes += k
        return k


SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".exe", ".dll", ".so", ".pdf", ".mp4", ".mp3", ".iso")


def iter_sources(name, f, budget, warnings, depth=0):
    """Yield (display_name, text_stream) for a file, unpacking archives."""
    head = f.read(8192)
    if not head:
        return
    if head[:2] == b"\x1f\x8b":
        inner = gzip.GzipFile(fileobj=io.BufferedReader(_Prefixed(head, f, Budget(1 << 62, 0))))
        yield from iter_sources(name[:-3] if name.endswith(".gz") else name, inner, budget, warnings, depth + 1)
        return
    if head[:3] == b"BZh":
        inner = bz2.BZ2File(io.BufferedReader(_Prefixed(head, f, Budget(1 << 62, 0))))
        yield from iter_sources(name[:-4] if name.endswith(".bz2") else name, inner, budget, warnings, depth + 1)
        return
    if head[:6] == b"\xfd7zXZ\x00":
        inner = lzma.LZMAFile(io.BufferedReader(_Prefixed(head, f, Budget(1 << 62, 0))))
        yield from iter_sources(name[:-3] if name.endswith(".xz") else name, inner, budget, warnings, depth + 1)
        return
    if head[:4] == b"PK\x03\x04":
        if depth > 0 or not hasattr(f, "seek"):
            warnings.append(f"{name}: nested zip archives are not supported")
            return
        f.seek(0)
        try:
            zf = zipfile.ZipFile(f)
        except zipfile.BadZipFile:
            warnings.append(f"{name}: corrupt zip archive")
            return
        members = [i for i in zf.infolist() if not i.is_dir()][:300]
        for info in members:
            if info.filename.lower().endswith(SKIP_EXT) or "__MACOSX" in info.filename:
                continue
            if budget.bytes >= budget.max_bytes:
                budget.truncated = True
                break
            with zf.open(info) as mf:
                yield from iter_sources(f"{name}/{info.filename}", mf, budget, warnings, depth + 1)
        return
    if len(head) > 262 and head[257:262] == b"ustar":
        try:
            tf = tarfile.open(fileobj=io.BufferedReader(_Prefixed(head, f, Budget(1 << 62, 0))), mode="r|")
            for member in tf:
                if not member.isfile() or member.name.lower().endswith(SKIP_EXT):
                    continue
                mf = tf.extractfile(member)
                if mf is not None:
                    yield from iter_sources(f"{name}/{member.name}", mf, budget, warnings, depth + 1)
        except tarfile.TarError:
            warnings.append(f"{name}: corrupt tar archive")
        return
    if head[:8] == b"ElfFile\x00":
        warnings.append(f"{name}: binary .evtx is not supported - export it as XML, CSV or JSON "
                        "(Event Viewer > Save As, or: Get-WinEvent ... | ConvertTo-Json)")
        return
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        warnings.append(f"{name}: packet captures (pcap) are not logs - run them through Zeek or Suricata first")
        return
    enc = "utf-8"
    if head[:3] == b"\xef\xbb\xbf":
        enc = "utf-8-sig"
    elif head[:2] == b"\xff\xfe":
        enc = "utf-16"
    elif head[:2] == b"\xfe\xff":
        enc = "utf-16"
    else:
        sample = head[:4096]
        zeros = sample.count(b"\x00")
        if zeros > len(sample) * 0.3:
            odd = sample[1::2].count(b"\x00")
            enc = "utf-16-le" if odd > zeros * 0.8 else ("utf-16-be" if odd < zeros * 0.2 else None)
        if enc and enc.startswith("utf-8"):
            ctrl = sum(1 for ch in sample if ch < 9 or (13 < ch < 32))
            if ctrl > len(sample) * 0.1:
                enc = None
    if enc is None:
        warnings.append(f"{name}: looks binary, skipped")
        return
    raw = io.BufferedReader(_Prefixed(head, f, budget), buffer_size=1 << 16)
    yield name, io.TextIOWrapper(raw, encoding=enc, errors="replace", newline=None)


def guess_year(lines):
    years = Counter()
    for ln in lines:
        for m in RE_YEAR_HINT.finditer(ln):
            y = next(g for g in m.groups() if g)
            years[int(y)] += 1
    if years:
        return years.most_common(1)[0][0], True
    return time.gmtime().tm_year, False


def iter_events(name, stream, budget, parser, file_stats):
    """Parse a text stream; yields Events. Updates ``file_stats`` in place."""
    it = iter(stream)
    head = list(itertools.islice(it, 3000))
    year, explicit = guess_year(head[:3000])
    ctx = FileCtx(name, year)
    ctx.year_explicit = explicit
    n = 0
    for text in itertools.chain(head, it):
        if budget.lines >= budget.max_lines:
            budget.truncated = True
            break
        budget.lines += 1
        n += 1
        text = text.rstrip("\r\n")
        ev = parser.parse(ctx, text)
        if ev is None:
            continue
        ev.file = name
        ev.line = n
        ev.raw = text.strip()[:RAW_KEEP]
        yield ev
    if ctx.buf:
        ev = parser._generic(ctx, " ".join(ctx.buf)[:MAX_LINE])
        ev.file, ev.line, ev.raw = name, n, " ".join(ctx.buf)[:RAW_KEEP]
        yield ev
    file_stats["lines"] = n
    file_stats["formats"] = dict(ctx.formats.most_common())
    file_stats["year_assumed"] = ctx.year_guessed and not ctx.year_explicit


def url_decode(s, rounds=2):
    for _ in range(rounds):
        if "%" not in s and "+" not in s:
            break
        try:
            s2 = unquote_plus(s)
        except Exception:      # noqa: BLE001 - malformed encodings are common in attacks
            break
        if s2 == s:
            break
        s = s2
    return s
