"""Payload and behaviour signatures.

Taggers append ``(tag, detail)`` pairs to ``ev.tags``. Regexes are written to be
linear-time (no nested quantifiers) because the input is attacker-controlled.
"""
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import unquote_plus

I = re.I

# ------------------------------------------------------------------ web
WEB_PREFILTER = re.compile(
    r"""['"<>(){};|`$\\]|\.\.|/etc/|union|select|sleep|benchmark|waitfor|script|javascript|onerror|onload|"""
    r"""php:|file:|data:|expect:|jndi|cmd=|exec|passwd|win\.ini|169\.254|metadata|localhost|127\.0\.0\.1|"""
    r"""entity|=https?:|=ftp:|drop\s|insert\s|xp_|information_schema|wget|curl|%00""", I)

WEB_RULES = [
    ("sqli", re.compile(
        r"\bunion\b[\s/*+]{1,20}(?:all[\s/*+]+)?select\b"
        r"|'\s*(?:or|and|\|\|)\s*'?[\w\s]{0,20}'?\s*=\s*'?[\w\s]{0,20}"
        r"|\b(?:or|and)\b\s+['\"]?\d{1,6}['\"]?\s*=\s*['\"]?\d{1,6}\b"
        r"|\b(?:sleep|benchmark|pg_sleep|dbms_pipe\.receive_message)\s*\("
        r"|\bwaitfor\s+delay\s+'"
        r"|\b(?:information_schema|sysobjects|syscolumns|pg_catalog|xp_cmdshell|load_file|into\s+(?:out|dump)file|extractvalue|updatexml)\b"
        r"|;\s*(?:drop|truncate|alter|delete|insert|update|exec|create)\s+(?:table|database|from|into|user|\w+\s+set)\b"
        r"|'\s*(?:--|#|/\*)"
        r"|@@version|\bversion\(\)|\bdatabase\(\)|\buser\(\)\s*(?:--|,|\))", I)),
    ("xss", re.compile(
        r"<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|click|toggle|animationstart|pointerover)\s*="
        r"|<\s*(?:img|svg|iframe|body|details|video|audio|object|embed|math|marquee)\b[^>]{0,200}\bon\w{3,20}\s*="
        r"|document\.(?:cookie|domain|location)|\balert\s*\(|\bprompt\s*\(\s*\d|<\s*/\s*script\s*>", I)),
    ("path_traversal", re.compile(
        r"(?:\.\.[/\\]){2,}|\.\.[/\\](?:etc|windows|proc|var|usr|boot|root|home)\b"
        r"|/etc/(?:passwd|shadow|group|hosts|issue|crontab)\b|/proc/self/(?:environ|cmdline|fd)"
        r"|\b(?:boot|win)\.ini\b|\bphp://(?:filter|input|fd)|\bfile:///|\bexpect://|\bphar://|\bzip://|%00\.", I)),
    ("rfi", re.compile(
        r"[?&](?:page|file|include|inc|incl|path|dir|doc|document|folder|root|pg|style|template|tpl|php_path|lang|language|mod|module"
        r"|show|site|conf|config|load|read|req|nav|view|content|layout|cont|main|home|pdf)\w{0,10}=(?:https?|ftp)://[^&\s]{3,200}?"
        r"\.(?:txt|php\d?|sh|pl|py|jpg|gif|png)\??(?:&|$|\s)"
        r"|[?&][\w\[\]-]{1,30}=(?:https?|ftp)://[^&\s?]{3,200}\?(?:&|$|\s)", I)),
    ("cmd_injection", re.compile(
        r"(?:[;|`]|\$\(|&&|\|\|)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python\d?|perl|ping|nslookup|powershell|cmd|echo|chmod|rm|touch)(?![\w=.\-/])"
        r"|`[^`]{1,80}`|\$\{IFS\}|/bin/(?:ba)?sh\b|\bcmd(?:\.exe)?\s*/c\b|\bpowershell(?:\.exe)?\s+-", I)),
    ("log4shell", re.compile(r"\$\{[^}]{0,60}(?:jndi|\$\{(?:lower|upper|::-|env|sys|date)|::-[jJ])", I)),
    ("shellshock", re.compile(r"\(\s*\)\s*\{\s*:?\s*;?\s*\}\s*;")),
    ("ssrf", re.compile(
        r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data|/metadata/identity"
        r"|[?&][\w-]{1,30}=(?:https?|gopher|dict|ftp)://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.)", I)),
    ("xxe", re.compile(r"<!ENTITY|<!DOCTYPE[^>]{0,100}\[\s*<!|SYSTEM\s+[\"'](?:file|https?|php|expect):", I)),
]
# Payloads in User-Agent / Referer headers. Only unambiguous patterns: real browser headers contain
# "; U; id)" (Indonesian locale), "; Touch;", "url=http://..." (search-engine redirects) and other look-alikes.
_CMD_WORDS = r"(?:id|whoami|uname|cat|curl|wget|nc|bash|sh|ping|nslookup|echo|ls)"
HEADER_RULES = [
    ("sqli", re.compile(
        r"\bunion\b[\s/*+]{1,20}(?:all[\s/*+]+)?select\b|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+'"
        r"|\binformation_schema\b|\bxp_cmdshell\b|'\s*(?:or|and)\s+'?\d{1,6}'?\s*=\s*'?\d{1,6}|'\s*(?:or|and)\s+'[^']{0,20}'\s*=\s*'", I)),
    ("xss", re.compile(
        r"<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover)\s*=|<\s*(?:img|svg|iframe)\b[^>]{0,200}\bon\w{3,20}\s*=|\balert\s*\(", I)),
    ("path_traversal", re.compile(r"(?:\.\.[/\\]){3,}|/etc/(?:passwd|shadow)\b|\b(?:boot|win)\.ini\b|\bphp://(?:filter|input)|\bfile:///", I)),
    ("cmd_injection", re.compile(
        r"\$\(\s*" + _CMD_WORDS + r"\b|`\s*" + _CMD_WORDS + r"\b[^`]{0,60}`|[;|&]\s*(?:wget|curl)\s+(?:-\S+\s+){0,4}(?:https?|ftp)://"
        r"|\|\s*(?:ba)?sh\b|/bin/(?:ba)?sh\s+-[ci]\b|\$\{IFS\}|\bcmd(?:\.exe)?\s+/c\s|\bpowershell(?:\.exe)?\s+-(?:enc|e|nop|w|c)\b", I)),
]
# referers from search engines / social sites carry what a visitor typed - only check them for exploit strings
RX_SEARCH_REFERER = re.compile(
    r"^https?://(?:[\w-]+\.)*(?:google|bing|yahoo|duckduckgo|baidu|yandex|ask|aol|ecosia|qwant|naver|sogou|so|facebook|twitter|"
    r"linkedin|reddit|t)\.[a-z.]{2,6}/", I)

# well-known exploit requests (CVE campaigns seen daily on the internet)
KNOWN_EXPLOITS = [
    ("ssrf", "ProxyShell / ProxyLogon (Exchange)", re.compile(r"autodiscover\.json[^ ]{0,60}@|/ecp/[\w/]{0,40}\.js\?|/mapi/nspi/\?|x-anonresource-backend", I)),
    ("cmd_injection", "Spring4Shell (CVE-2022-22965)", re.compile(r"class\.module\.classLoader", I)),
    ("cmd_injection", "OGNL injection (Struts / Confluence)", re.compile(r"#_memberAccess|@java\.lang\.Runtime|\$\{\(#[a-z]=|%\{\(#", I)),
    ("cmd_injection", "ThinkPHP RCE", re.compile(r"invokefunction&function=call_user_func|\\think\\app/invokefunction", I)),
    ("cmd_injection", "PHPUnit eval-stdin RCE (CVE-2017-9841)", re.compile(r"eval-stdin\.php", I)),
    ("cmd_injection", "GPON / IoT router RCE", re.compile(r"/GponForm/diag_Form|/shell\?cd\+/tmp|/setup\.cgi\?next_file=netgear|/cgi-bin/luci/;stok=", I)),
    ("path_traversal", "F5 / Citrix traversal", re.compile(r"/tmui/login\.jsp/\.\.;|/vpn/\.\./vpns/|/\.\.;/", I)),
    ("cmd_injection", "Apache path traversal RCE (CVE-2021-41773)", re.compile(r"/cgi-bin/\.%2e/|/icons/\.%2e/", I)),
]

RX_WEBSHELL_PATH = re.compile(
    r"/(?:shell|cmd|c99|r57|wso|b374k|alfa|webshell|phpspy|indoxploit|leafmailer|backdoor|up|uploader|w00t|mini)\d*\.(?:php\d?|asp|aspx|jsp|jspx|cgi)$", I)
RX_WEBSHELL_Q = re.compile(r"[?&](?:cmd|exec|command|execute|shell)=[^&]{1,200}", I)

RX_SENSITIVE = re.compile(
    r"/\.(?:env(?:\.\w+)?|git(?:/|$)|svn/|hg/|ds_store|htaccess|htpasswd|aws/|ssh/|docker/|npmrc|bash_history|vscode/)"
    r"|/(?:id_rsa|id_dsa|id_ed25519)(?:\.pub)?$|/wp-config\.php[._~]|/config\.(?:php|inc|json|yml|yaml)\.(?:bak|old|save|swp|orig)"
    r"|\.(?:sql|bak|old|orig|swp|backup|db|sqlite3?|mdb|pem|key|p12|pfx|kdbx)$|\.sql\.(?:gz|zip|bz2|xz|7z)$"
    r"|^/(?:backups?|bak|bkp|back|old|new|db|database|dump|sql|data|site|website|web|www|wwwroot|htdocs|html|public_html|public"
    r"|root|home|admin|files|archive|src|source|code|app|test|temp|tmp|upload|uploads|release|dist|full|prod|production|dev|staging"
    r"|deploy|config|conf|\d{1,4}|[a-z0-9-]+\.(?:com|net|org|io|in|co|de|uk|ru|cn|info|biz|xyz))\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar|bz2|tar\.bz2)$"
    r"|/[^/]{0,40}(?:backup|_bak|-bak|\.bak|dump|database|wwwroot|htdocs|public_html)[^/]{0,40}\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar|bz2)$"
    r"|/(?:phpinfo|info|test|i)\.php$|/server-(?:status|info)\b|/actuator(?:/env|/heapdump|/mappings|/configprops)?$"
    r"|/(?:web\.config|credentials(?:\.json)?|secrets?\.(?:json|ya?ml|txt)|settings\.py|config\.json|\.?env\.json)$"
    r"|/api/debug\b|/_profiler\b|/debug/(?:pprof|vars)\b|/console$|/vendor/phpunit/|/cgi-bin/\.%2e", I)
RX_ADMIN = re.compile(
    r"/(?:wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|pma|myadmin|adminer(?:\.php)?|manager/html|administrator"
    r"|admin(?:istration)?(?:/|\.php)?|cpanel|webadmin|jenkins|solr/admin|boaform|hnap1|setup\.cgi|login\.action"
    r"|owa/|remote/login|vpn/|global-protect|\+cscoe\+|wls-wsat|struts|invoker/|jmx-console|_ignition|telescope)\b", I)

TOOL_UA = re.compile(
    r"(nikto|sqlmap|nmap|masscan|zgrab|zmap|gobuster|dirbuster|dirb\b|wfuzz|ffuf|feroxbuster|nuclei|hydra|medusa|"
    r"wpscan|joomscan|acunetix|nessus|openvas|qualys|netsparker|invicti|burp|zaproxy|owasp zap|w3af|whatweb|"
    r"jaeles|xray|commix|havij|fimap|arachni|skipfish|metasploit|msf|nmap scripting engine|appscan|webinspect|"
    r"vega|paros|grabber|brutus|nimbostratus|morfeus|zmeu|l9explore|leakix|ncrack|crowdstrike-scan)", I)
GENERIC_UA = re.compile(
    r"^(?:curl|wget|python-requests|python-urllib|python/|go-http-client|libwww-perl|java/|okhttp|axios|node-fetch|"
    r"httpclient|apache-httpclient|scrapy|mechanize|php/|ruby|powershell)|\b(?:censys|shodan|internet-measurement|"
    r"expanse|paloalto|onyphe|binaryedge|netcraft|zoomeye|stretchoid|criminalip)\b", I)
TOOL_NAMES = {"msf": "Metasploit", "dirb": "dirb", "nmap scripting engine": "Nmap NSE", "zaproxy": "OWASP ZAP",
              "owasp zap": "OWASP ZAP", "sqlmap": "sqlmap", "wpscan": "WPScan", "nikto": "Nikto",
              "nuclei": "Nuclei", "gobuster": "gobuster", "ffuf": "ffuf", "masscan": "Masscan", "nmap": "Nmap",
              "hydra": "Hydra", "acunetix": "Acunetix", "nessus": "Nessus", "openvas": "OpenVAS", "burp": "Burp Suite",
              "wfuzz": "wfuzz", "feroxbuster": "feroxbuster", "whatweb": "WhatWeb", "zgrab": "ZGrab"}
DANGEROUS_METHODS = {"PUT", "DELETE", "TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY",
                     "MOVE", "LOCK", "UNLOCK", "DEBUG", "SEARCH"}
WAF_MSG = re.compile(r'ModSecurity:.*?\[msg "([^"]+)"\]|\bNAXSI_FMT\b|\bwaf\b.*?(?:block|deny)', I)


def url_decode(s, rounds=2):
    for _ in range(rounds):
        if "%" not in s and "+" not in s:
            break
        try:
            s2 = unquote_plus(s)
        except Exception:      # noqa: BLE001
            break
        if s2 == s:
            break
        s = s2
    return s


def _snip(text, m, width=60):
    a = max(0, m.start() - 15)
    return text[a:a + width]


def _add(tags, tag, detail):
    for t, _ in tags:
        if t == tag:
            return
    tags.append((tag, detail))


KNOWN_ANY = re.compile("|".join(f"(?:{rx.pattern})" for _, _, rx in KNOWN_EXPLOITS), I)


_EXPLOIT_RULES = [(t, rx) for t, rx in WEB_RULES if t in ("log4shell", "shellshock")]


@lru_cache(maxsize=8192)
def _header_tags(extra, exploits_only=False):
    """Payloads hidden in User-Agent / Referer. Cached: real logs repeat a few headers."""
    out = []
    if extra and WEB_PREFILTER.search(extra):
        for tag, rx in _EXPLOIT_RULES + ([] if exploits_only else HEADER_RULES):
            m = rx.search(extra)
            if m:
                out.append((tag, "header: " + _snip(extra, m)))
    return tuple(out)


@lru_cache(maxsize=8192)
def _ua_tag(ua):
    m = TOOL_UA.search(ua)
    if m:
        return ("scanner_tool", TOOL_NAMES.get(m.group(1).lower(), m.group(1)))
    if GENERIC_UA.search(ua):
        return ("scanner_generic", ua.split("/")[0][:40])
    return None


@lru_cache(maxsize=32768)
def _path_tags(p):
    out = []
    if RX_WEBSHELL_PATH.search(p):
        out.append(("webshell", p[-80:]))
    if RX_SENSITIVE.search(p):
        out.append(("sensitive_probe", p[-120:]))
    elif RX_ADMIN.search(p):
        out.append(("admin_probe", p[-120:]))
    return tuple(out)


def tag_web(ev, referer=None):
    tags = list(ev.tags)
    path = ev.path or ""
    dec = url_decode(path)
    ua = ev.ua or ""
    hay = dec if len(dec) < 4000 else dec[:4000]
    if WEB_PREFILTER.search(hay):
        for tag, rx in WEB_RULES:
            m = rx.search(hay)
            if m:
                _add(tags, tag, _snip(hay, m))
    ref = url_decode(referer) if referer and referer != "-" else ""
    if ref and RX_SEARCH_REFERER.match(ref):
        for tag, detail in _header_tags(ref[:2000], True):
            _add(tags, tag, detail)
        ref = ""
    extra = " ".join(x for x in (ua, ref) if x and x != "-")
    for tag, detail in _header_tags(extra[:2000]):
        _add(tags, tag, detail)
    if KNOWN_ANY.search(path) or KNOWN_ANY.search(hay):
        for tag, label, rx in KNOWN_EXPLOITS:
            if rx.search(path) or rx.search(hay):
                tags[:] = [(t, d) for t, d in tags if t != tag]      # the named exploit is more specific than a generic match
                tags.append((tag, f"exploit: {label}"))
    if any(t in ("shellshock", "log4shell") for t, _ in tags):
        tags[:] = [(t, d) for t, d in tags if t not in ("cmd_injection", "path_traversal") or not str(d).startswith("header:")]
    if ua:
        ut = _ua_tag(ua[:400])
        if ut:
            _add(tags, *ut)
    p = dec.split("?", 1)[0].lower()
    for tag, detail in _path_tags(p[:600]):
        _add(tags, tag, detail)
    if "webshell" not in dict(tags) and RX_WEBSHELL_Q.search(dec) and p.endswith((".php", ".asp", ".aspx", ".jsp")):
        _add(tags, "webshell", p[-80:])
    if ev.method in DANGEROUS_METHODS:
        _add(tags, "method_abuse", ev.method)
    ev.tags = tuple(tags)


def tag_text(ev, text, web=False):
    """Signatures for free text (error logs, JSON messages, unknown lines)."""
    if not text:
        return
    tags = list(ev.tags)
    m = WAF_MSG.search(text)
    if m:
        _add(tags, "waf_block", (m.group(1) or "WAF block")[:120])
        msg = (m.group(1) or "").lower()
        for key, tag in (("sql", "sqli"), ("xss", "xss"), ("cross", "xss"), ("traversal", "path_traversal"),
                         ("inclusion", "path_traversal"), ("command", "cmd_injection"), ("injection", "cmd_injection"),
                         ("log4j", "log4shell"), ("scanner", "scanner_tool")):
            if key in msg:
                _add(tags, tag, "WAF: " + m.group(1)[:80])
                break
    if web or "${" in text or "() {" in text or "/etc/passwd" in text:
        dec = url_decode(text[:4000])
        if WEB_PREFILTER.search(dec):
            for tag, rx in WEB_RULES:
                if not web and tag not in ("log4shell", "shellshock", "path_traversal"):
                    continue
                m = rx.search(dec)
                if m:
                    _add(tags, tag, _snip(dec, m))
    ev.tags = tuple(tags)


# -------------------------------------------------------------- commands
CMD_PREFILTER = re.compile(
    r"curl|wget|fetch|tftp|scp|certutil|bitsadmin|invoke-|iwr|downloadstring|downloadfile|/dev/tcp|/dev/udp|"
    r"\bnc\b|ncat|netcat|socat|mkfifo|pty|python|perl|php|ruby|base64|chmod|history|histfile|/var/log|shred|"
    r"truncate|journalctl|setenforce|ufw|iptables|nft|systemctl|shadow|mimikatz|sekurlsa|lsass|procdump|hashdump|"
    r"secretsdump|ntds|reg\s|xmrig|minerd|stratum|cryptonight|useradd|adduser|usermod|crontab|/etc/cron|authorized_keys|"
    r"rc\.local|ld\.so\.preload|schtasks|new-service|sc\s|powershell|-enc|iex|frombase64|wevtutil|clear-eventlog|"
    r"set-mppreference|whoami|uname|/etc/passwd|net\s+user|systeminfo|/tmp/|/dev/shm|chattr|visudo|sudoers|pkexec|"
    r"/bin/|/usr/bin/|bash|\bsh\b|\bsu\b", I)

RX_URL = re.compile(r"\b((?:https?|ftp|tftp)://[^\s'\"|;&<>]{3,300})", I)
RX_DOWNLOAD = re.compile(
    r"\b(?:curl|wget|fetch|tftp|lwp-download|aria2c|certutil(?:\.exe)?\s+[^|;]*-urlcache|bitsadmin(?:\.exe)?\s+/transfer|"
    r"invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|\(new-object\s+net\.webclient\)|downloadstring|downloadfile)\b", I)
RX_DOWNLOAD_CMD = re.compile(
    r"\b(?:curl|wget|fetch|lwp-download|aria2c)\s[^|;&\n]{0,200}?(?:(?:https?|ftp)://|\b\d{1,3}(?:\.\d{1,3}){3}\b)"
    r"|\btftp\s+(?:-[gGrRlpm]\b|\S+\s+(?:\d+\s+)?-[cm]\s+get\b)"
    r"|certutil(?:\.exe)?\s+[^|;]*-urlcache|bitsadmin(?:\.exe)?\s+/transfer|invoke-webrequest|\biwr\s|invoke-restmethod|\birm\s"
    r"|start-bitstransfer|\(new-object\s+net\.webclient\)|downloadstring|downloadfile", I)
RX_PERSIST_CMD = re.compile(
    r"\b(?:useradd|adduser)\s+\S|usermod\s+-[aG]+\s|crontab\s+(?:-[el]?\s*)?(?:-|/)"
    r"|(?:>>?|\btee\b(?:\s+-a)?|\b(?:cp|mv|install|ln|echo|printf|vi|vim|nano|sed\s+-i)\b[^|;&\n]{0,120}?)\s*\S{0,200}?"
    r"(?:authorized_keys|/etc/cron|/var/spool/cron|\.bashrc|\.profile\b|/etc/rc\.local|/etc/init\.d/|ld\.so\.preload|/etc/systemd/system/)"
    r"|systemctl\s+enable\s|schtasks(?:\.exe)?\s+/create|new-service|\bsc(?:\.exe)?\s+create|reg(?:\.exe)?\s+add\s+[^|]{0,120}\\run\b"
    r"|new-scheduledtask|register-scheduledtask|wmic\s+[^|]{0,40}startup", I)
RX_TMP_TARGET = re.compile(r"(?:-[oO]\s*|>\s*|--output[= ]\s*|-OutFile\s+|\s)(/(?:tmp|dev/shm|var/tmp|run/shm)/[\w.\-/]+|[A-Za-z]:\\(?:Users\\Public|Windows\\Temp|ProgramData|Temp)[^\s'\"]*)", I)
RX_OUTFILE = re.compile(r"(?:-[oO]\s*|>\s*|--output[= ]\s*|-OutFile\s+)([^\s'\";|&]+)")
RX_PIPE_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*python|\|\s*iex\b", I)
RX_REVSHELL = re.compile(
    r"/dev/(?:tcp|udp)/[\w.\-]+/\d+|\b(?:nc|ncat|netcat)\b[^|;]{0,80}\s-(?:e|c)\s|mkfifo\s+/tmp/|\bsocat\b[^|;]{0,120}exec:"
    r"|python[23]?\s+-c\s+['\"][^'\"]{0,200}(?:socket|pty\.spawn)|perl\s+-e\s+['\"][^'\"]{0,200}socket|"
    r"php\s+-r\s+['\"][^'\"]{0,200}fsockopen|ruby\s+-rsocket|bash\s+-i\s+>&|sh\s+-i\s+[<>]|0<&\d+;exec", I)
RX_SHELL_CMD = re.compile(r"^(?:/usr)?/bin/(?:ba|z|da|k|c|tc|fi)?sh\b(?:\s+-[il])?\s*$|^(?:/usr)?/bin/su\b|^su(?:\s+-|\s+root)?\s*$|^(?:/usr)?/bin/(?:ba)?sh\s+-[ip]", I)
RX_PRIVESC_CMD = re.compile(r"chmod\s+(?:[ugo]*\+s|[2467][0-7]{3})\s|/etc/sudoers|\bvisudo\b|\bpkexec\b|usermod\s+-aG\s+(?:sudo|wheel|admin|root)|"
                            r"passwd\s+root|\bdoas\b\s+(?:ba)?sh", I)
RX_PERSIST = re.compile(
    r"\b(?:useradd|adduser)\b|usermod\s+-[aG]+\s|crontab\s+(?:-[el]?\s*)?(?:-|/)|/etc/cron\.|/var/spool/cron|authorized_keys|"
    r"systemctl\s+enable\s|/etc/systemd/system/[\w.\-]+\.service|/etc/rc\.local|/etc/init\.d/|ld\.so\.preload|\.bashrc|\.profile\b|"
    r"schtasks(?:\.exe)?\s+/create|new-service|\bsc(?:\.exe)?\s+create|reg(?:\.exe)?\s+add\s+[^|]{0,120}\\run\b|"
    r"new-scheduledtask|register-scheduledtask|wmic\s+[^|]{0,40}startup", I)
RX_EVASION = re.compile(
    r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|HISTFILESIZE=0|rm\s+(?:-\w+\s+)*/var/log|shred\s|"
    r"truncate\s+-s\s*0\s+/var/log|>\s*/var/log/|cat\s+/dev/null\s*>|journalctl\s+--(?:vacuum|rotate)|setenforce\s+0|"
    r"ufw\s+disable|iptables\s+-F|nft\s+flush|systemctl\s+(?:stop|disable|mask)\s+(?:auditd|rsyslog|ufw|firewalld|apparmor|"
    r"falcon|wazuh|osquery|clamav)|wevtutil(?:\.exe)?\s+cl|clear-eventlog|set-mppreference\s+-disable|chattr\s+\+i|"
    r"touch\s+-[rd]\s|auditctl\s+-D|kill\s+-9\s+.*(?:auditd|rsyslog)", I)
RX_CRED = re.compile(
    r"/etc/shadow|\bmimikatz\b|sekurlsa|lsass(?:\.exe|\.dmp)?|procdump[^|]{0,40}lsass|hashdump|secretsdump|"
    r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)|ntds\.dit|\bunshadow\b|\bhashcat\b|\bjohn\s+--|"
    r"/\.ssh/id_(?:rsa|ed25519|dsa)\b|/\.aws/credentials|lazagne", I)
RX_MINER = re.compile(r"\bxmrig\b|\bminerd\b|cpuminer|stratum\+(?:tcp|ssl)://|cryptonight|\bnicehash\b|--donate-level|xmr-stak|kdevtmpfsi|kinsing", I)
RX_OBF = re.compile(
    r"base64\s+(?:-d|--decode|-D)\b[^|]{0,40}\|\s*(?:ba)?sh|echo\s+['\"]?[A-Za-z0-9+/=]{40,}['\"]?\s*\|\s*base64|"
    r"powershell(?:\.exe)?\b[^|]{0,80}\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|frombase64string|"
    r"\biex\s*\(|invoke-expression|xxd\s+-r\s+-p[^|]{0,40}\|\s*(?:ba)?sh|eval\s+[\"']?\$\(echo|python[23]?\s+-c\s+['\"]exec\(", I)
RX_EXEC_TMP = re.compile(r"chmod\s+(?:\+x|[0-7]*[1357])\s+/(?:tmp|dev/shm|var/tmp)/|(?:^|[\s;&|])(?:(?:ba)?sh\s+|\./|source\s+)/?(?:tmp|dev/shm|var/tmp)/", I)
RX_DISCOVERY = re.compile(r"^\s*(?:whoami(?:\s+/priv)?|id|uname\s+-a|hostname|cat\s+/etc/(?:passwd|issue|os-release)|ifconfig|ip\s+a(?:ddr)?|"
                          r"netstat\s+-\w+|ss\s+-\w+|ps\s+(?:aux|-ef)|net\s+(?:user|group|localgroup)\b.*|systeminfo|ipconfig\s+/all|nltest\b.*|"
                          r"arp\s+-a|w|last|lsb_release\s+-a)\s*$", I)


def tag_command(ev, cmd, runas=None, from_cron=False, generic=False):
    if not cmd:
        return
    text = cmd if len(cmd) < 3000 else cmd[:3000]
    if not CMD_PREFILTER.search(text):
        return
    tags = list(ev.tags)
    if generic and " CMD (" in text:              # a cron job running (cron's own log line), not someone editing cron
        from_cron = True
    if RX_DOWNLOAD.search(text) and (not generic or RX_DOWNLOAD_CMD.search(text)):
        um = RX_URL.search(text)
        ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
        if um or ipm:
            url = um.group(1) if um else ipm.group(1)
            out = RX_OUTFILE.search(text)
            tmp = RX_TMP_TARGET.search(text)
            detail = {"url": url[:300], "out": (out.group(1) if out else (tmp.group(1) if tmp else None)),
                      "to_tmp": bool(tmp), "piped": bool(RX_PIPE_SHELL.search(text))}
            if detail["out"]:
                base = detail["out"].replace("\\", "/").rsplit("/", 1)[-1]
                detail["hidden"] = base.startswith(".")
            _add(tags, "cmd_download", detail)
    m = RX_REVSHELL.search(text)
    if m:
        _add(tags, "cmd_reverse_shell", _snip(text, m, 100))
    if runas in ("root", "#0", "ALL") and RX_SHELL_CMD.search(text.strip()):
        _add(tags, "cmd_priv_esc", f"sudo -> root shell ({text.strip()[:40]})")
    m = RX_PRIVESC_CMD.search(text)
    if m:
        _add(tags, "cmd_priv_esc", _snip(text, m, 80))
    m = RX_PERSIST.search(text)
    if m and generic and not RX_PERSIST_CMD.search(text):
        m = None
    if m and not (from_cron and m.group(0).startswith("/etc/cron")):
        _add(tags, "cmd_persistence", _snip(text, m, 80))
    m = RX_EVASION.search(text)
    if m:
        _add(tags, "cmd_evasion", _snip(text, m, 80))
    m = RX_CRED.search(text)
    if m:
        _add(tags, "cmd_cred", _snip(text, m, 80))
    m = RX_MINER.search(text)
    if m:
        _add(tags, "cmd_miner", _snip(text, m, 80))
    m = RX_OBF.search(text)
    if m:
        _add(tags, "cmd_obfuscated", _snip(text, m, 100))
    m = RX_EXEC_TMP.search(text)
    if m:
        _add(tags, "cmd_exec_tmp", _snip(text, m, 80))
    if not generic:
        m = RX_DISCOVERY.search(text)
        if m:
            _add(tags, "cmd_discovery", text.strip()[:60])
    ev.tags = tuple(tags)


# ------------------------------------------------------------- network
SUSPICIOUS_PORTS = {4444: "Metasploit default", 4445: "Metasploit alt", 1337: "leet / RAT", 31337: "Back Orifice / elite",
                    5555: "RAT / ADB", 6666: "IRC botnet", 6667: "IRC botnet", 6668: "IRC botnet", 6669: "IRC botnet",
                    7777: "RAT", 9001: "Tor ORPort", 9030: "Tor DirPort", 9050: "Tor SOCKS", 9051: "Tor control",
                    12345: "NetBus", 54321: "Back Orifice 2000", 1234: "common reverse shell", 3333: "crypto-mining pool",
                    14444: "Monero pool", 14433: "Monero pool", 45560: "Monero pool", 2222: "alt SSH backdoor",
                    8888: "common C2 listener", 50050: "Cobalt Strike team server"}


def tag_flow(ev):
    if ev.dport in SUSPICIOUS_PORTS and ev.dst:
        ev.tags = tuple(list(ev.tags) + [("suspicious_port", f"{ev.dport} ({SUSPICIOUS_PORTS[ev.dport]})")])


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def tag_dns(ev):
    q = ev.query or ""
    if not q:
        return
    labels = q.split(".")
    longest = max((len(x) for x in labels), default=0)
    sub = ".".join(labels[:-2])
    if len(q) > 90 or longest > 45 or (len(sub) >= 24 and entropy(sub.replace(".", "")) > 3.9):
        ev.tags = tuple(list(ev.tags) + [("dns_suspicious", q[:120])])
