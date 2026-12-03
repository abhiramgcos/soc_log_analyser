"""Report exports: self-contained printable HTML, Markdown and CSV.

Every value from the logs is attacker-controlled -> always escaped. The HTML
report contains no scripts and is served with a script-free CSP.
"""
from __future__ import annotations

import csv
import html
import io
import re
import time

# light-mode severity steps validated for the white page (see dataviz notes)
SEV_COLOR = {"critical": "#c81e3c", "high": "#df6c1d", "medium": "#ebb920", "low": "#2a6bd3",
             "info": "#8a93a3", "normal": "#cfd5de"}
SEV_INK = {"critical": "#fff", "high": "#fff", "medium": "#111", "low": "#fff", "info": "#fff", "normal": "#111"}
ORDER = ["critical", "high", "medium", "low", "normal"]


def esc(s):
    return html.escape("" if s is None else str(s), quote=True)


def t(ts, fmt="%Y-%m-%d %H:%M:%S"):
    return time.strftime(fmt, time.gmtime(ts)) if ts else "?"


def md_inline(s):
    s = esc(s)
    s = re.sub(r"`([^`]{1,300})`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]{1,300})\*\*", r"<strong>\1</strong>", s)
    return s


def md_to_html(md):
    out, mode = [], None
    for raw in (md or "").splitlines():
        s = raw.rstrip()
        m_h = re.match(r"^(#{1,4})\s+(.*)$", s)
        m_ul = re.match(r"^\s*[-*•]\s+(.*)$", s)
        m_ol = re.match(r"^\s*\d+[.)]\s+(.*)$", s)
        want = "ul" if m_ul else ("ol" if m_ol else None)
        if mode and mode != want:
            out.append(f"</{mode}>")
            mode = None
        if m_h:
            lvl = min(4, len(m_h.group(1)) + 1)
            out.append(f"<h{lvl}>{md_inline(m_h.group(2))}</h{lvl}>")
        elif want:
            if not mode:
                out.append(f"<{want}>")
                mode = want
            out.append(f"<li>{md_inline((m_ul or m_ol).group(1))}</li>")
        elif s.strip():
            out.append(f"<p>{md_inline(s)}</p>")
    if mode:
        out.append(f"</{mode}>")
    return "\n".join(out)


def chip(sev, label=None):
    sev = sev or "info"
    return (f'<span class="chip"><i style="background:{SEV_COLOR.get(sev, "#999")}"></i>'
            f'{esc((label or sev).upper())}</span>')


def timeline_svg(r, width=1000, height=190):
    tl = r.get("timeline")
    if not tl:
        return "<p class='muted'>No timestamps - timeline unavailable.</p>"
    n, step, start = tl["n"], tl["step"], tl["start"]
    s = tl["series"]
    totals = [sum(s[k][i] for k in ORDER) for i in range(n)]
    ymax = max(totals) or 1
    left, bottom, top = 44, 26, 8
    pw, ph = width - left - 8, height - bottom - top
    slot = pw / n
    bw = max(1.0, min(24.0, slot - 2))
    parts = [f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="Events over time by severity">']
    for k in range(5):
        y = top + ph - ph * k / 4
        val = round(ymax * k / 4)
        parts.append(f'<line x1="{left}" x2="{width - 8}" y1="{y:.1f}" y2="{y:.1f}" stroke="#e6e8ec" stroke-width="1"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 3:.1f}" text-anchor="end" class="ax">{val}</text>')
    for i in range(n):
        x = left + i * slot + (slot - bw) / 2
        y = top + ph
        for k in ["critical", "high", "medium", "low", "normal"]:      # critical sits on the baseline
            v = s[k][i]
            if not v:
                continue
            h = max(1.5, ph * v / ymax)
            y -= h
            parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(0.5, h - 1):.1f}" fill="{SEV_COLOR[k]}"/>')
    ticks = 6
    for k in range(ticks + 1):
        i = int((n - 1) * k / ticks) if n > 1 else 0
        x = left + i * slot + slot / 2
        parts.append(f'<text x="{x:.1f}" y="{height - 8}" text-anchor="middle" class="ax">{t(start + i * step, "%H:%M:%S" if step < 3600 else "%b %d %H:%M")}</text>')
    parts.append("</svg>")
    return "".join(parts)


def swimlane_svg(r, width=1000):
    tl = r.get("timeline")
    dets = [d for d in r["detections"] if d.get("bins")]
    if not tl or not dets:
        return ""
    n, step, start = tl["n"], tl["step"], tl["start"]
    row = 22
    left = 300
    height = row * len(dets) + 28
    pw = width - left - 10
    slot = pw / n
    parts = [f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="Attack timeline by detection">']
    for j, d in enumerate(dets):
        y = 10 + j * row + row / 2
        parts.append(f'<text x="{left - 10}" y="{y + 4:.1f}" text-anchor="end" class="lbl">{esc(d["id"] + "  " + d["name"][:44])}</text>')
        parts.append(f'<line x1="{left}" x2="{width - 10}" y1="{y:.1f}" y2="{y:.1f}" stroke="#eef0f3"/>')
        col = SEV_COLOR.get(d["severity"], "#999")
        bins = d["bins"]
        if bins:
            x0 = left + bins[0][0] * slot + slot / 2
            x1 = left + bins[-1][0] * slot + slot / 2
            parts.append(f'<line x1="{x0:.1f}" x2="{x1:.1f}" y1="{y:.1f}" y2="{y:.1f}" stroke="{col}" stroke-opacity=".35" stroke-width="6" stroke-linecap="round"/>')
        mx = max(c for _, c in bins) or 1
        for b, c in bins:
            x = left + b * slot + slot / 2
            rad = 4 + 3 * (c / mx)
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{rad:.1f}" fill="{col}" stroke="#fff" stroke-width="2"/>')
    for k in range(7):
        i = int((n - 1) * k / 6) if n > 1 else 0
        x = left + i * slot + slot / 2
        parts.append(f'<text x="{x:.1f}" y="{height - 6}" text-anchor="middle" class="ax">{t(start + i * step, "%H:%M:%S" if step < 3600 else "%b %d %H:%M")}</text>')
    parts.append("</svg>")
    return "".join(parts)


CSS = """
*{box-sizing:border-box}body{font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#14171c;margin:0;background:#f4f5f7}
.page{max-width:1080px;margin:0 auto;background:#fff;padding:40px 48px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #e3e6ea}
h3{font-size:15px;margin:18px 0 6px}h4{font-size:14px;margin:14px 0 4px}
.muted{color:#5b6472}.small{font-size:12px}code,.mono{font-family:ui-monospace,"JetBrains Mono",Consolas,monospace;font-size:12.5px}
code{background:#f1f3f6;padding:1px 5px;border-radius:4px;word-break:break-all}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;border-bottom:3px solid #14171c;padding-bottom:16px}
.brand{font-weight:700;letter-spacing:.06em;font-size:12px;color:#5b6472;text-transform:uppercase}
.risk{display:flex;gap:22px;align-items:center;margin:22px 0 8px;padding:18px 20px;border:1px solid #e3e6ea;border-radius:12px}
.score{font-size:54px;font-weight:700;line-height:1}.score small{font-size:18px;color:#5b6472;font-weight:500}
.chip{display:inline-flex;align-items:center;gap:6px;border:1px solid #d9dde3;border-radius:999px;padding:1px 9px 1px 7px;font-size:11px;font-weight:700;letter-spacing:.04em;white-space:nowrap}
.chip i{width:9px;height:9px;border-radius:50%;display:inline-block}
table{width:100%;border-collapse:collapse;margin:8px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eceef1;vertical-align:top}
th{font-size:12px;color:#5b6472;font-weight:600}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.kpi{border:1px solid #e3e6ea;border-radius:10px;padding:10px 12px}
.kpi b{display:block;font-size:22px}.kpi span{font-size:12px;color:#5b6472}
.chain{display:flex;gap:4px;flex-wrap:wrap}.stage{flex:1 1 80px;border:1px solid #e3e6ea;border-radius:8px;padding:6px 8px;font-size:11.5px;min-width:82px;border-top-width:4px}
.stage.off{color:#9aa2ae}.det{border:1px solid #e3e6ea;border-radius:10px;padding:12px 14px;margin:10px 0;page-break-inside:avoid}
.det .h{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.det .h b{font-size:15px}
.ev{font-family:ui-monospace,Consolas,monospace;font-size:11px;background:#f6f7f9;border-radius:6px;padding:6px 8px;white-space:pre-wrap;word-break:break-all;margin:6px 0 0;max-height:none}
.story li{margin:6px 0}.legend{display:flex;gap:14px;font-size:12px;color:#5b6472;margin:4px 0}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.chart{width:100%;height:auto}.ax{font-size:10px;fill:#6b7380}.lbl{font-size:11px;fill:#14171c}
.ai{background:#f7f6ff;border:1px solid #e2defd;border-radius:10px;padding:4px 16px 10px}
.rec{display:grid;grid-template-columns:34px 1fr;gap:10px;padding:8px 0;border-bottom:1px solid #eceef1}.p{font-weight:700;color:#fff;background:#14171c;border-radius:6px;text-align:center;height:24px;line-height:24px;font-size:12px}
.foot{margin-top:36px;color:#5b6472;font-size:11.5px;border-top:1px solid #e3e6ea;padding-top:10px}
@media print{body{background:#fff}.page{padding:0;max-width:none}.noprint{display:none}h2{page-break-after:avoid}}
"""


def render_html(r):
    meta = r.get("meta", {})
    st = r["stats"]
    risk = r["risk"]
    ai = r.get("ai") or {}
    o = []
    o.append(f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Incident report - {esc(meta.get('name'))}</title><style>{CSS}</style></head><body><div class='page'>")
    o.append(f"<div class='top'><div><div class='brand'>VulnScan IP &middot; Incident report</div><h1>{esc(meta.get('name') or 'Log analysis')}</h1>"
             f"<div class='muted small'>Scan {esc(meta.get('scan_id'))} &middot; generated {esc(t(time.time()))} UTC &middot; analysed {esc(t(meta.get('created')))} UTC</div></div>"
             f"<div class='small muted' style='text-align:right'>Engine: {esc(meta.get('engine', 'VulnScan IP'))}<br>AI analyst: {esc((ai or {}).get('model') or meta.get('ai_model') or 'n/a')} ({'Groq cloud' if 'groq' in str(((ai or {}).get('stats') or {}).get('engine', '')).lower() else 'local, Raspberry Pi 5'})</div></div>")
    o.append(f"<div class='risk'><div class='score'>{risk['score']}<small>/100</small></div><div>{chip(risk['level'])}"
             f"<div style='font-size:18px;font-weight:650;margin-top:6px'>{esc(risk['verdict'])}</div>"
             f"<div class='muted'>{esc(r.get('headline'))}</div></div></div>")
    sc = r["severity_counts"]
    o.append("<div class='grid'>")
    span = f"{t(st.get('time_start'), '%b %d %H:%M:%S')} &ndash; {t(st.get('time_end'), '%H:%M:%S')} UTC" if st.get("time_start") else "n/a"
    for label, val in (("Detections", len(r["detections"])), ("Critical / high", f"{sc.get('critical', 0)} / {sc.get('high', 0)}"),
                       ("Malicious IPs", sum(1 for i in r["ips"] if i["verdict"].startswith("Malicious"))),
                       ("Lines analysed", f"{st.get('lines', 0):,}")):
        o.append(f"<div class='kpi'><b>{esc(val)}</b><span>{esc(label)}</span></div>")
    o.append(f"</div><p class='muted small'>Time window: {span} &middot; Sources: {esc(', '.join(f'{k} ({v})' for k, v in list(st.get('formats_named', {}).items())[:8]))}</p>")

    o.append("<h2>Incident summary</h2>")
    if ai.get("summary"):
        o.append(f"<div class='ai'>{md_to_html(ai['summary'])}<p class='muted small'>Written by the local AI model "
                 f"<b>{esc(ai.get('model'))}</b> from the detections below - verify before acting.</p></div>")
    else:
        o.append(f"<p>{esc(r.get('headline'))}</p>")
    if r["story"]:
        o.append("<h3>What happened (chronological)</h3><ol class='story'>")
        for s in r["story"]:
            o.append(f"<li><b>{esc(t(s['ts'], '%H:%M:%S'))}</b> {chip(s['severity'])} <b>{esc(s['stage_label'])}</b> &mdash; {esc(s['text'])}</li>")
        o.append("</ol>")

    o.append("<h2>Kill chain</h2><div class='chain'>")
    for c in r["kill_chain"]:
        col = SEV_COLOR.get(c["severity"], "#e3e6ea") if c["observed"] else "#e3e6ea"
        o.append(f"<div class='stage{'' if c['observed'] else ' off'}' style='border-top-color:{col}'><b>{esc(c['label'])}</b><br>"
                 f"{esc(c['severity'].upper() + ' · ' + ', '.join(c['detections'])) if c['observed'] else 'not observed'}</div>")
    o.append("</div>")

    o.append("<h2>Timeline</h2><div class='legend'>" + "".join(
        f"<span><i style='background:{SEV_COLOR[k]}'></i>{k.capitalize()}</span>" for k in ORDER) + "</div>")
    o.append(timeline_svg(r))
    tl = r.get("timeline")
    if tl:
        tot = {k: sum(v) for k, v in tl["series"].items()}
        o.append("<table class='small'><tr>" + "".join(f"<th class='num'>{k.capitalize()}</th>" for k in ORDER) + "<th class='num'>Bucket</th></tr><tr>"
                 + "".join(f"<td class='num'>{tot.get(k, 0):,}</td>" for k in ORDER) + f"<td class='num'>{tl['step']} s</td></tr></table>")
    o.append("<h3>Attack timeline by detection</h3>" + swimlane_svg(r))

    o.append("<h2>Recommended actions</h2>")
    for rec in r["recommendations"]:
        cmd = f"<div><code>{esc(rec['command'])}</code></div>" if rec.get("command") else ""
        o.append(f"<div class='rec'><div class='p'>P{rec['priority']}</div><div><b>{esc(rec['title'])}</b>"
                 f"<div class='muted'>{esc(rec['detail'])}</div>{cmd}</div></div>")

    o.append("<h2>Detections</h2>")
    for d in sorted(r["detections"], key=lambda d: (["critical", "high", "medium", "low", "info"].index(d["severity"]), d["first_seen"] or 0)):
        mitre = ", ".join(f"{m['id']} {m['name']}" for m in d["mitre"])
        o.append(f"<div class='det'><div class='h'>{chip(d['severity'])}<b>{esc(d['id'])} &middot; {esc(d['name'])}</b>"
                 f"<span class='muted small'>{esc(d['stage_label'])} &middot; confidence {esc(d['confidence'])} &middot; "
                 f"{esc(t(d['first_seen'], '%H:%M:%S'))}&ndash;{esc(t(d['last_seen'], '%H:%M:%S'))} &middot; {d['count']} events</span></div>"
                 f"<p>{esc(d['summary'])}</p>")
        o.append(f"<div class='small muted'>Attacker: <span class='mono'>{esc(', '.join(d['attackers']) or '-')}</span> &middot; "
                 f"Target: <span class='mono'>{esc(', '.join(d['victims']) or '-')}</span>"
                 + (f" &middot; Users: <span class='mono'>{esc(', '.join(d['users'][:8]))}</span>" if d["users"] else "")
                 + (f"<br>MITRE ATT&amp;CK: {esc(mitre)}" if mitre else "") + "</div>")
        ev = d["evidence"][:6]
        if ev:
            o.append("<div class='ev'>" + "\n".join(esc(f"{e.get('file', '')}:{e.get('line')}  {e.get('raw', '')}") for e in ev)
                     + (f"\n... {d['evidence_total'] - len(ev)} more" if d["evidence_total"] > len(ev) else "") + "</div>")
        o.append("</div>")

    o.append("<h2>IP intelligence</h2><table><tr><th>IP</th><th>Verdict</th><th class='num'>Risk</th><th>Role</th><th class='num'>Events</th><th>Attacks / notes</th></tr>")
    for i in r["ips"][:60]:
        o.append(f"<tr><td class='mono'>{esc(i['ip'])}{('<br><span class=muted>' + esc(i['hostname']) + '</span>') if i.get('hostname') else ''}"
                 f"<br><span class='muted small'>{esc(i['class_label'])}</span></td><td>{chip(i['level'], i['verdict'])}</td>"
                 f"<td class='num'>{i['score']}</td><td>{esc(', '.join(i['roles']) or '-')}</td><td class='num'>{i['events']:,}</td>"
                 f"<td class='small'>{esc('; '.join(i['attacks'] or i['attacked_by']) or '-')}</td></tr>")
    o.append("</table>")

    io_ = r["iocs"]
    o.append("<h2>Indicators of compromise</h2><table>")
    for label, vals in (("IP addresses", [f"{x['value']} ({x['context']})" for x in io_["ips"]]), ("URLs", io_["urls"]),
                        ("Domains", io_["domains"]), ("Files", io_["files"]), ("Accounts", io_["users"]),
                        ("Attack tools", io_["tools"]), ("IDS signatures", io_["signatures"])):
        if vals:
            o.append(f"<tr><th style='width:150px'>{esc(label)}</th><td class='mono'>{'<br>'.join(esc(v) for v in vals)}</td></tr>")
    o.append("</table>")

    o.append("<h2>Appendix: inputs</h2><table><tr><th>File</th><th class='num'>Lines</th><th>Formats detected</th></tr>")
    for f in r.get("files", []):
        o.append(f"<tr><td class='mono'>{esc(f['name'])}</td><td class='num'>{f.get('lines', 0):,}</td>"
                 f"<td class='small'>{esc(', '.join(f'{k}: {v}' for k, v in f.get('formats_named', {}).items()))}</td></tr>")
    o.append("</table>")
    for w in r.get("warnings", []):
        o.append(f"<p class='small muted'>&#9888; {esc(w)}</p>")
    o.append("<div class='foot'>Generated by VulnScan IP on a Raspberry Pi 5. Detections come from deterministic rules "
             "(MITRE ATT&amp;CK mapped); the executive summary, if present, was written by a small local language model and "
             "may contain mistakes. Times are UTC. Log content is reproduced verbatim as evidence and may contain attack payloads.</div>")
    o.append("</div></body></html>")
    return "".join(o)


def render_md(r):
    meta, risk, st = r.get("meta", {}), r["risk"], r["stats"]
    ai = r.get("ai") or {}
    L = [f"# Incident report - {meta.get('name')}", "",
         f"*VulnScan IP - scan `{meta.get('scan_id')}` - analysed {t(meta.get('created'))} UTC - AI: {ai.get('model') or meta.get('ai_model')}*", "",
         f"**Risk: {risk['score']}/100 ({risk['level'].upper()}) - {risk['verdict']}**", "", f"> {r.get('headline')}", ""]
    if ai.get("summary"):
        L += ["## AI executive summary", "", ai["summary"], ""]
    L += ["## What happened", ""]
    for s in r["story"]:
        L.append(f"1. **{t(s['ts'], '%H:%M:%S')}** [{s['severity'].upper()}] *{s['stage_label']}* - {s['text']}")
    L += ["", "## Recommended actions", ""]
    for rec in r["recommendations"]:
        L.append(f"- **P{rec['priority']} {rec['title']}** - {rec['detail']}" + (f"  \n  `{rec['command']}`" if rec.get("command") else ""))
    L += ["", "## Detections", "", "| ID | Severity | Detection | Stage | Attacker | Target | First seen | Events |", "|---|---|---|---|---|---|---|---|"]
    for d in r["detections"]:
        L.append(f"| {d['id']} | {d['severity']} | {d['name'].replace('|', '/')} | {d['stage_label']} | {', '.join(d['attackers'])} | "
                 f"{', '.join(d['victims'])} | {t(d['first_seen'], '%H:%M:%S')} | {d['count']} |")
    L += ["", "## IP intelligence", "", "| IP | Verdict | Risk | Roles | Events |", "|---|---|---|---|---|"]
    for i in r["ips"][:60]:
        L.append(f"| {i['ip']} | {i['verdict']} | {i['score']} | {', '.join(i['roles'])} | {i['events']} |")
    io_ = r["iocs"]
    L += ["", "## IOCs", ""]
    for label, vals in (("IPs", [x["value"] for x in io_["ips"]]), ("URLs", io_["urls"]), ("Files", io_["files"]),
                        ("Accounts", io_["users"]), ("Tools", io_["tools"]), ("Signatures", io_["signatures"])):
        if vals:
            L.append(f"- **{label}:** " + ", ".join(f"`{v}`" for v in vals))
    L += ["", f"_Lines analysed: {st.get('lines', 0):,}. Generated {t(time.time())} UTC._", ""]
    return "\n".join(L)


def render_iocs_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "context"])
    for x in r["iocs"]["ips"]:
        w.writerow(["ip", x["value"], x["context"]])
    for k, label in (("urls", "url"), ("domains", "domain"), ("files", "file"), ("users", "account"), ("tools", "tool"),
                     ("signatures", "ids_signature")):
        for v in r["iocs"][k]:
            w.writerow([label, v, ""])
    return _csv_safe(buf.getvalue())


def render_ips_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "hostname", "class", "verdict", "level", "score", "roles", "events", "first_seen_utc", "last_seen_utc",
                "attacks", "users", "ports", "action"])
    for i in r["ips"]:
        w.writerow([i["ip"], i.get("hostname") or "", i["class_label"], i["verdict"], i["level"], i["score"], ";".join(i["roles"]),
                    i["events"], t(i["first_seen"]), t(i["last_seen"]), "; ".join(i["attacks"]), ";".join(i["users"]),
                    ";".join(str(p) for p in i["ports"]), i.get("action") or ""])
    return _csv_safe(buf.getvalue())


def _csv_safe(text):
    """Neutralize spreadsheet formula injection (cells starting with = + - @)."""
    out = []
    for line in text.splitlines(True):
        out.append(re.sub(r'(^|,)("?)([=+\-@])', r"\1\2'\3", line))
    return "".join(out)
