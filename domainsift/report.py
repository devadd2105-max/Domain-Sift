"""Reports for a DNS log scan: text, Markdown, JSON or HTML."""
import html
import json
from collections import Counter
from datetime import datetime, timezone

from . import model as M
from . import psl

ORDER = {"likely infected": 0, "suspicious": 1, "watch": 2, "quiet": 3}
NEXT = {"likely infected": "Isolate the machine and check it for malware (MITRE ATT&CK T1568.002, Domain Generation Algorithms). "
                           "A name that resolved and looks like the failed ones is probably the control server.",
        "suspicious": "The log has no answer codes, so check whether these names existed before acting.",
        "watch": "Probably normal (CDNs and trackers use random-looking names). Look again if the count grows."}


def _when(ts):
    """UTC in ISO 8601, or '' when the log gave no usable time."""
    try:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds") if ts > 0 else ""
    except (ValueError, OverflowError, OSError):
        return ""


def as_dict(res, top=15):
    m = M.default()
    clients = sorted(res.clients.values(), key=lambda c: (ORDER[c.verdict], -len(c.flagged)))
    out = {"file": res.path, "lookups": res.records, "skipped_no_suffix": res.skipped, "machines": len(res.clients),
           "threshold": res.threshold, "alerts": [], "watch": []}
    for c in clients:
        if c.verdict == "quiet":
            continue
        names = sorted(c.flagged.items(), key=lambda kv: (kv[0] not in c.nx_flagged, -kv[1]))
        endings = Counter(psl.split(n)[2] for n in c.nx_flagged)
        main_end = endings.most_common(1)[0][0] if endings else None
        same = sorted(n for n in c.answered_flagged if psl.split(n)[2] == main_end)
        item = {"machine": c.address, "verdict": c.verdict, "reason": c.reason, "next_step": NEXT[c.verdict],
                "first_seen": _when(c.flag_first), "last_seen": _when(c.flag_last),
                "lookups": c.lookups, "distinct_names": len(c.names), "flagged": len(c.flagged),
                "did_not_exist": len(c.nx_flagged), "resolved": sorted(c.answered_flagged)[:10],
                "resolved_like_failed": same[:10],
                "examples": [{"name": n, "score": round(p, 3),
                              "why": M.reasons(m, psl.split(n)[1])} for n, p in names[:top]]}
        (out["alerts"] if c.verdict in ("likely infected", "suspicious") else out["watch"]).append(item)
    return out


def text(res):
    d = as_dict(res, top=8)
    lines = [f"Domain-Sift: {d['file']}", f"  {d['lookups']:,} lookups from {d['machines']} machines; "
             f"{d['skipped_no_suffix']:,} single-word or local names skipped", ""]
    if not d["alerts"]:
        lines.append("  No machine crossed the bar.")
    for a in d["alerts"]:
        lines += [f"  [{a['verdict'].upper()}] {a['machine']}: {a['reason']}", f"    Next: {a['next_step']}"]
        if a["resolved_like_failed"]:
            lines.append(f"    Resolved, and looks like the failed names: {', '.join(a['resolved_like_failed'][:5])}")
        for e in a["examples"]:
            lines.append(f"    {e['score']:.2f}  {e['name']}  ({', '.join(e['why'])})")
        lines.append("")
    if d["watch"]:
        lines.append("  Watch list (below the bar):")
        for w in d["watch"][:10]:
            lines.append(f"    {w['machine']}: {w['reason']}")
        if len(d["watch"]) > 10:
            lines.append(f"    ...and {len(d['watch']) - 10} more")
    return "\n".join(lines) + "\n"


def markdown(res):
    d = as_dict(res, top=10)
    out = ["# Domain-Sift report", "", f"{d['lookups']:,} lookups from {d['machines']} machines.", ""]
    if not d["alerts"]:
        out.append("No machine crossed the bar.")
    for a in d["alerts"]:
        like = f"Resolved, and looks like the failed names: `{'`, `'.join(a['resolved_like_failed'][:5])}`" if a["resolved_like_failed"] else ""
        out += [f"## {a['machine']}: {a['verdict']}", "", a["reason"] + ".", "", f"**Next:** {a['next_step']}", "", like, "",
                "| Score | Name | Why |", "|---|---|---|"]
        out += [f"| {e['score']:.2f} | `{e['name']}` | {', '.join(e['why'])} |" for e in a["examples"]]
        out.append("")
    if d["watch"]:
        out += ["## Watch list", ""] + [f"- {w['machine']}: {w['reason']}" for w in d["watch"][:20]]
    return "\n".join(out) + "\n"


def as_json(res):
    return json.dumps(as_dict(res), indent=2) + "\n"


CSS = """:root{--bg:#060b1f;--bg2:#0b1330;--line:#27387a;--blue2:#8aa0ff;--y:#fdc500;--tx:#e8edff;--mu:#b6c2ef;--red:#ff6b6b}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 Manrope,system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 20px}
.term{background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:0 0 22px}
h1{font:700 26px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--y);margin:0 0 6px}
h2{font:600 17px ui-monospace,Menlo,monospace;color:var(--blue2);margin:26px 0 10px}h2:before{content:"$ ";color:var(--y)}
.mu{color:var(--mu)}code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.bad{color:var(--red);font-weight:700}.warn{color:var(--y)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--mu);font-weight:600}"""


def html_report(res):
    d = as_dict(res, top=12)
    e = html.escape
    parts = []
    for a in d["alerts"]:
        rows = "".join(f"<tr><td>{x['score']:.2f}</td><td class='mono'>{e(x['name'])}</td><td class='mu'>{e(', '.join(x['why']))}</td></tr>" for x in a["examples"])
        res_line = (f"<div class='mu'>Resolved, and looks like the failed names: <span class='mono'>{e(', '.join(a['resolved_like_failed'][:5]))}</span></div>"
                    if a["resolved_like_failed"] else "")
        parts.append(f"<div class='term'><div class='bad mono'>{e(a['verdict'])} &middot; {e(a['machine'])}</div><div>{e(a['reason'])}.</div>"
                     f"<div class='mu'>{e(a['next_step'])}</div>{res_line}<table><tr><th>Score</th><th>Name</th><th>Why</th></tr>{rows}</table></div>")
    watch = "".join(f"<tr><td class='mono'>{e(w['machine'])}</td><td>{e(w['reason'])}</td></tr>" for w in d["watch"][:30])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Domain-Sift report: findings and next steps."><link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EDO%3C%2Ftext%3E%3C%2Fsvg%3E"><title>Domain-Sift report</title><style>{CSS}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style></head><body><main>
<div class="term"><h1>domain-sift report</h1><div class="mu mono">{e(d['file'])}</div>
<div class="mu">{d['lookups']:,} lookups from {d['machines']} machines; {d['skipped_no_suffix']:,} single-word or local names skipped</div></div>
<h2>alerts</h2>{''.join(parts) or '<p class="mu">No machine crossed the bar.</p>'}
{'<h2>watch list</h2><table><tr><th>Machine</th><th>Why it is listed</th></tr>' + watch + '</table>' if watch else ''}
<p class="mu">Made by Domain-Sift. Findings are leads to check, not proof.</p></main></body></html>"""
