"""Output formats beyond the terminal: Prometheus textfile and static HTML.

No JavaScript anywhere. Every dynamic value is escaped.
"""
from __future__ import annotations

import html
import os
from pathlib import Path


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def prometheus(results: list[dict], now, path: Path) -> Path:
    """Write a Prometheus textfile. Gauges only, labels kept small."""
    lines = [
        "# HELP disk_scanner_score Health score per disk, 0-100.",
        "# TYPE disk_scanner_score gauge",
    ]
    for r in results:
        labels = f'disk="{_esc(r.get("disk"))}",name="{_esc(r.get("name"))}",' \
                 f'region="{_esc(r.get("region"))}"'
        lines.append(f"disk_scanner_score{{{labels}}} {r.get('score', 0)}")

    lines += ["# HELP disk_scanner_findings Findings by check and severity.",
              "# TYPE disk_scanner_findings gauge"]
    for r in results:
        counts: dict[tuple[str, str], int] = {}
        for f in r.get("findings", []):
            if f.get("severity") in (None, "ok"):
                continue
            key = (f.get("id") or "unknown", f.get("severity"))
            counts[key] = counts.get(key, 0) + 1
        for (check, sev), n in sorted(counts.items()):
            lines.append(
                f'disk_scanner_findings{{disk="{_esc(r.get("disk"))}",'
                f'check="{_esc(check)}",severity="{_esc(sev)}"}} {n}')

    lines += ["# HELP disk_scanner_active_bytes Bytes stored on the disk.",
              "# TYPE disk_scanner_active_bytes gauge"]
    for r in results:
        lines.append(
            f'disk_scanner_active_bytes{{disk="{_esc(r.get("disk"))}",'
            f'region="{_esc(r.get("region"))}"}} {r.get("activeDataBytes", 0)}')

    lines += ["# HELP disk_scanner_accepted Findings suppressed by acceptance.",
              "# TYPE disk_scanner_accepted gauge"]
    for r in results:
        lines.append(
            f'disk_scanner_accepted{{disk="{_esc(r.get("disk"))}"}} '
            f'{len(r.get("accepted") or [])}')

    _atomic_write(path, "\n".join(lines) + "\n")
    return path


def _esc(value) -> str:
    """Escape a Prometheus label value."""
    return str(value if value is not None else "").replace("\\", "\\\\") \
        .replace('"', '\\"').replace("\n", " ")


def markdown(results: list[dict], now) -> str:
    out = [f"# Disk Scanner report", "",
           f"Scanned: {now.strftime('%Y-%m-%d %H:%M:%S')} UTC", ""]
    for r in results:
        out.append(f"## {r.get('name')} — {r.get('score')}/100")
        out.append("")
        out.append(f"`{r.get('disk')}` · {r.get('region')}")
        out.append("")
        bad = [f for f in r.get("findings", []) if f.get("severity") != "ok"]
        if bad:
            out.append("| Severity | Finding | Detail |")
            out.append("| --- | --- | --- |")
            for f in bad:
                out.append(f"| {f.get('severity')} | {f.get('title')} | "
                           f"{f.get('detail')} |")
        else:
            out.append("All checks passed.")
        acc = r.get("accepted") or []
        if acc:
            out.append("")
            out.append("Accepted (excluded from score):")
            for a in acc:
                out.append(f"- {a.get('id')}: {a.get('reason')} until {a.get('until')}")
        out.append("")
    return "\n".join(out)


_CSS = """
:root { color-scheme: dark; }
body { background:#0d1117; color:#c9d1d9; font:16px/1.5 -apple-system,
  BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; margin:0;
  padding:40px 20px; }
.wrap { max-width:960px; margin:0 auto; }
h1 { font-size:26px; margin:0 0 4px; color:#ffb86c; }
.meta { color:#6e7681; font-size:13px; margin-bottom:28px; }
.disk { border:1px solid #21262d; border-radius:10px; padding:20px;
  margin-bottom:20px; background:#0f141b; }
.disk h2 { font-size:18px; margin:0 0 2px; }
.id { color:#6e7681; font-size:12px; margin-bottom:14px; }
.score { font-size:34px; font-weight:700; float:right; margin-top:-6px; }
.s-ok { color:#3fb950; } .s-warn { color:#d29922; } .s-bad { color:#f85149; }
table { width:100%; border-collapse:collapse; margin-top:8px; }
th { text-align:left; font-size:12px; text-transform:uppercase;
  color:#6e7681; border-bottom:1px solid #21262d; padding:6px 8px; }
td { padding:8px; border-bottom:1px solid #161b22; vertical-align:top;
  font-size:14px; }
.sev-critical { color:#f85149; font-weight:600; }
.sev-warning { color:#d29922; font-weight:600; }
.sev-info { color:#56b6c2; font-weight:600; }
.pass { color:#3fb950; font-size:13px; margin-top:10px; }
.accepted { margin-top:10px; font-size:13px; color:#6e7681; }
.accepted strong { color:#8b949e; font-weight:600; }
footer { color:#484f58; font-size:12px; margin-top:40px; text-align:center; }
"""


def html_page(results: list[dict], now) -> str:
    """A single static HTML file. Inline CSS, no JavaScript."""
    e = html.escape
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>Disk Scanner report</title>",
        f"<style>{_CSS}</style>",
        "</head><body><div class=\"wrap\">",
        "<h1>Disk Scanner</h1>",
        f'<div class="meta">Scanned {e(now.strftime("%Y-%m-%d %H:%M:%S"))} UTC'
        f" · {len(results)} disk(s)</div>",
    ]
    for r in results:
        score = r.get("score", 0)
        cls = "s-ok" if score >= 90 else "s-warn" if score >= 60 else "s-bad"
        parts.append('<div class="disk">')
        parts.append(f'<div class="score {cls}">{e(str(score))}<span '
                     f'style="font-size:14px;color:#6e7681">/100</span></div>')
        parts.append(f'<h2>{e(str(r.get("name")))}</h2>')
        parts.append(f'<div class="id">{e(str(r.get("disk")))} · '
                     f'{e(str(r.get("region")))}</div>')

        bad = [f for f in r.get("findings", []) if f.get("severity") != "ok"]
        if bad:
            parts.append("<table><tr><th>Severity</th><th>Finding</th>"
                         "<th>Detail</th></tr>")
            for f in bad:
                sev = str(f.get("severity"))
                parts.append(
                    f'<tr><td class="sev-{e(sev)}">{e(sev.upper())}</td>'
                    f"<td>{e(str(f.get('title')))}</td>"
                    f"<td>{e(str(f.get('detail')))}</td></tr>")
            parts.append("</table>")
        else:
            parts.append('<div class="pass">All checks passed.</div>')

        ok_count = sum(1 for f in r.get("findings", []) if f.get("severity") == "ok")
        parts.append(f'<div class="pass">{e(str(ok_count))} check(s) passed</div>')

        acc = r.get("accepted") or []
        if acc:
            parts.append('<div class="accepted"><strong>Accepted</strong> '
                         '(excluded from score)<ul>')
            for a in acc:
                parts.append(f"<li>{e(str(a.get('id')))}: "
                             f"{e(str(a.get('reason')))} until "
                             f"{e(str(a.get('until')))}</li>")
            parts.append("</ul></div>")
        parts.append("</div>")

    parts.append('<footer>Disk Scanner · built on Archil disks</footer>')
    parts.append("</div></body></html>")
    return "\n".join(parts)


def write_html(results: list[dict], now, path: Path) -> Path:
    _atomic_write(path, html_page(results, now))
    return path
