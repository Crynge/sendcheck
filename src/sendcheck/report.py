"""Text and Markdown rendering. JSON is ``Report.to_dict()`` directly."""

from __future__ import annotations

import textwrap

from .models import Report

_CATEGORY_LABELS = {"spf": "SPF", "dmarc": "DMARC", "dkim": "DKIM", "domain": "MX/domain"}


def _summary_line(report: Report) -> str:
    counts = report.counts()
    if not report.findings:
        return "Findings: none. Authentication is set up the way receivers want it."
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts[s]]
    return f"Findings: {len(report.findings)} ({', '.join(parts)}) — fix list is in priority order."


def render_text(report: Report) -> str:
    lines = [
        f"sendcheck — {report.domain}",
        "=" * (12 + len(report.domain)),
        f"Source: {report.source}",
        f"Score:  {report.score}/100 ({report.grade})   " + "  ".join(
            f"{_CATEGORY_LABELS[c]} {v['score']}/{v['max']}"
            for c, v in report.category_scores().items()),
        _summary_line(report),
        "",
    ]
    for i, finding in enumerate(report.sorted_findings, 1):
        lines.append(f"{i}. [{finding.severity.upper()}] {finding.id} — {finding.title}")
        lines.extend(textwrap.wrap(finding.detail, 88, initial_indent="   ",
                                   subsequent_indent="   "))
        if finding.evidence:
            lines.extend(textwrap.wrap(f"Seen: {finding.evidence}", 88,
                                       initial_indent="   ", subsequent_indent="         "))
        lines.extend(textwrap.wrap(f"Fix: {finding.fix}", 88, initial_indent="   ",
                                   subsequent_indent="        "))
        lines.append("")
    if report.passes:
        lines.append("Passing:")
        for message in report.passes:
            lines.extend(textwrap.wrap(message, 88, initial_indent="  ✓ ",
                                       subsequent_indent="    "))
        lines.append("")
    lines.append("DNS authentication is necessary, not sufficient: list quality, "
                 "volume, and content still decide the inbox.")
    return "\n".join(lines) + "\n"


def render_markdown(report: Report) -> str:
    lines = [
        f"# sendcheck — {report.domain}",
        "",
        f"**Score: {report.score}/100 ({report.grade})** · Source: {report.source} · "
        + " · ".join(f"{_CATEGORY_LABELS[c]} {v['score']}/{v['max']}"
                     for c, v in report.category_scores().items()),
        "",
        _summary_line(report),
        "",
    ]
    for i, finding in enumerate(report.sorted_findings, 1):
        lines += [
            f"## {i}. [{finding.severity.upper()}] {finding.title}",
            "",
            f"`{finding.id}` · -{finding.points} {_CATEGORY_LABELS[finding.category]} points",
            "",
            finding.detail,
            "",
        ]
        if finding.evidence:
            lines += [f"**Seen:** `{finding.evidence}`", ""]
        lines += [f"**Fix:** {finding.fix}", ""]
    if report.passes:
        lines += ["## Passing", ""] + [f"- ✓ {m}" for m in report.passes] + [""]
    lines.append("*DNS authentication is necessary, not sufficient: list quality, "
                 "volume, and content still decide the inbox.*")
    return "\n".join(lines) + "\n"
