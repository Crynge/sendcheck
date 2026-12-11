"""Command line: ``sendcheck check DOMAIN [DOMAIN ...] [options]``.

Exit codes, for CI:

- ``0`` — audit ran; no gate tripped (or no gate was set)
- ``1`` — a gate tripped: a finding at or above ``--fail-on``, or a score
  below ``--min-score``
- ``2`` — the audit could not run (bad domain, unreadable fixture, DNS
  unreachable, bad flags)

The optional ``--explain`` AI summary never changes the exit code: with no
key it is skipped with one line, and if the endpoint fails the audit still
stands on its own.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import audit, valid_domain
from .llm import LLMConfig, LLMError, explain
from .models import SEVERITIES, SEVERITY_ORDER
from .report import render_markdown, render_text
from .resolver import FixtureResolver, LiveResolver, RecordingResolver, ResolverError, normalise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sendcheck",
        description="Cold email / email deliverability audit CLI: SPF, DKIM, DMARC, "
                    "MX and domain setup checks with a prioritised fix list. "
                    "Free, local, no API key, no account.",
    )
    parser.add_argument("--version", action="version", version=f"sendcheck {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="audit one or more sending domains")
    check.add_argument("domains", nargs="+", metavar="DOMAIN",
                       help="sending domain(s), e.g. example.com")
    check.add_argument("--selector", action="append", default=[], metavar="NAME",
                       help="DKIM selector to check (repeatable). Default: probe the "
                            "common provider selectors (google, selector1, k1, s1, ...)")
    check.add_argument("--mail-from", metavar="DOMAIN",
                       help="envelope sender / Return-Path domain, to check SPF "
                            "alignment with the From domain (single-domain runs)")
    check.add_argument("--fixture", metavar="FILE",
                       help="read DNS records from a JSON fixture instead of live DNS "
                            "(fully offline; see examples/)")
    check.add_argument("--dump-fixture", metavar="FILE",
                       help="snapshot every DNS answer this run saw into a fixture "
                            "file you can re-audit offline or commit to CI")
    check.add_argument("--dns-server", default="1.1.1.1", metavar="IP",
                       help="recursive resolver for live lookups (default 1.1.1.1)")
    check.add_argument("--timeout", type=float, default=5.0, metavar="SECONDS",
                       help="per-query DNS timeout (default 5)")
    check.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    check.add_argument("--json", action="store_true", help="shortcut for --format json")
    check.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    check.add_argument("--fail-on", choices=SEVERITIES, metavar="SEVERITY",
                       help="exit 1 if any finding is at or above this severity "
                            "(critical|high|medium|low)")
    check.add_argument("--min-score", type=int, metavar="N",
                       help="exit 1 if any domain scores below N (0-100)")
    check.add_argument("--explain", action="store_true",
                       help="add a plain-English, client-ready summary using YOUR OWN "
                            "LLM key (SENDCHECK_LLM_API_KEY) or a local model. "
                            "Optional; the audit is complete without it")
    check.add_argument("--llm", choices=("openai-compatible", "ollama"), default=None,
                       help="LLM backend for --explain: an OpenAI-compatible endpoint "
                            "(default) or local Ollama at http://localhost:11434/v1")
    return parser


def _gate_tripped(reports, fail_on: str | None, min_score: int | None) -> bool:
    for report in reports:
        if min_score is not None and report.score < min_score:
            return True
        if fail_on and any(SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[fail_on]
                           for f in report.findings):
            return True
    return False


def main(argv: list[str] | None = None, *, llm_transport=None, environ=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "check":  # pragma: no cover - argparse enforces this
        return 2

    domains = [normalise(d) for d in args.domains]
    for domain in domains:
        if not valid_domain(domain):
            print(f"sendcheck: {domain!r} does not look like a domain "
                  "(expected something like example.com, no scheme or path)",
                  file=sys.stderr)
            return 2
    if args.mail_from and len(domains) > 1:
        print("sendcheck: --mail-from applies to a single domain; "
              "run one domain at a time for alignment checks", file=sys.stderr)
        return 2
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        print("sendcheck: --min-score must be between 0 and 100", file=sys.stderr)
        return 2

    try:
        resolver = (FixtureResolver.from_file(args.fixture) if args.fixture
                    else LiveResolver(server=args.dns_server, timeout=args.timeout))
        if args.dump_fixture:
            resolver = RecordingResolver(resolver)
        reports = [audit(d, resolver, selectors=args.selector or None,
                         mail_from=args.mail_from) for d in domains]
    except ResolverError as exc:
        print(f"sendcheck: {exc}", file=sys.stderr)
        return 2

    if args.dump_fixture:
        Path(args.dump_fixture).write_text(
            json.dumps(resolver.to_fixture(), indent=2) + "\n", encoding="utf-8")

    # Optional BYOK explanation. Never blocks, never changes the exit code.
    explanation, ai_note = None, None
    if args.explain:
        config = LLMConfig.from_env(provider=args.llm, environ=environ)
        if not config.available:
            ai_note = config.skip_reason
        else:
            try:
                kwargs = {"transport": llm_transport} if llm_transport else {}
                explanation = explain([r.to_dict() for r in reports], config, **kwargs)
            except LLMError as exc:
                ai_note = f"AI summary unavailable ({exc}). The audit above is complete without it."

    output_format = "json" if args.json else args.format
    if output_format == "json":
        payload = (reports[0].to_dict() if len(reports) == 1
                   else {"results": [r.to_dict() for r in reports]})
        if args.explain:
            payload["ai_explanation"] = explanation
            if ai_note:
                payload["ai_note"] = ai_note
        text = json.dumps(payload, indent=2) + "\n"
    else:
        render = render_markdown if output_format == "markdown" else render_text
        text = "\n".join(render(r) for r in reports)
        if explanation:
            heading = "\n## Client-ready summary (AI, your key)\n\n" if output_format == "markdown" \
                else "\nClient-ready summary (AI, your key)\n----------------------------------\n"
            text += heading + explanation + "\n"
        elif ai_note:
            text += f"\n{ai_note}\n"

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if _gate_tripped(reports, args.fail_on, args.min_score) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
