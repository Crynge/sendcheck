# Changelog

## 0.1.0 — 2026-12-11

First release.

- SPF checks (RFC 7208): missing/multiple records, recursive 10-lookup
  count with void-include and cycle detection, `+all` / `?all` / missing
  `all`, broad IP ranges, deprecated `ptr`, ignored `redirect=`, long records.
- DMARC checks (RFC 7489): missing/multiple, `p=none`, invalid policy, no
  `rua`, non-`mailto:` rua, external-report authorisation (§7.1), `pct`
  left partial or zero, `sp=none` subdomain exemption, strict-alignment notes.
- DKIM checks (RFC 6376): common-selector probing or named selectors, real
  RSA key length read from the modulus (1024-bit flagged, <1024 critical),
  revoked keys, testing mode, unparseable keys, Ed25519 recognised.
- MX / domain checks: missing MX, null MX, MX pointing at a CNAME or a dead
  host, no website at the root; optional `--mail-from` SPF alignment check.
- 100-point score with fixed category slices, prioritised fix list, text /
  Markdown / `--json` output, CI gates (`--fail-on`, `--min-score`) and
  documented exit codes.
- Injectable DNS: a stdlib-only live resolver (UDP, TCP on truncation, CNAME
  following), fully offline `--fixture` JSON mode, and `--dump-fixture` to
  snapshot live DNS.
- Optional bring-your-own-key `--explain` (OpenAI-compatible or local
  Ollama). The core needs no key, no account, and no network beyond DNS.
- Bundled Agent Skill at `skills/sendcheck/SKILL.md`.
