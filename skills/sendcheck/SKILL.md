---
name: sendcheck
description: Audit a sending domain's email authentication and deliverability setup — SPF (including the recursive 10-DNS-lookup limit, +all, multiple records), DKIM selectors and real RSA key length, DMARC policy/reports/alignment, MX and domain records — with a scored, prioritised fix list. Use when the user asks why cold email or marketing email lands in spam, wants SPF/DKIM/DMARC checked or fixed, is setting up a new outreach domain, or wants a deliverability check in CI. Local and free; no API key needed, offline fixture mode available.
---

# sendcheck

Run the local `sendcheck` CLI (this repo) and brief the user from its JSON.
Never eyeball DNS records and invent findings when the tool can cite them.

## Running it

From the repo root (no install or dependencies needed):

```bash
PYTHONPATH=src python3 -m sendcheck check example.com --json
# known DKIM selector(s):   --selector google --selector s1
# alignment vs bounce domain: --mail-from bounce.example.com
# offline / planned DNS:     --fixture dns.json      (see examples/)
# snapshot live DNS first:   --dump-fixture dns.json
# several outreach domains:  check a.com b.com c.com --json
```

- If the user knows their DKIM selector (the `s=` in a real message's
  DKIM-Signature header), pass `--selector`. Without it the tool probes
  common provider selectors; "not found" then means exactly that, not
  "no DKIM" — Amazon SES and others use random selectors. Say so.
- Ask for the Return-Path / bounce domain when a sending tool is involved
  (SendGrid, Mailgun, Instantly, Smartlead…): `--mail-from` is what catches
  SPF that passes but does not align with DMARC.
- If live DNS is blocked in your environment (exit 2, "could not reach DNS
  server"), do not guess records. Ask the user to run it locally, or build
  a `--fixture` JSON from records they paste and audit that.
- `--explain` exists (bring-your-own LLM key or local Ollama), but you are
  already an agent reading the JSON — you rarely need it. Never ask the
  user for an API key to run the audit; the core needs none.

## Briefing the user

- Lead with the score and category breakdown, then the fix list in the
  order given (worst first). Quote the `evidence` record for each finding.
- Give DNS changes concretely: record type, host/name, and value — built
  from the finding's `fix` and the records actually seen. Never invent a
  provider's include value or DKIM key; if it is not in the output or from
  the user, tell them where in their provider to get it.
- Sequence DMARC properly: `p=none` with `rua` first, watch reports, then
  quarantine, then reject. A cold-email-only domain with one known sender
  can move faster; a main company domain cannot.
- Be honest about scope: authentication is necessary, not sufficient. A
  100/100 domain can still land in spam on list quality, volume, or
  content — do not promise inbox placement.
- For CI or recurring checks, suggest `--fail-on high` or `--min-score 90`
  (exit 1 on regression, 2 if the audit could not run), optionally with a
  committed `--dump-fixture` snapshot to diff against.
