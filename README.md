# sendcheck — SPF DKIM DMARC checker & cold email deliverability audit CLI

**Audit a sending domain's email authentication — SPF, DKIM, DMARC, MX, alignment — and get a scored, prioritised fix list with the actual records cited. Free, local, no API key, no account, no "enter your email to see results".**

Every finding shows the DNS record it saw, explains why receivers care (with the RFC section where there is one), and says exactly what to change. It counts SPF lookups recursively the way receivers do, reads the real RSA key length out of your DKIM record, checks whether your external DMARC reports are actually authorised, and tells you when DNS alone cannot prove something instead of guessing.

Built by a performance marketer who kept finding the same thing in client accounts: eleven SPF includes ending in `+all`, DMARC parked at `p=none` since 2023, and a cold-email domain with no website — discovered *after* the campaign went to spam.

**Who it's for:** cold email / outbound teams setting up or rescuing sending domains, marketers who inherited a domain's DNS, agencies auditing client domains before a launch, and anyone who wants a deliverability check in CI so a DNS edit can't silently break authentication.

## Quick start

Requires Python 3.11+. No dependencies. Install from a clone (it is not on PyPI):

```bash
git clone https://github.com/Crynge/sendcheck.git
cd sendcheck
pip install -e .          # or skip this and use: PYTHONPATH=src python3 -m sendcheck ...
```

Try it offline first, on the synthetic broken domain in `examples/` — no network, no key:

```bash
sendcheck check acme-outreach.example --fixture examples/broken-domain.json
```

Then your own domain, live:

```bash
sendcheck check yourdomain.com
sendcheck check yourdomain.com --selector google --mail-from bounce.yourdomain.com
sendcheck check outreach1.com outreach2.com outreach3.com --json
sendcheck check yourdomain.com --fail-on high        # CI gate: exit 1 on regression
```

## What the output looks like

Real, unedited output from the offline sample above (invented domain, labelled synthetic in the file):

```text
sendcheck — acme-outreach.example
=================================
Source: fixture broken-domain.json (offline)
Score:  40/100 (F)   SPF 0/30  DMARC 11/30  DKIM 19/25  MX/domain 10/15
Findings: 6 (2 critical, 1 high, 3 medium) — fix list is in priority order.

1. [CRITICAL] spf_plus_all — SPF ends in +all — the whole internet may send as you
   +all (or a bare 'all', which means the same) authorises every server on earth. SPF
   passes for spammers spoofing your domain, DMARC alignment passes with it, and some
   receivers treat +all as a broken record outright.
   Seen: v=spf1 include:_spf.google.com include:sendgrid.net include:mailgun.org
         include:amazonses.com include:hubspot.net include:_spf.salesforce.com
         include:spf.protection.outlook.com include:mail.zendesk.com
         include:_spf.intercom.io include:servers.mcsv.net include:spf.mandrillapp.com
         +all
   Fix: Change the ending to -all once every legitimate sender is listed (~all while you
        are still verifying the list). Never ship +all.

2. [CRITICAL] spf_too_many_lookups — SPF needs at least 11 DNS lookups (limit is 10)
   RFC 7208 §4.6.4 caps evaluation at 10 DNS-querying mechanisms, counting nested
   includes. Past 10, receivers return PermError and SPF fails for every message — the
   classic 'we kept adding tools' outage. Includes not expanded here (not in the
   fixture): _spf.google.com, _spf.intercom.io, _spf.salesforce.com, amazonses.com,
   hubspot.net, mail.zendesk.com, mailgun.org, sendgrid.net, servers.mcsv.net,
   spf.mandrillapp.com, spf.protection.outlook.com — live, the count can only grow.
   Seen: v=spf1 include:_spf.google.com include:sendgrid.net include:mailgun.org
         include:amazonses.com include:hubspot.net include:_spf.salesforce.com
         include:spf.protection.outlook.com include:mail.zendesk.com
         include:_spf.intercom.io include:servers.mcsv.net include:spf.mandrillapp.com
         +all
   Fix: Remove includes for tools that no longer send, move low-volume senders to
        subdomains with their own SPF, or flatten carefully (flattening breaks when
        provider IPs change, so automate it if you do it).

3. [HIGH] dmarc_policy_none — DMARC policy is p=none (monitoring only)
   p=none satisfies the 'have a DMARC record' checkbox but tells receivers to deliver
   spoofed mail anyway. It is a starting point, not a destination — and a domain parked
   at p=none for months is a domain anyone can spoof.
   Seen: v=DMARC1; p=none;
   Fix: If rua reports show your legitimate mail passing alignment, step up:
        p=quarantine; pct=25, then pct=100, then p=reject. Cold-email-only domains with
        one known sender can usually go straight to reject.

4. [MEDIUM] dmarc_no_rua — No rua address — you receive no DMARC reports
   Aggregate reports are the only way to see every server sending as your domain,
   legitimate or not. Without rua you are tuning SPF/DKIM blind, and you will never know
   when a tool breaks alignment.
   Seen: v=DMARC1; p=none;
   Fix: Add rua=mailto:dmarc@acme-outreach.example (or a DMARC report processor's
        address). Reports are XML attachments, so use a dedicated mailbox, not your own.

5. [MEDIUM] dkim_key_1024 — DKIM selector 'google' uses a 1024-bit RSA key (2048 is the current floor)
   1024-bit DKIM still verifies, but it is below NIST and receiver guidance and several
   providers now default to — or require — 2048. It is the kind of thing that quietly
   becomes a rejection one policy change from now.
   Seen: google._domainkey.acme-outreach.example: 1024-bit RSA
   Fix: Rotate to 2048 bits: most providers have a one-click '2048-bit' option (Google
        Workspace: Apps → Gmail → Authenticate email). Publish under a new selector if
        yours does not.

6. [MEDIUM] domain_no_website — Domain root has no A/AAAA record (no website)
   A domain that sends email but resolves to nothing in a browser looks disposable — to
   filters that check, and to every prospect who pastes it into a browser before
   replying. Cold-email domains get judged on exactly this.
   Fix: Point the root at a real page: your main site, or at minimum a redirect to it
        with the company name on it. One A record and a redirect rule.

Passing:
  ✓ MX records present: 1 aspmx.l.google.com, 5 alt1.aspmx.l.google.com.

DNS authentication is necessary, not sufficient: list quality, volume, and content still decide the inbox.
```

The healthy sample (`examples/healthy-domain.json`, checked with `--mail-from bounce.acme-mail.example`) scores 100/100 with zero findings — and the test suite holds it there.

## The checks

| Area | Checks |
|---|---|
| **SPF** (RFC 7208) | missing · **multiple records** (PermError) · **recursive 10-lookup count**, nested includes and all, with void-include and cycle detection · `+all` / bare `all` · `?all` · no `all` · broad IP ranges (`ip4:0.0.0.0/0` is `+all` in a disguise) · deprecated `ptr` · `redirect=` ignored because `all` is present · over-long records |
| **DMARC** (RFC 7489) | missing · multiple (receivers ignore DMARC entirely) · `p=none` · invalid policy · no `rua` · `rua` that isn't a `mailto:` URI · **external report authorisation** (§7.1 — the record most people don't know exists, without which reports are dropped) · `pct` left partial or at 0 · `sp=none` subdomain exemption · strict-alignment notes |
| **DKIM** (RFC 6376) | common-selector probing (Google, Microsoft 365, SendGrid, Mailchimp, Mailgun, Mandrill…) or your named `--selector` · **real RSA key length read from the modulus** — 1024-bit flagged, under 1024 critical · revoked keys (empty `p=`) · testing mode `t=y` · unparseable/truncated keys · Ed25519 recognised |
| **MX / domain** | missing MX · null MX on a sending domain · MX pointing at a CNAME (RFC 2181) or a host with no address · no website at the root |
| **Alignment** | with `--mail-from`: does the envelope/Return-Path domain actually align with the From domain under your DMARC `aspf` setting, and does the bounce subdomain publish its own SPF? SPF that passes but doesn't align is the most common "but everything is green!" DMARC failure |

Where DNS can't prove something, the finding says so. DKIM selectors can't be listed from DNS, so "no key found for 14 common selectors" is reported as exactly that — with how to find your real selector (`s=` in a message's DKIM-Signature header) — never as "you have no DKIM".

## How the score works

100 points in fixed slices: **SPF 30, DMARC 30, DKIM 25, MX/domain 15**. A finding deducts only from its own category, and a category never goes below zero, so five SPF problems cost at most the 30 SPF points and the breakdown always adds up to the headline. Grades: A ≥90, B ≥80, C ≥70, D ≥55, F below. The fix list is ordered worst-first, not by points — fix the criticals, then re-run.

A score is a setup checklist, not a deliverability prediction. The tool says it on every report: authentication is necessary, not sufficient. List quality, volume, and content still decide the inbox.

## Offline mode, fixtures, and CI

DNS is injectable. Live mode uses a small stdlib DNS client (Python has no TXT lookup and this project has no dependencies): UDP with TCP fallback on truncation, CNAME following for DKIM delegation, NXDOMAIN handled as an answer rather than an error.

`--fixture dns.json` reads records from JSON instead — fully offline. Use it to audit DNS you *plan* to publish before you publish it, to reproduce a bug, or in a sandbox with no port 53. `--dump-fixture dns.json` snapshots every answer a live run saw, so you can commit a domain's known-good DNS and diff against it later. Fixture format is the obvious one; see `examples/`:

```json
{
  "records": {
    "example.com": {
      "TXT": ["v=spf1 include:_spf.google.com -all"],
      "MX": ["1 aspmx.l.google.com"],
      "A": ["203.0.113.10"]
    },
    "_dmarc.example.com": { "TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"] }
  }
}
```

A name absent from a fixture resolves to no records, and references the fixture doesn't contain (an SPF include, an MX host) are reported as unverified rather than invented into findings — an unexpanded include counts as one lookup and the report says "at least".

**Exit codes:** `0` audit ran, no gate tripped · `1` a gate tripped (`--fail-on critical|high|medium|low`, or `--min-score N`) · `2` the audit could not run (bad domain, unreadable fixture, DNS unreachable). That distinction matters in CI: a network blip should not look like a broken DMARC record.

```yaml
- run: PYTHONPATH=src python3 -m sendcheck check yourdomain.com --selector google --fail-on high --min-score 90
```

## Free, and bring your own key

sendcheck is **free forever, MIT-licensed, and the core needs no API key, no account, and no paid service** — the only network it touches is DNS, and fixture mode touches nothing at all. No telemetry, no bundled keys, nothing phoning home.

There is one optional extra: `--explain` turns the findings into a plain-English, client-ready summary with the DNS changes written out in order. It runs only when you ask, and only with credentials you supply:

```bash
export SENDCHECK_LLM_API_KEY=...        # your key; OPENAI_API_KEY also works
sendcheck check yourdomain.com --explain

# any OpenAI-compatible endpoint:
export SENDCHECK_LLM_BASE_URL=https://your-endpoint.example/v1
export SENDCHECK_LLM_MODEL=your-model

# or a local model, no key, nothing leaves the machine:
sendcheck check yourdomain.com --explain --llm ollama   # http://localhost:11434/v1
```

No key and no Ollama? The audit runs in full, prints one line saying the AI summary was skipped, and exits exactly as it would have otherwise. Your key is read from the environment, never stored or logged; the only thing sent to the endpoint you configured is the audit JSON you can see with `--json`. The model is instructed to use only those findings and never invent records — but the findings list, not the summary, is the source of truth.

## CLI reference

```text
sendcheck check DOMAIN [DOMAIN ...] [options]

  --selector NAME       DKIM selector to check (repeatable; default: probe common ones)
  --mail-from DOMAIN    envelope / Return-Path domain, for the SPF alignment check
  --fixture FILE        read DNS from a JSON fixture instead of live DNS (offline)
  --dump-fixture FILE   snapshot every DNS answer this run saw into a fixture file
  --dns-server IP       recursive resolver for live lookups (default 1.1.1.1)
  --timeout SECONDS     per-query DNS timeout (default 5)
  --format text|json|markdown
  --json                shortcut for --format json
  -o, --output FILE     write the report to a file
  --fail-on SEVERITY    exit 1 on any finding at/above critical|high|medium|low
  --min-score N         exit 1 if any domain scores below N
  --explain             optional BYOK plain-English summary (see above)
  --llm ollama          use a local Ollama model for --explain
```

`--json` emits the score, category breakdown, every finding (`id`, `severity`, `detail`, `evidence`, `fix`, `points_deducted`), the passes, and the records seen — stable ids, so you can diff audits or feed an agent. There is a bundled Agent Skill at [`skills/sendcheck/SKILL.md`](skills/sendcheck/SKILL.md) so Claude/Codex-style agents can drive it properly, including when *not* to conclude "no DKIM".

## FAQ

**My DKIM is set up but sendcheck says not found.** Your selector probably isn't a common one — Amazon SES generates random selectors, and several tools let you name your own. Open a real sent message, find `s=` in the DKIM-Signature header, and re-run with `--selector <that>`. If there's no DKIM-Signature header at all, the tool is right.

**Why is `~all` not flagged?** Softfail while you verify your sender list is legitimate practice, and several large senders run it permanently. The report notes it as passing with `-all` as the end state. `+all` and `?all` are the ones that hurt you.

**SPF passes in every tester but DMARC fails. Why?** Almost always alignment: your tool sends with its own bounce domain, so SPF passes for *their* domain and contributes nothing to yours. Run with `--mail-from <the Return-Path domain>` and read that finding; the fix is a custom bounce subdomain plus DKIM signing with your domain.

**Can I go straight to `p=reject`?** A cold-email-only domain with one known sender usually can, once SPF/DKIM alignment is verified. Your main company domain — with the CRM, the helpdesk, the invoicing tool and the thing marketing signed up for in 2022 — should go `p=none` with `rua`, read the reports, then step up. The findings walk you through the sequence.

**Does it check blacklists, warmup, or inbox placement?** No, deliberately. Those need third-party data, seed inboxes, or paid services, and this tool's promise is free, local, and provable from DNS. It checks the setup everything else stands on.

**Why not just use a website checker?** Use one too, if you like. This exists because a CLI can check thirty outreach domains in one command, run in CI on every DNS change, audit records before they're published, emit JSON an agent can act on, and do it without handing a lead-gen form your domain list.

## Limitations, honestly

- **Selectors can't be enumerated.** Probing covers the common providers; a custom selector needs `--selector`.
- **Organisational domains** use a built-in list of common second-level suffixes (`co.uk`, `com.au`, …), not the full Public Suffix List. Alignment checks on exotic suffixes may need a human glance.
- **Live DNS is one resolver's view** (default 1.1.1.1), subject to caching. Just changed a record? TTLs apply; `--dns-server` can point elsewhere.
- **No message-level testing:** it audits published DNS, not a real message's headers, signatures, or content. Pair it with a test send to a mailbox you control.
- BIMI, MTA-STS, TLS-RPT and DNSSEC aren't checked yet (see roadmap).

## Roadmap

- MTA-STS, TLS-RPT, and BIMI records
- `--message file.eml`: verify a real message's DKIM signature and alignment against DNS
- DMARC aggregate-report (rua XML) summariser: who actually sent as you this week
- Watch mode: re-audit on a schedule and diff against a committed fixture
- Full Public Suffix List support, still dependency-free

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Standard library only, tests fully offline (fixtures, a localhost UDP DNS server, and a fake LLM transport with placeholder keys). See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © 2026 Sameer Alam.
