# Contributing

Thanks for looking. sendcheck is deliberately small: Python 3.11+,
standard library only, no dependencies, no telemetry, and a core that
never needs an API key or a paid service. Changes that keep it that way
are very welcome.

## Running the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Everything runs offline: DNS comes from fixtures and a localhost UDP
server (skipped where sandboxes forbid sockets), and the optional AI layer
is tested with a fake transport and placeholder keys. Please keep it that
way — no test may touch the real network or need a real key.

## Adding a check

1. Put it in `src/sendcheck/checks.py`, in the section for its category.
2. A finding needs: a stable `snake_case` id, a severity, the record it
   actually saw as `evidence` where there is one, a detail that explains
   *why receivers care* (cite the RFC section when there is one), and a fix
   concrete enough to paste into a DNS panel.
3. Points come out of the category's fixed slice (SPF 30, DMARC 30, DKIM
   25, MX/domain 15) — check the score still makes sense for a domain that
   trips your check plus its neighbours.
4. Where DNS alone cannot prove something, say so in the finding instead of
   guessing. "Not found among these selectors" is the house style.
5. Add tests for the check firing *and* not firing, and a row in the README
   checks table.

## Ground rules

- No new dependencies, no bundled keys, no required services, no telemetry.
- No deliverability promises in output or docs: authentication is necessary,
  not sufficient, and the tool says so.
- Synthetic examples only (`*.example`, documentation IP ranges). Never
  commit a real client's DNS snapshot.

Issues with a fixture that reproduces the problem (`--dump-fixture`, then
redact the domain if you like) are the easiest kind to fix.
