"""The audit itself: SPF, DKIM, DMARC, MX, and alignment checks.

Every check reads DNS through the injected resolver and either records a
pass or a :class:`~sendcheck.models.Finding` with the record it actually
saw as evidence and a concrete fix. Nothing here guesses: where DNS alone
cannot prove something (a DKIM selector nobody told us about, an SPF
include a fixture does not contain), the finding says so in plain words.

References: RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC),
RFC 7505 (null MX), and the Gmail/Yahoo bulk-sender requirements that made
DMARC mandatory in practice.
"""

from __future__ import annotations

import base64
import binascii
import re

from .models import Finding, Report
from .resolver import Resolver, normalise

# Selectors the big providers actually use, probed when --selector is not
# given. Amazon SES and several others use per-account random selectors,
# which is why "not found" below is worded as "not found among these".
COMMON_SELECTORS = [
    "google",      # Google Workspace
    "selector1",   # Microsoft 365
    "selector2",   # Microsoft 365
    "k1",          # Mailchimp
    "k2",          # Mailchimp
    "s1",          # SendGrid
    "s2",          # SendGrid
    "smtp",        # Mailgun (common default)
    "mandrill",    # Mandrill / Mailchimp Transactional
    "dkim",
    "default",
    "mail",
    "email",
    "key1",
]

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

# Enough second-level suffixes for honest relaxed-alignment checks without
# shipping the whole Public Suffix List. See README "Limitations".
_SECOND_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.nz", "com.br", "com.mx", "co.in", "com.in", "co.jp", "co.kr",
    "com.sg", "com.hk", "com.tw", "co.za", "com.tr", "com.pl", "com.ar",
    "com.co", "com.eg", "com.ng", "com.pk", "com.bd", "com.vn", "com.ph",
}


def valid_domain(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(normalise(domain)))


def organisational_domain(domain: str) -> str:
    labels = normalise(domain).split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain


def _tags(record: str) -> dict[str, str]:
    """Parse a ``k=v; k=v`` tag list (DMARC / DKIM)."""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


# --------------------------------------------------------------------------
# SPF (RFC 7208)
# --------------------------------------------------------------------------

_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")


def spf_records(resolver: Resolver, domain: str) -> list[str]:
    out = []
    for txt in resolver.query(domain, "TXT"):
        low = txt.strip().lower()
        if low == "v=spf1" or low.startswith("v=spf1 ") or low.startswith("v=spf1\t"):
            out.append(txt.strip())
    return out


def _spf_terms(record: str) -> list[str]:
    return record.split()[1:]  # drop v=spf1


def count_spf_lookups(record: str, resolver: Resolver, _seen: set | None = None) -> dict:
    """Count DNS-querying mechanisms the way a receiver does (RFC 7208 §4.6.4).

    ``include`` and ``redirect`` are followed recursively when the resolver
    can speak for the target. Targets a fixture does not contain count as
    one lookup each and are reported as ``unresolved`` — the real total can
    only be higher. Cycles stop the recursion instead of looping forever.
    """
    seen = set() if _seen is None else _seen
    result = {"count": 0, "unresolved": [], "void": [], "cycles": []}
    for term in _spf_terms(record):
        bare = term.lstrip("+-~?")
        name = re.split(r"[:=/]", bare, maxsplit=1)[0].lower()
        if name in _LOOKUP_MECHANISMS or name == "redirect":
            result["count"] += 1
        if name in ("include", "redirect"):
            target = normalise(re.split(r"[:=]", bare, maxsplit=1)[1]) if re.search(r"[:=]", bare) else ""
            if not target:
                continue
            if target in seen:
                result["cycles"].append(target)
                continue
            if not resolver.known(target):
                result["unresolved"].append(target)
                continue
            nested = spf_records(resolver, target)
            if not nested:
                result["void"].append(target)
                continue
            sub = count_spf_lookups(nested[0], resolver, seen | {target})
            result["count"] += sub["count"]
            for key in ("unresolved", "void", "cycles"):
                result[key].extend(sub[key])
    return result


def check_spf(report: Report, resolver: Resolver, domain: str) -> None:
    records = spf_records(resolver, domain)
    report.records["spf"] = records
    if not records:
        report.add(Finding(
            "spf_missing", "spf", "critical", "No SPF record",
            f"{domain} publishes no v=spf1 TXT record, so receivers have no list of "
            "servers allowed to send for it. Gmail and Yahoo require SPF or DKIM from "
            "every sender and DMARC alignment from bulk senders; cold email without "
            "SPF starts in the spam folder, if it is accepted at all.",
            "Add one TXT record at the domain root naming every service that sends for "
            "you, e.g.  v=spf1 include:_spf.google.com include:sendgrid.net -all  "
            "(use your actual providers' include values, then re-run sendcheck).",
            30,
        ))
        return
    if len(records) > 1:
        report.add(Finding(
            "spf_multiple", "spf", "critical", f"{len(records)} SPF records (only one is allowed)",
            "RFC 7208 §4.5: more than one v=spf1 record is a permanent error "
            "(PermError). Receivers do not merge them or pick the best one — SPF "
            "simply fails, which is worse than most single-record mistakes.",
            "Merge every mechanism into a single v=spf1 TXT record and delete the "
            "others. Watch the 10-DNS-lookup limit while you do it.",
            25, evidence=" | ".join(records),
        ))

    record = records[0]
    terms = _spf_terms(record)
    lowered = [t.lower() for t in terms]
    has_redirect = any(t.startswith("redirect=") for t in lowered)
    all_term = next((t for t in lowered if re.fullmatch(r"[+\-~?]?all", t)), None)

    if all_term in ("+all", "all"):
        report.add(Finding(
            "spf_plus_all", "spf", "critical", "SPF ends in +all — the whole internet may send as you",
            "+all (or a bare 'all', which means the same) authorises every server on "
            "earth. SPF passes for spammers spoofing your domain, DMARC alignment "
            "passes with it, and some receivers treat +all as a broken record outright.",
            "Change the ending to -all once every legitimate sender is listed "
            "(~all while you are still verifying the list). Never ship +all.",
            20, evidence=record,
        ))
    elif all_term == "?all":
        report.add(Finding(
            "spf_neutral_all", "spf", "high", "SPF ends in ?all (neutral — no opinion)",
            "?all tells receivers you take no position on unlisted servers, so SPF "
            "gives a spoofed message no negative signal and DMARC gets nothing to "
            "align against for unlisted senders.",
            "Move to ~all now, and to -all once your DMARC reports show no legitimate "
            "sender missing from the record.",
            12, evidence=record,
        ))
    elif all_term == "~all":
        report.ok("SPF ends in ~all (softfail). Fine while verifying senders; -all is the end state.")
    elif all_term == "-all":
        report.ok("SPF ends in -all (hardfail for unlisted servers).")
    elif not has_redirect:
        report.add(Finding(
            "spf_no_all", "spf", "medium", "SPF has no 'all' mechanism and no redirect",
            "Without an ending, unlisted servers get a neutral result by default — "
            "the record authorises your senders but says nothing about anyone else.",
            "End the record with -all (or ~all while you verify the sender list).",
            8, evidence=record,
        ))
    if has_redirect and all_term:
        report.add(Finding(
            "spf_redirect_ignored", "spf", "low", "redirect= is ignored because 'all' is present",
            "RFC 7208 §6.1: if an 'all' mechanism exists, redirect is never evaluated. "
            "One of the two is dead weight, and it is probably not the one you think.",
            "Keep either the redirect (delegate SPF entirely) or the explicit "
            "mechanisms ending in -all — not both.",
            3, evidence=record,
        ))

    for term in lowered:
        match = re.fullmatch(r"[+]?ip4:([\d.]+)/(\d+)", term)
        if match and int(match.group(2)) <= 8:
            report.add(Finding(
                "spf_broad_ip_range", "spf", "critical",
                f"SPF authorises an enormous IP range ({term})",
                f"A /{match.group(2)} covers "
                f"{2 ** (32 - int(match.group(2))):,} addresses. That is +all wearing "
                "a disguise: anyone in that range passes SPF as your domain.",
                "Narrow it to the actual sending IPs (/32 per server, /24 at most for "
                "a range you control), or replace it with your provider's include:.",
                18, evidence=record,
            ))
    if any(re.split(r"[:=/]", t.lstrip("+-~?"), maxsplit=1)[0] == "ptr" for t in lowered):
        report.add(Finding(
            "spf_ptr", "spf", "medium", "SPF uses the deprecated ptr mechanism",
            "RFC 7208 §5.5 says ptr should not be used: it is slow, unreliable, "
            "ignored by some receivers, and still burns one of your 10 lookups.",
            "Replace ptr with explicit ip4:/ip6: ranges or your provider's include:.",
            4, evidence=record,
        ))

    lookups = count_spf_lookups(record, resolver, {normalise(domain)})
    report.records["spf_lookups"] = lookups["count"]
    at_least = "at least " if lookups["unresolved"] else ""
    if lookups["count"] > 10:
        report.add(Finding(
            "spf_too_many_lookups", "spf", "critical",
            f"SPF needs {at_least}{lookups['count']} DNS lookups (limit is 10)",
            "RFC 7208 §4.6.4 caps evaluation at 10 DNS-querying mechanisms, counting "
            "nested includes. Past 10, receivers return PermError and SPF fails for "
            "every message — the classic 'we kept adding tools' outage."
            + (f" Includes not expanded here (not in the fixture): "
               f"{', '.join(sorted(set(lookups['unresolved'])))} — live, the count can only grow."
               if lookups["unresolved"] else ""),
            "Remove includes for tools that no longer send, move low-volume senders to "
            "subdomains with their own SPF, or flatten carefully (flattening breaks "
            "when provider IPs change, so automate it if you do it).",
            18, evidence=record,
        ))
    elif lookups["count"] >= 8:
        report.add(Finding(
            "spf_lookups_near_limit", "spf", "medium",
            f"SPF needs {at_least}{lookups['count']} of 10 allowed DNS lookups",
            "You are one or two new tools away from PermError. Nested includes count "
            "too, and providers add them without telling you.",
            "Audit the includes now: drop dead tools, and give new senders a subdomain "
            "instead of another include on the root.",
            5, evidence=record,
        ))
    else:
        report.ok(f"SPF lookup count is {at_least}{lookups['count']} of 10.")
    if lookups["void"]:
        report.add(Finding(
            "spf_void_include", "spf", "high",
            "SPF include(s) point at names with no SPF record",
            "Including a name that publishes no v=spf1 record is a PermError under "
            "RFC 7208 §5.2, and more than two void lookups abort evaluation entirely. "
            f"Void here: {', '.join(sorted(set(lookups['void'])))}.",
            "Check each include against the provider's current documentation — these "
            "are usually typos or providers you no longer use — and delete the dead ones.",
            8, evidence=record,
        ))
    if lookups["cycles"]:
        report.add(Finding(
            "spf_include_cycle", "spf", "critical", "SPF includes form a cycle",
            f"Following the includes leads back to {', '.join(sorted(set(lookups['cycles'])))}. "
            "Receivers abort on loops; SPF fails.",
            "Break the loop: a domain must never include itself, directly or through "
            "another record.",
            15, evidence=record,
        ))
    if len(record) > 450:
        report.add(Finding(
            "spf_record_long", "spf", "low", f"SPF record is {len(record)} characters",
            "Long TXT records must be split into 255-character strings and can push "
            "DNS responses past classic UDP limits, which some resolvers handle badly.",
            "Shorten it (fewer includes, subdomains per sender) and make sure your DNS "
            "host splits the TXT strings correctly.",
            2, evidence=record[:120] + "…",
        ))
    if len(records) == 1 and all_term in ("-all", "~all"):
        report.ok("Exactly one SPF record, as RFC 7208 requires.")


# --------------------------------------------------------------------------
# DMARC (RFC 7489)
# --------------------------------------------------------------------------

def check_dmarc(report: Report, resolver: Resolver, domain: str) -> dict:
    name = f"_dmarc.{domain}"
    records = [t.strip() for t in resolver.query(name, "TXT")
               if t.strip().lower().startswith("v=dmarc1")]
    report.records["dmarc"] = records
    if not records:
        report.add(Finding(
            "dmarc_missing", "dmarc", "critical", "No DMARC record",
            "Without DMARC, receivers have no policy for mail that fails SPF/DKIM and "
            "you get no reports about who is sending as your domain. Since 2024 Gmail "
            "and Yahoo require DMARC from bulk senders (5,000+/day to their users), "
            "and cold-email domains without it are filtered harder well below that.",
            f"Add a TXT record at {name}:  v=DMARC1; p=none; "
            f"rua=mailto:dmarc@{domain}  — watch the aggregate reports for two weeks, "
            "fix any legitimate sender that fails alignment, then step p= up to "
            "quarantine and reject.",
            30,
        ))
        return {}
    if len(records) > 1:
        report.add(Finding(
            "dmarc_multiple", "dmarc", "critical", f"{len(records)} DMARC records (only one is allowed)",
            "RFC 7489 §6.6.3: if more than one DMARC record is found, receivers act "
            "as if the domain has no DMARC at all.",
            f"Keep exactly one v=DMARC1 TXT record at {name} and delete the rest.",
            25, evidence=" | ".join(records),
        ))

    record = records[0]
    tags = _tags(record)
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        report.add(Finding(
            "dmarc_bad_policy", "dmarc", "critical",
            f"DMARC policy p={policy or '(missing)'} is not valid",
            "The p tag must be none, quarantine, or reject. Anything else and "
            "receivers discard the record.",
            "Set p=none while you collect reports, then quarantine, then reject.",
            20, evidence=record,
        ))
    elif policy == "none":
        report.add(Finding(
            "dmarc_policy_none", "dmarc", "high", "DMARC policy is p=none (monitoring only)",
            "p=none satisfies the 'have a DMARC record' checkbox but tells receivers "
            "to deliver spoofed mail anyway. It is a starting point, not a destination — "
            "and a domain parked at p=none for months is a domain anyone can spoof.",
            "If rua reports show your legitimate mail passing alignment, step up: "
            "p=quarantine; pct=25, then pct=100, then p=reject. Cold-email-only "
            "domains with one known sender can usually go straight to reject.",
            12, evidence=record,
        ))
    else:
        report.ok(f"DMARC policy is p={policy} — failing mail has consequences.")

    if policy in ("quarantine", "reject") and tags.get("sp", "").lower() == "none":
        report.add(Finding(
            "dmarc_subdomain_none", "dmarc", "medium", "Subdomains are exempt (sp=none)",
            f"The root is p={policy} but sp=none leaves every subdomain — including "
            "ones that do not exist — free to be spoofed. Attackers read DMARC too.",
            "Remove sp=none (subdomains then inherit the root policy), or set sp to "
            "the same value as p once real subdomains have their own records.",
            6, evidence=record,
        ))

    pct = tags.get("pct")
    if pct is not None and policy in ("quarantine", "reject"):
        try:
            pct_value = int(pct)
        except ValueError:
            pct_value = -1
        if pct_value == 0:
            report.add(Finding(
                "dmarc_pct_zero", "dmarc", "high", "DMARC pct=0 applies the policy to nothing",
                f"p={policy} with pct=0 is p=none with extra steps.",
                "Raise pct in steps (25 → 50 → 100) as reports stay clean, then drop "
                "the tag entirely.",
                10, evidence=record,
            ))
        elif 0 < pct_value < 100:
            report.add(Finding(
                "dmarc_pct_partial", "dmarc", "medium", f"DMARC policy applies to only {pct_value}% of mail (pct={pct_value})",
                "Partial pct is a rollout tool. Left in place, most spoofed mail still "
                "gets the softer treatment.",
                "If reports have been clean at this step for a week or two, raise pct "
                "toward 100 and then remove the tag.",
                5, evidence=record,
            ))

    rua = tags.get("rua", "")
    if not rua:
        report.add(Finding(
            "dmarc_no_rua", "dmarc", "medium", "No rua address — you receive no DMARC reports",
            "Aggregate reports are the only way to see every server sending as your "
            "domain, legitimate or not. Without rua you are tuning SPF/DKIM blind, "
            "and you will never know when a tool breaks alignment.",
            f"Add rua=mailto:dmarc@{domain} (or a DMARC report processor's address). "
            "Reports are XML attachments, so use a dedicated mailbox, not your own.",
            7, evidence=record,
        ))
    else:
        addresses = [a.strip() for a in rua.split(",") if a.strip()]
        bad = [a for a in addresses if not a.lower().startswith("mailto:")]
        if bad:
            report.add(Finding(
                "dmarc_rua_not_mailto", "dmarc", "medium", "rua value is not a mailto: URI",
                f"RFC 7489 requires rua addresses as mailto: URIs; {', '.join(bad)} "
                "will be ignored by reporters.",
                "Rewrite as rua=mailto:dmarc@" + domain + " (comma-separate several).",
                5, evidence=record,
            ))
        for address in addresses:
            match = re.match(r"mailto:[^@]+@([^!,\s]+)", address, re.IGNORECASE)
            if not match:
                continue
            rua_domain = normalise(match.group(1))
            if organisational_domain(rua_domain) == organisational_domain(domain):
                continue
            # RFC 7489 §7.1: the receiving domain must opt in, or reports
            # to it are silently dropped.
            auth_name = f"{domain}._report._dmarc.{rua_domain}"
            authorised = [t for t in resolver.query(auth_name, "TXT")
                          if t.strip().lower().startswith("v=dmarc1")]
            if authorised:
                report.ok(f"External DMARC reports to {rua_domain} are authorised ({auth_name}).")
            elif resolver.known(auth_name):
                report.add(Finding(
                    "dmarc_rua_external_unauthorised", "dmarc", "medium",
                    f"DMARC reports go to {rua_domain}, which has not authorised them",
                    "RFC 7489 §7.1: reporters check for a v=DMARC1 record at "
                    f"{auth_name} before sending reports to another domain. It is not "
                    "there, so your aggregate reports are being dropped.",
                    f"Ask whoever runs {rua_domain} to publish 'v=DMARC1;' at "
                    f"{auth_name}, or point rua at a mailbox on your own domain.",
                    6, evidence=record,
                ))
            else:
                report.add(Finding(
                    "dmarc_rua_external_unverified", "dmarc", "low",
                    f"DMARC reports go to an external domain ({rua_domain}) — authorisation not in the fixture",
                    "Reporters only send cross-domain reports if the receiving domain "
                    f"publishes v=DMARC1 at {auth_name}. The fixture does not contain "
                    "that name, so this could not be verified offline.",
                    "Re-run against live DNS, or check that record exists, before "
                    "assuming reports are flowing.",
                    2, evidence=record,
                ))
        if not bad:
            report.ok("DMARC aggregate reports (rua) are configured.")

    for tag, label in (("adkim", "DKIM"), ("aspf", "SPF")):
        if tags.get(tag, "").lower() == "s":
            report.ok(f"DMARC {label} alignment is strict ({tag}=s) — subdomains will not align; "
                      "make sure that is deliberate.")
    return tags


# --------------------------------------------------------------------------
# DKIM (RFC 6376)
# --------------------------------------------------------------------------

def _der_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """One DER TLV. Returns (tag, content bytes, next offset)."""
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    else:
        length = first
    return tag, data[offset:offset + length], offset + length


def rsa_key_bits(public_key_b64: str) -> int | None:
    """Bit length of an RSA public key from a DKIM ``p=`` value, or None.

    Handles the usual SubjectPublicKeyInfo wrapping and a bare
    RSAPublicKey. This reads the modulus itself rather than guessing from
    the base64 length, so a 2048-bit key with a short exponent is not
    misreported.
    """
    try:
        der = base64.b64decode(re.sub(r"\s+", "", public_key_b64), validate=True)
        tag, sequence, _ = _der_read(der, 0)
        if tag != 0x30:
            return None
        tag, first, offset = _der_read(sequence, 0)
        if tag == 0x30:  # SubjectPublicKeyInfo: algorithm SEQ, then BIT STRING
            tag, bit_string, _ = _der_read(sequence, offset)
            if tag != 0x03 or not bit_string:
                return None
            tag, sequence, _ = _der_read(bit_string[1:], 0)  # skip unused-bits byte
            if tag != 0x30:
                return None
            tag, first, _ = _der_read(sequence, 0)
        if tag != 0x02:  # INTEGER modulus
            return None
        modulus = first.lstrip(b"\x00")
        if not modulus:
            return None
        return (len(modulus) - 1) * 8 + modulus[0].bit_length()
    except (binascii.Error, ValueError, IndexError):
        return None


def check_dkim(report: Report, resolver: Resolver, domain: str,
               selectors: list[str] | None) -> None:
    explicit = bool(selectors)
    to_check = selectors or COMMON_SELECTORS
    found: dict[str, str] = {}
    for selector in to_check:
        name = f"{selector}._domainkey.{domain}"
        for txt in resolver.query(name, "TXT"):
            tags = _tags(txt)
            if "p" in tags or txt.strip().lower().startswith("v=dkim1"):
                found[selector] = txt.strip()
                break
    report.records["dkim"] = found
    report.records["dkim_selectors_checked"] = list(to_check)

    if not found:
        if explicit:
            report.add(Finding(
                "dkim_missing", "dkim", "critical",
                f"No DKIM key at the selector(s) you named ({', '.join(to_check)})",
                "Mail signed with a selector that has no published key fails DKIM "
                "verification outright — worse, for DMARC, than not signing at all, "
                "because it looks like tampering.",
                "Publish the TXT (or CNAME) record your provider gave you at "
                f"<selector>._domainkey.{domain}, exactly as issued, then re-run. "
                "Check for a doubled domain suffix in your DNS panel — "
                "'google._domainkey.example.com.example.com' is the classic.",
                25,
            ))
        else:
            report.add(Finding(
                "dkim_not_found", "dkim", "high",
                f"No DKIM key found for {len(to_check)} common selectors",
                "DKIM selectors cannot be listed from DNS, so this is not proof DKIM "
                "is absent: Amazon SES and others use per-account random selectors. "
                f"Checked: {', '.join(to_check)}. But if you send through Google, "
                "Microsoft, SendGrid, Mailchimp or Mailgun and nothing answered, "
                "DKIM is very likely not set up — and DKIM is the signature that "
                "survives forwarding and carries DMARC alignment for most senders.",
                "Find your selector in a real message's DKIM-Signature header (s=...) "
                "and re-run with --selector <name>. If there is no DKIM-Signature "
                "header, enable DKIM in your sending provider and publish the record.",
                20,
            ))
        return

    for selector, record in sorted(found.items()):
        tags = _tags(record)
        where = f"{selector}._domainkey.{domain}"
        if tags.get("t", "").lower().find("y") >= 0 and "y" in tags.get("t", "").lower().split(":"):
            report.add(Finding(
                "dkim_testing_mode", "dkim", "medium",
                f"DKIM selector '{selector}' is in testing mode (t=y)",
                "t=y asks receivers to ignore DKIM failures for this selector. "
                "Useful for an afternoon of setup; left on, it tells filters your "
                "signature means nothing.",
                f"Remove t=y from the TXT record at {where} once mail verifies.",
                6, evidence=record,
            ))
        key_type = tags.get("k", "rsa").lower()
        public_key = tags.get("p", "")
        if not public_key:
            report.add(Finding(
                "dkim_key_revoked", "dkim", "critical",
                f"DKIM selector '{selector}' has an empty p= (revoked key)",
                "An empty p= is the RFC 6376 way to revoke a key. Anything still "
                "signing with this selector fails verification.",
                "Either stop signing with this selector and delete the record, or "
                "publish the current public key your provider issued.",
                15, evidence=record,
            ))
            continue
        if key_type == "ed25519":
            report.ok(f"DKIM selector '{selector}' publishes an Ed25519 key.")
            continue
        bits = rsa_key_bits(public_key)
        if bits is None:
            report.add(Finding(
                "dkim_key_unparseable", "dkim", "medium",
                f"DKIM selector '{selector}': p= is not a parseable RSA public key",
                "The p= value did not decode as a DER RSA public key. Usual causes: "
                "the record was truncated by a DNS panel, quotes or spaces crept in, "
                "or a 255-character TXT string was split in the wrong place.",
                "Re-copy the record from your provider character for character. If "
                "your DNS host needs split strings, split only inside p= and keep "
                "the pieces in order.",
                8, evidence=record[:160] + ("…" if len(record) > 160 else ""),
            ))
        elif bits < 1024:
            report.add(Finding(
                "dkim_key_too_short", "dkim", "critical",
                f"DKIM selector '{selector}' uses a {bits}-bit RSA key",
                "Keys under 1024 bits are factorable with modest effort and are "
                "rejected or ignored by major receivers. A signature anyone can "
                "forge is worse than none.",
                "Rotate to a 2048-bit key in your provider (new selector, publish, "
                "switch signing, retire the old selector after a week).",
                15, evidence=f"{where}: {bits}-bit RSA",
            ))
        elif bits < 2048:
            report.add(Finding(
                "dkim_key_1024", "dkim", "medium",
                f"DKIM selector '{selector}' uses a {bits}-bit RSA key (2048 is the current floor)",
                "1024-bit DKIM still verifies, but it is below NIST and receiver "
                "guidance and several providers now default to — or require — 2048. "
                "It is the kind of thing that quietly becomes a rejection one "
                "policy change from now.",
                "Rotate to 2048 bits: most providers have a one-click '2048-bit' "
                "option (Google Workspace: Apps → Gmail → Authenticate email). "
                "Publish under a new selector if yours does not.",
                6, evidence=f"{where}: {bits}-bit RSA",
            ))
        else:
            report.ok(f"DKIM selector '{selector}' publishes a {bits}-bit RSA key.")


# --------------------------------------------------------------------------
# MX, address records, alignment
# --------------------------------------------------------------------------

def check_domain(report: Report, resolver: Resolver, domain: str) -> None:
    mx = sorted(resolver.query(domain, "MX"), key=lambda r: r["preference"])
    report.records["mx"] = mx
    null_mx = len(mx) == 1 and mx[0]["preference"] == 0 and mx[0]["exchange"] in ("", ".")
    if null_mx:
        report.add(Finding(
            "mx_null", "domain", "high", "Null MX (0 .) — this domain declares it accepts no mail",
            "RFC 7505 null MX is correct for a domain that never sends or receives. "
            "For a sending domain it is a problem: replies and bounce handling have "
            "nowhere to go, and receivers read 'sends but refuses mail' as a "
            "disposable-domain signal.",
            "If this domain sends, replace the null MX with your mailbox provider's "
            "MX records. Keep null MX only on domains that truly never do email.",
            10, evidence="0 .",
        ))
    elif not mx:
        report.add(Finding(
            "mx_missing", "domain", "high", "No MX records",
            "A sending domain with no MX cannot receive replies, bounces addressed "
            "to it, or abuse/postmaster mail. Filters notice: legitimate senders "
            "are reachable, throwaway cold-email domains often are not. Several "
            "receivers also check that the From domain can receive mail at all.",
            "Add your mailbox provider's MX records (Google Workspace, Microsoft 365, "
            "Zoho, Fastmail...). Even a single monitored mailbox beats none. If the "
            "domain genuinely never does email, publish a null MX (0 .) instead.",
            10,
        ))
    else:
        report.ok("MX records present: " + ", ".join(
            f"{r['preference']} {r['exchange']}" for r in mx) + ".")
        for record in mx:
            host = record["exchange"]
            if not host or not resolver.known(host):
                continue
            if resolver.query(host, "CNAME"):
                report.add(Finding(
                    "mx_points_at_cname", "domain", "medium",
                    f"MX host {host} is a CNAME",
                    "RFC 2181 §10.3 forbids MX targets that are CNAMEs. Most senders "
                    "cope; some do not, and the ones that do not are the ones whose "
                    "replies you will never see.",
                    f"Point the MX at a hostname with A/AAAA records of its own, "
                    f"not at the alias {host}.",
                    5, evidence=f"{record['preference']} {host}",
                ))
            elif not resolver.query(host, "A") and not resolver.query(host, "AAAA"):
                report.add(Finding(
                    "mx_host_no_address", "domain", "medium",
                    f"MX host {host} has no A or AAAA record",
                    "The MX points at a name that does not resolve to an address, so "
                    "inbound mail to this domain fails even though an MX exists.",
                    "Fix the hostname (typo?) or publish the missing A/AAAA record.",
                    5, evidence=f"{record['preference']} {host}",
                ))

    addresses = resolver.query(domain, "A") + resolver.query(domain, "AAAA")
    report.records["a"] = addresses
    if not addresses:
        report.add(Finding(
            "domain_no_website", "domain", "medium", "Domain root has no A/AAAA record (no website)",
            "A domain that sends email but resolves to nothing in a browser looks "
            "disposable — to filters that check, and to every prospect who pastes "
            "it into a browser before replying. Cold-email domains get judged on "
            "exactly this.",
            "Point the root at a real page: your main site, or at minimum a redirect "
            "to it with the company name on it. One A record and a redirect rule.",
            5,
        ))
    else:
        report.ok(f"Domain root resolves ({', '.join(addresses)}).")


def check_alignment(report: Report, resolver: Resolver, domain: str,
                    mail_from: str, dmarc_tags: dict) -> None:
    """Will SPF on the envelope sender align with the From domain?"""
    mail_from = normalise(mail_from)
    report.records["mail_from"] = mail_from
    strict = dmarc_tags.get("aspf", "").lower() == "s"
    aligned = (mail_from == domain if strict
               else organisational_domain(mail_from) == organisational_domain(domain))
    if not aligned:
        report.add(Finding(
            "spf_alignment_fail", "domain", "high",
            f"Envelope sender {mail_from} does not align with {domain}",
            ("DMARC here is aspf=s (strict), so the envelope/Return-Path domain must "
             f"be exactly {domain}." if strict else
             f"Relaxed alignment needs the same organisational domain; {mail_from} "
             f"and {domain} are different ones.")
            + " SPF can pass perfectly and still contribute nothing to DMARC — "
              "alignment, not the pass, is what counts. This is the usual story "
              "when a tool sends from its own bounce domain.",
            f"Set a custom Return-Path / bounce domain on a subdomain you control "
            f"(e.g. bounce.{domain}) in the sending tool, publish SPF there, and "
            "make sure DKIM signs with d=" + domain + " as the second leg.",
            10, evidence=f"From: {domain}  Return-Path: {mail_from}",
        ))
        return
    report.ok(f"Envelope sender {mail_from} aligns with {domain} "
              f"({'strict' if strict else 'relaxed'} SPF alignment).")
    if mail_from != domain and resolver.known(mail_from) and not spf_records(resolver, mail_from):
        report.add(Finding(
            "mail_from_no_spf", "domain", "high",
            f"Aligned bounce domain {mail_from} publishes no SPF record",
            "SPF is checked on the envelope sender, not the From domain. The "
            "subdomain aligns, but with no v=spf1 record of its own there is "
            "nothing to pass — SPF records are not inherited from the parent.",
            f"Publish the sending tool's SPF (usually one include:) at {mail_from}, "
            "ending in -all.",
            8,
        ))


def audit(domain: str, resolver: Resolver, selectors: list[str] | None = None,
          mail_from: str | None = None) -> Report:
    domain = normalise(domain)
    report = Report(domain=domain, source=resolver.source)
    check_spf(report, resolver, domain)
    dmarc_tags = check_dmarc(report, resolver, domain)
    check_dkim(report, resolver, domain, selectors)
    check_domain(report, resolver, domain)
    if mail_from:
        check_alignment(report, resolver, domain, mail_from, dmarc_tags)
    return report
