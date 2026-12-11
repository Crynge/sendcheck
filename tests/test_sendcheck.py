"""Offline tests for sendcheck. No network, no keys, no installs.

DNS comes from FixtureResolver dicts (and one hand-built wire packet for the
live client's parser); the optional AI layer is exercised with a fake
transport and placeholder keys only.
"""

import contextlib
import copy
import io
import json
import socket
import struct
import threading
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sendcheck.checks import (  # noqa: E402
    audit, count_spf_lookups, organisational_domain, rsa_key_bits, valid_domain,
)
from sendcheck.cli import main  # noqa: E402
from sendcheck.llm import LLMConfig, LLMError, explain  # noqa: E402
from sendcheck.resolver import (  # noqa: E402
    FixtureResolver, LiveResolver, ResolverError, build_query, parse_response,
)

ROOT = Path(__file__).resolve().parents[1]


def _example_key(filename, name):
    data = json.loads((ROOT / "examples" / filename).read_text())
    return data["records"][name]["TXT"][0].split("p=", 1)[1]


KEY_1024 = _example_key("broken-domain.json", "google._domainkey.acme-outreach.example")
KEY_2048 = _example_key("healthy-domain.json", "google._domainkey.acme-mail.example")

HEALTHY = {
    "example.com": {
        "TXT": ["v=spf1 include:_spf.provider.example -all"],
        "MX": [{"preference": 10, "exchange": "mail.example.com"}],
        "A": ["203.0.113.10"],
    },
    "_spf.provider.example": {"TXT": ["v=spf1 ip4:203.0.113.0/24 -all"]},
    "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]},
    "google._domainkey.example.com": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]},
    "mail.example.com": {"A": ["203.0.113.11"]},
}


def run(records=None, domain="example.com", **kwargs):
    return audit(domain, FixtureResolver(copy.deepcopy(records or HEALTHY)), **kwargs)


def ids(report):
    return {f.id for f in report.findings}


def mutated(fn):
    records = copy.deepcopy(HEALTHY)
    fn(records)
    return records


class TestHealthyAndScoring(unittest.TestCase):
    def test_healthy_domain_scores_100_with_no_findings(self):
        report = run()
        self.assertEqual(report.findings, [])
        self.assertEqual((report.score, report.grade), (100, "A"))
        self.assertTrue(report.passes)

    def test_category_scores_always_sum_to_headline(self):
        report = run(mutated(lambda r: r["example.com"].update(
            TXT=["v=spf1 +all"], MX=[], A=[])))
        self.assertEqual(report.score,
                         sum(c["score"] for c in report.category_scores().values()))
        self.assertGreaterEqual(report.category_scores()["spf"]["score"], 0)

    def test_findings_sorted_worst_first(self):
        report = run({"example.com": {"TXT": ["v=spf1 ?all"]}})
        severities = [f.severity for f in report.sorted_findings]
        self.assertEqual(severities, sorted(
            severities, key=["critical", "high", "medium", "low"].index))

    def test_every_finding_has_a_fix(self):
        report = run({"example.com": {}})
        self.assertTrue(report.findings)
        for finding in report.findings:
            self.assertTrue(finding.fix.strip(), finding.id)
            self.assertTrue(finding.detail.strip(), finding.id)


class TestSPF(unittest.TestCase):
    def test_missing(self):
        report = run(mutated(lambda r: r["example.com"].update(TXT=["google-site-verification=x"])))
        self.assertIn("spf_missing", ids(report))
        self.assertEqual(report.category_scores()["spf"]["score"], 0)

    def test_multiple_records_is_critical(self):
        report = run(mutated(lambda r: r["example.com"].update(
            TXT=["v=spf1 include:a.example -all", "v=spf1 include:b.example -all"])))
        finding = next(f for f in report.findings if f.id == "spf_multiple")
        self.assertEqual(finding.severity, "critical")

    def test_plus_all_and_bare_all(self):
        for ending in ("+all", "all"):
            report = run(mutated(lambda r, e=ending: r["example.com"].update(
                TXT=[f"v=spf1 include:_spf.provider.example {e}"])))
            self.assertIn("spf_plus_all", ids(report), ending)

    def test_neutral_and_missing_all(self):
        report = run(mutated(lambda r: r["example.com"].update(TXT=["v=spf1 mx ?all"])))
        self.assertIn("spf_neutral_all", ids(report))
        report = run(mutated(lambda r: r["example.com"].update(TXT=["v=spf1 mx"])))
        self.assertIn("spf_no_all", ids(report))

    def test_lookup_limit_counts_nested_includes(self):
        records = copy.deepcopy(HEALTHY)
        # 4 direct includes, each nesting 2 more = 12 lookups total.
        records["example.com"]["TXT"] = [
            "v=spf1 " + " ".join(f"include:p{i}.example" for i in range(4)) + " -all"]
        for i in range(4):
            records[f"p{i}.example"] = {"TXT": [
                f"v=spf1 include:p{i}a.example include:p{i}b.example -all"]}
            for suffix in "ab":
                records[f"p{i}{suffix}.example"] = {"TXT": ["v=spf1 ip4:203.0.113.1 -all"]}
        report = run(records)
        self.assertIn("spf_too_many_lookups", ids(report))
        self.assertEqual(report.records["spf_lookups"], 12)

    def test_near_limit_warns_but_passes_gate(self):
        records = mutated(lambda r: r["example.com"].update(TXT=[
            "v=spf1 " + " ".join(f"include:x{i}.example" for i in range(9)) + " -all"]))
        report = run(records)
        self.assertIn("spf_lookups_near_limit", ids(report))
        self.assertNotIn("spf_too_many_lookups", ids(report))

    def test_unresolved_fixture_includes_are_a_lower_bound_not_void(self):
        result = count_spf_lookups("v=spf1 include:not-in-fixture.example mx a -all",
                                   FixtureResolver({}))
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["unresolved"], ["not-in-fixture.example"])
        self.assertEqual(result["void"], [])

    def test_void_include_and_cycle_and_ptr(self):
        records = mutated(lambda r: (
            r["example.com"].update(TXT=["v=spf1 include:empty.example ptr -all"]),
            r.update({"empty.example": {"TXT": ["hello"]}})))
        self.assertTrue({"spf_void_include", "spf_ptr"} <= ids(run(records)))

        records = mutated(lambda r: (
            r["example.com"].update(TXT=["v=spf1 include:loop.example -all"]),
            r.update({"loop.example": {"TXT": ["v=spf1 include:example.com -all"]}})))
        self.assertIn("spf_include_cycle", ids(run(records)))

    def test_broad_ip_range_is_plus_all_in_disguise(self):
        report = run(mutated(lambda r: r["example.com"].update(
            TXT=["v=spf1 ip4:0.0.0.0/0 -all"])))
        self.assertIn("spf_broad_ip_range", ids(report))

    def test_redirect_with_all_is_flagged(self):
        report = run(mutated(lambda r: r["example.com"].update(
            TXT=["v=spf1 redirect=_spf.provider.example -all"])))
        self.assertIn("spf_redirect_ignored", ids(report))


class TestDMARC(unittest.TestCase):
    def test_missing(self):
        report = run(mutated(lambda r: r.pop("_dmarc.example.com")))
        self.assertIn("dmarc_missing", ids(report))
        self.assertEqual(report.category_scores()["dmarc"]["score"], 0)

    def test_multiple(self):
        report = run(mutated(lambda r: r["_dmarc.example.com"].update(TXT=[
            "v=DMARC1; p=reject; rua=mailto:d@example.com", "v=DMARC1; p=none"])))
        self.assertIn("dmarc_multiple", ids(report))

    def test_policy_none_and_no_rua(self):
        report = run(mutated(lambda r: r["_dmarc.example.com"].update(
            TXT=["v=DMARC1; p=none;"])))
        self.assertTrue({"dmarc_policy_none", "dmarc_no_rua"} <= ids(report))

    def test_pct_and_subdomain_exemption(self):
        report = run(mutated(lambda r: r["_dmarc.example.com"].update(TXT=[
            "v=DMARC1; p=reject; sp=none; pct=25; rua=mailto:d@example.com"])))
        self.assertTrue({"dmarc_pct_partial", "dmarc_subdomain_none"} <= ids(report))
        report = run(mutated(lambda r: r["_dmarc.example.com"].update(TXT=[
            "v=DMARC1; p=reject; pct=0; rua=mailto:d@example.com"])))
        self.assertIn("dmarc_pct_zero", ids(report))

    def test_invalid_policy_and_rua_without_mailto(self):
        report = run(mutated(lambda r: r["_dmarc.example.com"].update(
            TXT=["v=DMARC1; p=block; rua=dmarc@example.com"])))
        self.assertTrue({"dmarc_bad_policy", "dmarc_rua_not_mailto"} <= ids(report))

    def test_external_rua_authorisation(self):
        base = mutated(lambda r: r["_dmarc.example.com"].update(TXT=[
            "v=DMARC1; p=reject; rua=mailto:reports@processor.example"]))
        # Authorisation name present but empty -> reports are being dropped.
        records = copy.deepcopy(base)
        records["example.com._report._dmarc.processor.example"] = {"TXT": []}
        self.assertIn("dmarc_rua_external_unauthorised", ids(run(records)))
        # Authorised -> clean. Absent from fixture -> honest "unverified".
        records["example.com._report._dmarc.processor.example"] = {"TXT": ["v=DMARC1;"]}
        self.assertEqual(run(records).findings, [])
        self.assertIn("dmarc_rua_external_unverified", ids(run(base)))


class TestDKIM(unittest.TestCase):
    def test_rsa_key_bits_reads_the_modulus(self):
        self.assertEqual(rsa_key_bits(KEY_1024), 1024)
        self.assertEqual(rsa_key_bits(KEY_2048), 2048)
        self.assertIsNone(rsa_key_bits("not-base64!!"))
        self.assertIsNone(rsa_key_bits("aGVsbG8="))  # valid b64, not a key

    def test_1024_bit_key_flagged(self):
        report = run(mutated(lambda r: r["google._domainkey.example.com"].update(
            TXT=[f"v=DKIM1; k=rsa; p={KEY_1024}"])))
        self.assertIn("dkim_key_1024", ids(report))

    def test_no_selector_found_is_honest_about_probing(self):
        report = run(mutated(lambda r: r.pop("google._domainkey.example.com")))
        finding = next(f for f in report.findings if f.id == "dkim_not_found")
        self.assertIn("not proof", finding.detail)
        self.assertIn("--selector", finding.fix)

    def test_named_selector_missing_is_critical(self):
        report = run(selectors=["ses2026"])
        finding = next(f for f in report.findings if f.id == "dkim_missing")
        self.assertEqual(finding.severity, "critical")

    def test_revoked_testing_and_unparseable(self):
        for record, expected in (
            ("v=DKIM1; k=rsa; p=", "dkim_key_revoked"),
            (f"v=DKIM1; k=rsa; t=y; p={KEY_2048}", "dkim_testing_mode"),
            ("v=DKIM1; k=rsa; p=aGVsbG8=", "dkim_key_unparseable"),
        ):
            report = run(mutated(lambda r, rec=record:
                                 r["google._domainkey.example.com"].update(TXT=[rec])))
            self.assertIn(expected, ids(report), record)

    def test_explicit_selector_found(self):
        records = mutated(lambda r: r.update({
            "ses2026._domainkey.example.com": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]}}))
        report = run(records, selectors=["ses2026"])
        self.assertEqual(report.findings, [])
        self.assertIn("ses2026", report.records["dkim"])


class TestDomainAndAlignment(unittest.TestCase):
    def test_missing_mx_and_website(self):
        report = run(mutated(lambda r: r["example.com"].update(MX=[], A=[])))
        self.assertTrue({"mx_missing", "domain_no_website"} <= ids(report))

    def test_null_mx(self):
        report = run(mutated(lambda r: r["example.com"].update(MX=["0 ."])))
        self.assertIn("mx_null", ids(report))

    def test_mx_cname_and_dead_host(self):
        records = mutated(lambda r: r["mail.example.com"].update(
            CNAME=["real.example.net"], A=[]))
        self.assertIn("mx_points_at_cname", ids(run(records)))
        records = mutated(lambda r: r.update({"mail.example.com": {}}))
        self.assertIn("mx_host_no_address", ids(run(records)))

    def test_alignment_relaxed_strict_and_foreign(self):
        records = mutated(lambda r: r.update({
            "bounce.example.com": {"TXT": ["v=spf1 include:_spf.provider.example -all"]}}))
        self.assertEqual(run(records, mail_from="bounce.example.com").findings, [])
        self.assertIn("spf_alignment_fail",
                      ids(run(records, mail_from="bounces.sendtool.example")))
        strict = copy.deepcopy(records)
        strict["_dmarc.example.com"]["TXT"] = [
            "v=DMARC1; p=reject; aspf=s; rua=mailto:d@example.com"]
        self.assertIn("spf_alignment_fail",
                      ids(run(strict, mail_from="bounce.example.com")))

    def test_aligned_bounce_domain_without_spf(self):
        records = mutated(lambda r: r.update({"bounce.example.com": {"TXT": []}}))
        self.assertIn("mail_from_no_spf", ids(run(records, mail_from="bounce.example.com")))

    def test_organisational_domain_and_validation(self):
        self.assertEqual(organisational_domain("bounce.mail.example.co.uk"), "example.co.uk")
        self.assertEqual(organisational_domain("a.b.example.com"), "example.com")
        self.assertTrue(valid_domain("acme-outreach.example"))
        for bad in ("https://example.com", "example", "exa mple.com", "-bad.com", ""):
            self.assertFalse(valid_domain(bad), bad)


class TestResolver(unittest.TestCase):
    def test_fixture_string_mx_and_case(self):
        resolver = FixtureResolver({"records": {"Example.COM.": {"mx": ["10 Mail.Example.com"]}}})
        self.assertEqual(resolver.query("example.com", "MX"),
                         [{"preference": 10, "exchange": "mail.example.com"}])
        self.assertTrue(resolver.known("example.com"))
        self.assertFalse(resolver.known("elsewhere.example"))
        self.assertEqual(resolver.query("elsewhere.example", "TXT"), [])

    def test_fixture_errors_are_clear(self):
        with self.assertRaises(ResolverError):
            FixtureResolver.from_file("/nope/missing.json")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json")
            with self.assertRaises(ResolverError):
                FixtureResolver.from_file(bad)

    def test_dns_wire_format_round_trip(self):
        # Hand-build a response: question + TXT (split strings, compressed
        # name) + MX, and check the live client's parser reads it exactly.
        def name_wire(name):
            return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"

        query = build_query("example.com", "TXT", 0x1234)
        question = query[12:]
        txt = b"v=spf1 include:_spf.example -all"
        rdata_txt = bytes([10]) + txt[:10] + bytes([len(txt) - 10]) + txt[10:]
        rdata_mx = struct.pack("!H", 10) + name_wire("mail.example.com")
        answers = b""
        for rtype, rdata in ((16, rdata_txt), (15, rdata_mx)):
            answers += (b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 300, len(rdata)) + rdata)
        packet = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + question + answers
        rcode, truncated, parsed = parse_response(packet)
        self.assertEqual((rcode, truncated), (0, False))
        self.assertIn(("example.com", "TXT", txt.decode()), parsed)
        self.assertIn(("example.com", "MX",
                       {"preference": 10, "exchange": "mail.example.com"}), parsed)



class TestLiveResolverAgainstLocalServer(unittest.TestCase):
    """The live UDP client, end to end, against a DNS server on localhost.

    CI and sandboxes often block outbound port 53; this proves the wire
    code, CNAME following, and NXDOMAIN handling without any of that.
    """

    def test_udp_query_cname_and_nxdomain(self):
        def name_wire(name):
            return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"

        zones = {
            ("example.com", 16): [(16, bytes([21]) + b"v=spf1 mx -all extra!")],
            ("google._domainkey.example.com", 16): [(5, name_wire("dkim.provider.example"))],
            ("dkim.provider.example", 16): [(16, bytes([12]) + b"v=DKIM1; p=x")],
        }
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    packet, addr = server.recvfrom(65535)
                except OSError:
                    return
                qid = packet[:2]
                offset, labels = 12, []
                while packet[offset]:
                    n = packet[offset]
                    labels.append(packet[offset + 1:offset + 1 + n].decode())
                    offset += 1 + n
                qtype = struct.unpack("!H", packet[offset + 1:offset + 3])[0]
                question = packet[12:offset + 5]
                answers = zones.get((".".join(labels), qtype))
                if answers is None:
                    reply = qid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + question
                else:
                    body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 300, len(d)) + d
                                    for t, d in answers)
                    reply = (qid + struct.pack("!HHHHH", 0x8180, 1, len(answers), 0, 0)
                             + question + body)
                server.sendto(reply, addr)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            resolver = LiveResolver(server="127.0.0.1", port=server.getsockname()[1],
                                    timeout=2, retries=0)
            try:
                txt = resolver.query("example.com", "TXT")
            except ResolverError as exc:
                if "Operation not permitted" in str(exc) or "Permission denied" in str(exc):
                    self.skipTest("sandbox forbids UDP sockets; this runs in CI")
                raise
            self.assertEqual(txt, ["v=spf1 mx -all extra!"])
            # DKIM CNAME delegation is followed transparently.
            self.assertEqual(resolver.query("google._domainkey.example.com", "TXT"),
                             ["v=DKIM1; p=x"])
            self.assertEqual(resolver.query("missing.example.com", "TXT"), [])  # NXDOMAIN
        finally:
            stop.set()
            server.close()


class TestCLI(unittest.TestCase):
    def _main(self, argv, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_broken_example_json_and_gates(self):
        fixture = str(ROOT / "examples" / "broken-domain.json")
        code, out, _ = self._main(["check", "acme-outreach.example",
                                   "--fixture", fixture, "--json"])
        self.assertEqual(code, 0)  # no gate set
        payload = json.loads(out)
        self.assertEqual(payload["score"], 40)
        self.assertIn("spf_plus_all", {f["id"] for f in payload["findings"]})
        self.assertEqual(self._main(["check", "acme-outreach.example", "--fixture",
                                     fixture, "--fail-on", "high"])[0], 1)
        self.assertEqual(self._main(["check", "acme-outreach.example", "--fixture",
                                     fixture, "--min-score", "80"])[0], 1)
        self.assertEqual(self._main(["check", "acme-outreach.example", "--fixture",
                                     fixture, "--min-score", "40"])[0], 0)

    def test_healthy_example_passes_strict_gate(self):
        code, out, _ = self._main([
            "check", "acme-mail.example", "--fixture",
            str(ROOT / "examples" / "healthy-domain.json"),
            "--mail-from", "bounce.acme-mail.example",
            "--fail-on", "low", "--min-score", "100"])
        self.assertEqual(code, 0)
        self.assertIn("100/100 (A)", out)

    def test_multiple_domains_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "both.json"
            merged = {}
            for name in ("broken-domain.json", "healthy-domain.json"):
                merged.update(json.loads((ROOT / "examples" / name).read_text())["records"])
            fixture.write_text(json.dumps({"records": merged}))
            code, out, _ = self._main(["check", "acme-outreach.example",
                                       "acme-mail.example", "--fixture", str(fixture),
                                       "--json"])
            self.assertEqual(code, 0)
            self.assertEqual([r["score"] for r in json.loads(out)["results"]], [40, 100])
            code, out, _ = self._main(["check", "acme-mail.example", "--fixture",
                                       str(fixture), "--format", "markdown"])
            self.assertIn("# sendcheck — acme-mail.example", out)

    def test_dump_fixture_reaudits_identically(self):
        with tempfile.TemporaryDirectory() as tmp:
            dumped = str(Path(tmp) / "dump.json")
            self._main(["check", "acme-mail.example", "--fixture",
                        str(ROOT / "examples" / "healthy-domain.json"),
                        "--dump-fixture", dumped, "--json"])
            code, out, _ = self._main(["check", "acme-mail.example",
                                       "--fixture", dumped, "--json"])
            self.assertEqual((code, json.loads(out)["score"]), (0, 100))

    def test_bad_inputs_exit_2(self):
        self.assertEqual(self._main(["check", "https://example.com"])[0], 2)
        self.assertEqual(self._main(["check", "example.com",
                                     "--fixture", "/nope.json"])[0], 2)
        self.assertEqual(self._main(["check", "a.example", "b.example",
                                     "--mail-from", "x.example"])[0], 2)


class TestOptionalAI(unittest.TestCase):
    """BYOK layer: no key = full audit + one line; fake transport otherwise."""

    def _main(self, argv, **kwargs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(argv, **kwargs)
        return code, out.getvalue()

    def test_no_key_skips_with_one_line_and_same_exit_code(self):
        argv = ["check", "acme-outreach.example", "--fixture",
                str(ROOT / "examples" / "broken-domain.json"), "--explain"]
        code, out = self._main(argv, environ={})
        self.assertEqual(code, 0)
        self.assertIn("40/100", out)                      # audit ran in full
        self.assertEqual(out.count("AI summary skipped"), 1)
        code, out = self._main(argv + ["--json"], environ={})
        payload = json.loads(out)
        self.assertIsNone(payload["ai_explanation"])
        self.assertIn("no API key", payload["ai_note"])

    def test_config_precedence_and_ollama_defaults(self):
        config = LLMConfig.from_env(environ={"OPENAI_API_KEY": "placeholder-openai"})
        self.assertEqual(config.api_key, "placeholder-openai")
        config = LLMConfig.from_env(environ={
            "OPENAI_API_KEY": "placeholder-openai",
            "SENDCHECK_LLM_API_KEY": "placeholder-sendcheck",
            "SENDCHECK_LLM_BASE_URL": "https://llm.example/v1/",
            "SENDCHECK_LLM_MODEL": "some-model"})
        self.assertEqual((config.api_key, config.base_url, config.model),
                         ("placeholder-sendcheck", "https://llm.example/v1", "some-model"))
        ollama = LLMConfig.from_env(provider="ollama", environ={})
        self.assertTrue(ollama.available)  # local model needs no key
        self.assertEqual(ollama.base_url, "http://localhost:11434/v1")
        self.assertFalse(LLMConfig.from_env(environ={}).available)

    def test_explain_with_fake_transport(self):
        seen = {}

        def fake(url, headers, payload):
            seen.update(url=url, headers=headers, payload=payload)
            return {"choices": [{"message": {"content": "Your SPF lets anyone send as you.\n1. Fix +all."}}]}

        code, out = self._main(
            ["check", "acme-outreach.example", "--fixture",
             str(ROOT / "examples" / "broken-domain.json"), "--explain"],
            environ={"SENDCHECK_LLM_API_KEY": "placeholder-key"},
            llm_transport=fake)
        self.assertEqual(code, 0)
        self.assertIn("Client-ready summary", out)
        self.assertIn("Your SPF lets anyone", out)
        self.assertTrue(seen["url"].endswith("/chat/completions"))
        self.assertEqual(seen["headers"]["Authorization"], "Bearer placeholder-key")
        # The model sees the findings JSON and an instruction not to invent.
        self.assertIn("spf_plus_all", seen["payload"]["messages"][1]["content"])
        self.assertIn("never invent", seen["payload"]["messages"][0]["content"])

    def test_ollama_path_needs_no_key(self):
        def fake(url, headers, payload):
            self.assertTrue(url.startswith("http://localhost:11434/v1/"))
            return {"choices": [{"message": {"content": "Local summary."}}]}

        code, out = self._main(
            ["check", "acme-mail.example", "--fixture",
             str(ROOT / "examples" / "healthy-domain.json"),
             "--explain", "--llm", "ollama"],
            environ={}, llm_transport=fake)
        self.assertEqual(code, 0)
        self.assertIn("Local summary.", out)

    def test_llm_failure_never_breaks_the_audit(self):
        def boom(url, headers, payload):
            raise LLMError("endpoint down")

        code, out = self._main(
            ["check", "acme-mail.example", "--fixture",
             str(ROOT / "examples" / "healthy-domain.json"), "--explain"],
            environ={"SENDCHECK_LLM_API_KEY": "placeholder-key"}, llm_transport=boom)
        self.assertEqual(code, 0)
        self.assertIn("100/100", out)
        self.assertIn("AI summary unavailable", out)
        with self.assertRaises(LLMError):
            explain([{}], LLMConfig(api_key="placeholder-key"),
                    transport=lambda *a: {"unexpected": True})


if __name__ == "__main__":
    unittest.main()
