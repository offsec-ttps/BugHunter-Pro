import gzip
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "research", "kb"))
sys.path.insert(0, os.path.join(ROOT, "research", "reports"))

import harvest_kb  # noqa: E402
import kb_common as K  # noqa: E402
import kb_evidence  # noqa: E402

BODY = ("## Summary\nThe export endpoint loops over every nested object.\n"
        "## Steps To Reproduce\n1. Send a body nested 10000 levels deep.\n"
        "## Impact\nOne request pins a worker CPU for minutes.\n"
        "## Fix\nLimit nesting depth to 32 and cap request size.\n" + "x" * 600)

DOCS = [
    {"uid": "hackerone_reddelexc:900", "source": "hackerone_reddelexc", "kind": "report",
     "title": "DoS via deeply nested JSON", "url": "hackerone.com/reports/900",
     "tags": "Uncontrolled Resource Consumption;acme;bounty=1,500.0", "text": "DoS via deeply nested JSON"},
    {"uid": "hackerone_hf:900", "source": "hackerone_hf", "kind": "report",
     "title": "DoS via deeply nested JSON", "url": "https://hackerone.com/reports/900",
     "tags": "Uncontrolled Resource Consumption;acme;severity=high", "text": BODY},
    {"uid": "hackerone_hf:901", "source": "hackerone_hf", "kind": "report",
     "title": "Reflected XSS in search", "url": "https://hackerone.com/reports/901",
     "tags": "Cross-site Scripting (XSS) - Reflected;acme", "text": "short"},
    {"uid": "pentesterland_writeups:a", "source": "pentesterland_writeups", "kind": "report",
     "title": "ReDoS in a markdown parser", "url": "https://blog.example/redos",
     "tags": "DoS;bounty=-", "text": "catastrophic backtracking"},
    {"uid": "cvelist:CVE-2024-0001", "source": "cvelist", "kind": "cve",
     "title": "CVE-2024-0001: regex denial of service in parser", "url": "https://www.cve.org/x",
     "tags": "CWE-1333", "text": "ReDoS"},
    {"uid": "cisa_kev:CVE-2024-0001", "source": "cisa_kev", "kind": "cve",
     "title": "KEV CVE-2024-0001: Parser DoS", "url": "https://www.cve.org/x", "published": "2024-05-01",
     "tags": "Vendor;ransomware=Unknown", "text": ""},
    {"uid": "sigma:1", "source": "sigma", "kind": "detection", "title": "Sigma: Flood of requests",
     "url": "https://github.com/SigmaHQ/sigma/1.yml", "tags": "attack.impact;attack.t1499",
     "techniques": ["T1499"], "text": "denial of service flood"},
]


class KbPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.kb = os.path.join(cls.tmp.name, "kb.jsonl.gz")
        with gzip.open(cls.kb, "wt", encoding="utf-8") as fh:
            for d in DOCS:
                fh.write(json.dumps(d) + "\n")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_merge_folds_feeds_into_one_record(self):
        recs = K.merge_hackerone(K.iter_kb(self.kb, kinds={"report"}))
        r = recs["900"]
        self.assertEqual(r["url"], "https://hackerone.com/reports/900")
        self.assertEqual(r["weakness"], "Uncontrolled Resource Consumption")
        self.assertEqual(r["program"], "acme")
        self.assertEqual(r["bounty"], 1500.0)
        self.assertEqual(r["severity"], "high")
        self.assertTrue(r["full"])
        self.assertFalse(recs["901"]["full"])
        self.assertNotIn("pentesterland_writeups:a", recs)

    def test_sections_cut_report_headings(self):
        secs = K.sections(BODY)
        self.assertIn("nested 10000 levels", secs["steps"])
        self.assertIn("pins a worker CPU", secs["impact"])
        self.assertIn("Limit nesting depth", secs["fix"])

    def test_profile_matches_by_weakness_or_title(self):
        p = K.compile_profile("hunt-app-dos")
        recs = K.merge_hackerone(K.iter_kb(self.kb, kinds={"report"}))
        self.assertTrue(K.matches_report(p, recs["900"]))
        self.assertFalse(K.matches_report(p, recs["901"]))

    def test_harvest_writes_the_harvest_h1_shape(self):
        out = os.path.join(self.tmp.name, "raw")
        harvest_kb.main(["--kb", self.kb, "--out", out])
        with open(os.path.join(out, "900.json"), encoding="utf-8") as fh:
            rec = json.load(fh)
        for key in ("id", "url", "title", "severity", "bounty", "cwe", "program", "summary", "body", "source"):
            self.assertIn(key, rec)
        self.assertEqual(rec["cwe"], "Uncontrolled Resource Consumption")
        self.assertTrue(rec["body"])
        self.assertEqual(len([f for f in os.listdir(out) if f.startswith("pl-")]), 1)
        import classify_reports
        hay = " ".join(str(rec.get(k) or "") for k in ("title", "cwe", "summary"))
        first = next(skill for skill, rx in classify_reports.COMPILED if rx.search(hay))
        self.assertEqual(first, "hunt-app-dos")

    def test_evidence_pack_joins_reports_cves_kev_and_sigma(self):
        out = os.path.join(self.tmp.name, "packs")
        kb_evidence.main(["--kb", self.kb, "--skill", "hunt-app-dos", "--out", out])
        with open(os.path.join(out, "hunt-app-dos.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("HackerOne reports in class: **1**", text)
        self.assertIn("https://hackerone.com/reports/900", text)
        self.assertIn("Limit nesting depth", text)
        self.assertIn("ReDoS in a markdown parser", text)
        self.assertIn("CWE-1333 1", text)
        self.assertIn("KEV entries in class: 1", text)
        self.assertIn("Sigma: Flood of requests", text)

    def test_every_profile_is_well_formed(self):
        for name in K.PROFILES:
            p = K.compile_profile(name)
            if not p.get("mode"):
                self.assertTrue(p.get("title_rx"), name)


if __name__ == "__main__":
    unittest.main()
