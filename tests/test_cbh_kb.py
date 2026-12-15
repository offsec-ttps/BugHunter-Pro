import gzip
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from cbh import kb

DOCS = [
    {"uid": "hackerone_reddelexc:111", "source": "hackerone_reddelexc", "kind": "report",
     "title": "Blind SSRF in webhook tester", "url": "hackerone.com/reports/111",
     "tags": "Server-Side Request Forgery (SSRF);acme;bounty=500.0", "text": "Blind SSRF in webhook tester"},
    {"uid": "hackerone_fulltext:111", "source": "hackerone_fulltext", "kind": "report",
     "title": "Blind SSRF in webhook tester", "url": "https://hackerone.com/reports/111",
     "tags": "Server-Side Request Forgery (SSRF);acme",
     "text": "## Summary\nThe webhook tester fetches any URL.\n## Fix\nAllowlist destinations."},
    {"uid": "cvelist:CVE-2021-44228", "source": "cvelist", "kind": "cve",
     "title": "CVE-2021-44228: Apache Log4j2 JNDI lookup", "url": "https://www.cve.org/CVERecord?id=CVE-2021-44228",
     "tags": "CWE-502", "text": "JNDI features do not protect against attacker controlled endpoints"},
    {"uid": "exploitdb:50592", "source": "exploitdb", "kind": "exploit",
     "title": "Apache Log4j 2 - 'Log4Shell' RCE (CVE-2021-44228)", "url": "https://www.exploit-db.com/exploits/50592",
     "tags": "java;remote", "text": "CVE-2021-44228 remote code execution"},
    {"uid": "blog:x", "source": "blog_infosecwriteups", "kind": "writeup",
     "title": "Log4Shell notes", "url": "https://blog.example/log4shell",
     "tags": "", "text": "CVE-2021-44228 walkthrough"},
    {"uid": "sigma:jndi", "source": "sigma", "kind": "detection",
     "title": "Sigma: JNDIExploit Pattern", "url": "https://github.com/SigmaHQ/sigma/x.yml",
     "tags": "attack.t1190", "techniques": ["T1190"], "text": "Detects CVE-2021-44228 exploitation strings"},
]


class KbTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        src = os.path.join(cls.tmp.name, "kb.jsonl.gz")
        with gzip.open(src, "wt", encoding="utf-8") as fh:
            for d in DOCS:
                fh.write(json.dumps(d) + "\n")
        cls.db = os.path.join(cls.tmp.name, "kb.sqlite")
        cls.count = kb.build_index(src, cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_index_loads_every_document(self):
        self.assertEqual(self.count, 6)
        self.assertFalse(os.path.exists(self.db + ".tmp"))

    def test_search_falls_back_to_any_term(self):
        hits = kb.search("webhook nonexistentword", kind="report", db_path=self.db)
        self.assertEqual({h["uid"] for h in hits}, {"hackerone_reddelexc:111", "hackerone_fulltext:111"})

    def test_search_survives_fts_syntax_in_user_input(self):
        hits = kb.search('ssrf" OR - : (', db_path=self.db)
        self.assertTrue(hits)

    def test_read_by_report_id_returns_the_longest_feed(self):
        for ref in ("111", "hackerone.com/reports/111", "https://hackerone.com/reports/111"):
            doc = kb.read(ref, db_path=self.db)
            self.assertEqual(doc["source"], "hackerone_fulltext", ref)
            self.assertIn("Allowlist destinations", doc["body"])

    def test_read_truncates_long_bodies(self):
        doc = kb.read("hackerone_fulltext:111", max_chars=10, db_path=self.db)
        self.assertTrue(doc["body"].startswith("## Summary"))
        self.assertIn("truncated at 10 chars", doc["body"])

    def test_cve_lists_own_record_then_exploits_first(self):
        res = kb.cve("cve-2021-44228", db_path=self.db)
        self.assertEqual([r["uid"] for r in res["records"]], ["cvelist:CVE-2021-44228"])
        kinds = [r["kind"] for r in res["referenced_by"]]
        self.assertEqual(kinds, ["exploit", "detection", "writeup"])

    def test_cve_rejects_non_cve_input(self):
        with self.assertRaises(SystemExit):
            kb.cve("log4shell", db_path=self.db)

    def test_missing_index_is_a_clear_error(self):
        with self.assertRaises(SystemExit) as ctx:
            kb.search("x", db_path=os.path.join(self.tmp.name, "absent.sqlite"))
        self.assertIn("cbh kb index", str(ctx.exception))

    def test_cli_search_prints_hits(self):
        import argparse
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = kb.cmd_kb(argparse.Namespace(db=self.db, kb_command="search", query=["webhook"],
                                              kind=None, source=None, limit=5, json=False))
        self.assertEqual(rc, 0)
        self.assertIn("Blind SSRF in webhook tester", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
