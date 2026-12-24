import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from domainsift import __main__ as cli, logs, report, simulate


def scan(name, text):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write(text)
        return logs.analyse(p)


class LocalNames(unittest.TestCase):
    def test_local_names_are_skipped_not_scored(self):
        names = [n.replace(".example", end) for n, end in
                 zip(simulate.toy_dga("t", 1, 15), [".local", ".LOCAL.", ".lan", ".internal", ".home.arpa"] * 3)]
        res = scan("a.txt", "\n".join(names))
        self.assertEqual(res.skipped, 15)
        self.assertEqual(res.clients, {})

    def test_check_command_skips_them_too(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["check", "xkqzjwpztr.local"])
        self.assertIn("skipped", out.getvalue())


class Times(unittest.TestCase):
    def times(self, stamps):
        rows = [json.dumps({"ts": t, "id.orig_h": "10.0.0.5", "query": n, "rcode_name": "NXDOMAIN"})
                for t, n in zip(stamps, simulate.toy_dga("t", 1, 15))]
        rows.insert(0, json.dumps({"ts": 1, "id.orig_h": "10.0.0.5", "query": "google.com"}))
        return json.loads(report.as_json(scan("a.json", "\n".join(rows))))["alerts"][0]

    def test_json_says_when_the_odd_lookups_happened(self):
        start = 1793500000           # 2026-11-01 02:26:40 UTC
        for stamps in ([start + i for i in range(15)], [f"2026-11-01T10:26:{40 + i}+08:00" for i in range(15)]):
            a = self.times(stamps)
            self.assertEqual((a["first_seen"], a["last_seen"]), ("2026-11-01T02:26:40+00:00", "2026-11-01T02:26:54+00:00"))

    def test_no_time_in_the_log_gives_an_empty_value(self):
        a = self.times([None] * 15)
        self.assertEqual((a["first_seen"], a["last_seen"]), ("", ""))


if __name__ == "__main__":
    unittest.main()
