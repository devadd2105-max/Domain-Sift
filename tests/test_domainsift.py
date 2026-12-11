import json
import os
import tempfile
import unittest

from domainsift import __main__ as cli, logs, model, psl, report, simulate


class Suffix(unittest.TestCase):
    def test_split(self):
        self.assertEqual(psl.split("mail.ox.ac.uk"), ("mail", "ox", "ac.uk"))
        self.assertEqual(psl.split("www.dbs.com.sg"), ("www", "dbs", "com.sg"))
        self.assertEqual(psl.split("abc123.ddns.net")[1:], ("abc123", "ddns.net"))
        self.assertEqual(psl.split("x.y.example")[1:], ("y", "example"))
        self.assertEqual(psl.split("localhost")[2], "")


class Model(unittest.TestCase):
    def test_scores(self):
        m = model.default()
        for real in ["google", "microsoft", "straitstimes", "wikipedia", "github"]:
            self.assertLess(m.prob(real), m.threshold, real)
        for made in ["cvyh1po636avyrsxebwbkn7", "xkqzjwpztr", "qqblbjwjwglhddmvxb"]:
            self.assertGreaterEqual(m.prob(made), m.threshold, made)

    def test_reasons_are_plain(self):
        r = model.reasons(model.default(), "xkqzjwpztr")
        self.assertTrue(r)
        self.assertTrue(all(x in model.PLAIN.values() for x in r))


class Logs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.d.cleanup()

    def path(self, name, text):
        p = os.path.join(self.d.name, name)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def test_practice_day(self):
        p = os.path.join(self.d.name, "day.log")
        truth = simulate.write_day(p, 7)
        res = logs.analyse(p)
        for host, label in truth.items():
            hit = res.clients[host].verdict == "likely infected"
            self.assertEqual(hit, label != "clean", host)

    def test_formats(self):
        names = simulate.toy_dga("t", 1, 15)
        jl = "\n".join(json.dumps({"ts": i, "id.orig_h": "10.0.0.5", "query": n, "rcode_name": "NXDOMAIN"}) for i, n in enumerate(names))
        csvt = "time,client,query,rcode\n" + "\n".join(f"{i},10.0.0.6,{n},3" for i, n in enumerate(names))
        plain = "\n".join(names)
        for name, text, verdict in [("a.json", jl, "likely infected"), ("b.csv", csvt, "likely infected"), ("c.txt", plain, "suspicious")]:
            res = logs.analyse(self.path(name, text))
            self.assertEqual([c.verdict for c in res.clients.values()], [verdict], name)

    def test_names_that_resolve_are_not_infection(self):
        text = "\n".join(json.dumps({"id.orig_h": "10.0.0.7", "query": f"d{i:02d}xq7kz9w3vb.cloudfront.net", "rcode_name": "NOERROR"}) for i in range(30))
        c = list(logs.analyse(self.path("cdn.json", text)).clients.values())[0]
        self.assertEqual(c.verdict, "watch")

    def test_garbage(self):
        for t in ["", "#fields\tts\n\x00\x01", "{not json}\n{}", "query\n,,,\n", "\x00" * 100]:
            res = logs.analyse(self.path("g", t))
            report.text(res), report.html_report(res), json.loads(report.as_json(res))

    def test_cli(self):
        p = os.path.join(self.d.name, "day.log")
        self.assertEqual(cli.main(["simulate", p, "--seed", "3"]), 0)
        out = os.path.join(self.d.name, "r.html")
        self.assertEqual(cli.main(["scan", p, "--format", "html", "-o", out]), 0)
        with open(out) as fh:
            self.assertIn("domain-sift report", fh.read())


if __name__ == "__main__":
    unittest.main()
