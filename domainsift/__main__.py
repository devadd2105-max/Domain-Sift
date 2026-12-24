"""Command line: python -m domainsift <command> ..."""
import argparse
import json
import sys

from . import __version__, evaluate, evaluate_logs, hard_cases, logs, model, psl, report, simulate


def main(argv=None):
    p = argparse.ArgumentParser(prog="domainsift", description="Spot machine-made (DGA) domain names and the machines that look them up.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="score one or more domain names")
    c.add_argument("names", nargs="+")
    s = sub.add_parser("scan", help="scan a DNS log (Zeek dns.log, JSON lines, CSV or a plain list)")
    s.add_argument("log")
    s.add_argument("--format", choices=["text", "md", "json", "html"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--min-names", type=int, default=10, help="machine-made-looking names needed before a machine is reported (default 10)")
    m = sub.add_parser("simulate", help="write a labelled practice DNS log")
    m.add_argument("output")
    m.add_argument("--seed", type=int, default=1)
    m.add_argument("--truth", help="write the answer key (JSON) here")
    v = sub.add_parser("evaluate", help="score the model or the per-machine rule")
    v.add_argument("what", choices=["names-dev", "names-test", "logs-dev", "logs-heldout", "hard"])
    v.add_argument("--data", default="data", help="folder made by tools/train.py (for names-* and --real)")
    v.add_argument("--real", action="store_true", help="logs-*: infected machines use held-out public DGA names")
    a = p.parse_args(argv)

    if a.cmd == "check":
        mdl = model.default()
        for n in a.names:
            sub_, label, suffix = psl.split(n)
            if not label or not suffix or psl.is_local(n):
                print(f"{'-':>5}  {n}  (local name or no public suffix, skipped)")
                continue
            pr = mdl.prob(label)
            why = model.reasons(mdl, label)
            tag = "MACHINE-MADE?" if pr >= mdl.threshold else "looks normal"
            print(f"{pr:5.2f}  {n}  {tag}  [{label}] " + (f"({', '.join(why)})" if pr >= mdl.threshold else ""))
        return 0
    if a.cmd == "scan":
        res = logs.analyse(a.log, min_names=a.min_names)
        out = {"text": report.text, "md": report.markdown, "json": report.as_json, "html": report.html_report}[a.format](res)
        if a.output:
            with open(a.output, "w", encoding="utf-8") as fh:
                fh.write(out)
            n = sum(1 for c in res.clients.values() if c.verdict in ("likely infected", "suspicious"))
            print(f"{res.records:,} lookups, {n} machine(s) reported -> {a.output}", file=sys.stderr)
        else:
            sys.stdout.write(out)
        return 0
    if a.cmd == "simulate":
        truth = simulate.write_day(a.output, a.seed)
        if a.truth:
            with open(a.truth, "w") as fh:
                json.dump(truth, fh, indent=1)
        bad = [h for h, v in truth.items() if v != "clean"]
        print(f"wrote {a.output}; infected: {', '.join(bad) or 'none'}", file=sys.stderr)
        return 0
    if a.cmd == "evaluate":
        if a.what == "hard":
            for r in hard_cases.run():
                print(" | ".join(r))
        elif a.what.startswith("names"):
            print(json.dumps(evaluate.run("dev" if a.what == "names-dev" else "test", a.data), indent=1))
        else:
            pool = None
            if a.real:
                with open(f"{a.data}/splits.json") as fh:
                    pool = {f: [l + ".example" for l in ls] for f, ls in json.load(fh)["dga_unseen"].items()}
            print(json.dumps(evaluate_logs.run(evaluate_logs.DEV if a.what == "logs-dev" else evaluate_logs.HELD_OUT, pool), indent=1))
        return 0


if __name__ == "__main__":
    sys.exit(main())
