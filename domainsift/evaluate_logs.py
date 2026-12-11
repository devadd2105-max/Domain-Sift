"""Score the per-machine rule on practice office days.

python -m domainsift.evaluate_logs [dev|heldout] [--real data]
Seeds 1-10 were used while choosing the rule; 101-120 are held out. With --real, the
infected machines use machine-made names from the eight held-out malware families
(test split) instead of the project's own made-up generator."""
import json
import os
import sys
import tempfile

from . import logs, simulate

DEV = range(1, 11)
HELD_OUT = range(101, 121)


def run(seeds, pool=None):
    tp = fn = fp = tn = 0
    misses, alarms, byfam = [], [], {}
    with tempfile.TemporaryDirectory() as d:
        for s in seeds:
            p = os.path.join(d, f"day{s}.log")
            truth = simulate.write_day(p, s, pool=pool)
            res = logs.analyse(p)
            for host, label in truth.items():
                c = res.clients.get(host)
                hit = bool(c and c.verdict in ("likely infected", "suspicious"))
                if label.startswith("infected"):
                    tp += hit
                    fn += not hit
                    fam = label.split(":")[1]
                    byfam.setdefault(fam, [0, 0])
                    byfam[fam][0] += hit
                    byfam[fam][1] += 1
                    if not hit:
                        misses.append((s, host, fam, c.reason if c else ""))
                else:
                    fp += hit
                    tn += not hit
                    if hit:
                        alarms.append((s, host, c.reason))
    return {"days": len(seeds), "infected_found": f"{tp}/{tp + fn}", "clean_machines_flagged": f"{fp}/{fp + tn}",
            "found_by_family": {k: f"{v[0]}/{v[1]}" for k, v in sorted(byfam.items())},
            "misses": misses[:10], "false_alarms": alarms[:10]}


if __name__ == "__main__":
    a = sys.argv[1:]
    pool = None
    if "--real" in a:
        data = a[a.index("--real") + 1]
        with open(os.path.join(data, "splits.json")) as fh:
            sp = json.load(fh)
        pool = {f: [l + ".example" for l in ls] for f, ls in sp["dga_unseen"].items()}
    seeds = DEV if (a[0] if a else "dev") == "dev" else HELD_OUT
    print(json.dumps(run(seeds, pool), indent=1))
