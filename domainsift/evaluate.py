"""Score the shipped model on the public splits (run tools/get_data.py and tools/train.py first).

python -m domainsift.evaluate [dev|test] [data]"""
import json
import os
import sys
from collections import defaultdict

from . import model


def rate(m, labels):
    hits = sum(m.prob(l) >= m.threshold for l in labels)
    return hits, len(labels)


def run(which="test", data_dir="data", m=None):
    m = m or model.default()
    with open(os.path.join(data_dir, "splits.json")) as fh:
        sp = json.load(fh)
    out = {"threshold": m.threshold}
    b = rate(m, sp["benign"][which])
    out["normal_flagged"] = f"{b[0]}/{b[1]} ({100 * b[0] / b[1]:.2f}%)"
    fam = defaultdict(list)
    for f, l in sp["dga_seen"][which]:
        fam[f].append(l)
    seen = {f: rate(m, ls) for f, ls in sorted(fam.items())}
    tot = [sum(v[0] for v in seen.values()), sum(v[1] for v in seen.values())]
    out["seen_families_caught"] = f"{tot[0]}/{tot[1]} ({100 * tot[0] / tot[1]:.1f}%)"
    out["seen_by_family"] = {f: f"{100 * h / n:.1f}%" for f, (h, n) in seen.items()}
    if which == "test":
        un = {f: rate(m, ls) for f, ls in sorted(sp["dga_unseen"].items())}
        tot = [sum(v[0] for v in un.values()), sum(v[1] for v in un.values())]
        out["unseen_families_caught"] = f"{tot[0]}/{tot[1]} ({100 * tot[0] / tot[1]:.1f}%)"
        out["unseen_by_family"] = {f: f"{100 * h / n:.1f}%" for f, (h, n) in un.items()}
    return out


if __name__ == "__main__":
    a = sys.argv[1:]
    print(json.dumps(run(a[0] if a else "test", a[1] if len(a) > 1 else "data"), indent=1))
