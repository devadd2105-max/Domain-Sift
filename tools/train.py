"""Rebuild the splits and the shipped model from data/raw/.
python tools/train.py [data/raw] [data]"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from domainsift import data, model  # noqa: E402

raw = sys.argv[1] if len(sys.argv) > 1 else "data/raw"
out = sys.argv[2] if len(sys.argv) > 2 else "data"
t = time.time()
sp = data.build(raw, out)
with open(os.path.join(raw, "words_alpha.txt")) as fh:
    words = {w.strip() for w in fh if 4 <= len(w.strip()) <= 16}
print({k: {s: len(v) for s, v in sp[k].items()} for k in ("benign", "dga_seen")}, "held out:", sp["families"]["held_out"])
m = model.train(sp["benign"]["train"], [l for _, l in sp["dga_seen"]["train"]], words)
# threshold: the lowest score at which at most 1% of normal dev names are flagged
dev_b = sorted((m.prob(l) for l in sp["benign"]["dev"]), reverse=True)
m.threshold = round(dev_b[len(dev_b) // 100], 4)
m.meta = {"trained_on": "HSTS preload (normal) + 17 DGA families from Cucchiarelli et al. 2021 (machine-made)",
          "families_seen": sp["families"]["seen"], "families_held_out": sp["families"]["held_out"],
          "features": model.F.NAMES}
m.save(os.path.join(os.path.dirname(model.__file__), "model.json.gz"))
print("threshold", m.threshold, "weights", [round(x, 3) for x in m.weights], f"{time.time() - t:.0f}s")
