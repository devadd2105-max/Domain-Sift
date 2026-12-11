"""Build the labelled lists from public data (see tools/get_data.py).

Normal names: Chromium's HSTS preload list. Machine-made names: the DGA dataset of
Cucchiarelli et al. (2021), taken from 360 Netlab's feed; its Alexa half is not used.
Every name is cut to its registrable label with the Public Suffix List.

Splits are fixed by a hash of the label, so they never change between runs:
train 60%, dev 20%, test 20%. Eight of the 25 malware families are held out
completely (never seen in training or tuning)."""
import csv
import hashlib
import json
import os

from . import psl

HELD_OUT_FAMILIES = None   # filled in by families(): every third family in name order


def bucket(label):
    h = int(hashlib.sha256(label.encode()).hexdigest()[:8], 16) % 10
    return "train" if h < 6 else "dev" if h < 8 else "test"


def hsts_labels(path):
    with open(path, encoding="utf-8") as fh:
        raw = "\n".join(l for l in fh.read().splitlines() if not l.lstrip().startswith("//"))
    out = set()
    for e in json.loads(raw)["entries"]:
        _, label, suffix = psl.split(e["name"])
        if label and suffix and label.isascii() and not label.startswith("xn--"):
            out.add(label)
    return sorted(out)


def dga_labels(path):
    fam = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if len(row) < 3 or row[0] != "dga":
                continue
            _, label, _ = psl.split(row[2])
            if label:
                fam.setdefault(row[1], set()).add(label)
    return {k: sorted(v) for k, v in sorted(fam.items())}


def families(names):
    names = sorted(names)
    held = [n for i, n in enumerate(names) if i % 3 == 2]
    return [n for n in names if n not in held], held


def build(raw_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    benign = hsts_labels(os.path.join(raw_dir, "hsts.json"))
    dga = dga_labels(os.path.join(raw_dir, "dga_full.csv"))
    seen, held = families(dga)
    benign_set = set(benign)
    split = {"benign": {"train": [], "dev": [], "test": []}, "dga_seen": {"train": [], "dev": [], "test": []}, "dga_unseen": {}}
    for l in benign:
        split["benign"][bucket(l)].append(l)
    for f in seen:
        for l in dga[f]:
            if l not in benign_set:
                split["dga_seen"][bucket(l)].append([f, l])
    for f in held:
        split["dga_unseen"][f] = [l for l in dga[f] if l not in benign_set and bucket(l) == "test"]
    split["families"] = {"seen": seen, "held_out": held}
    with open(os.path.join(out_dir, "splits.json"), "w") as fh:
        json.dump(split, fh)
    return split
