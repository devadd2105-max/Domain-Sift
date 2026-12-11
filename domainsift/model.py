"""A small logistic-regression model over the features, trained with plain Python.
The trained weights and letter-run tables ship in model.json."""
import gzip
import json
import math
import os
import random
from collections import Counter

from . import features as F

HERE = os.path.dirname(__file__)


class Model:
    def __init__(self, benign=None, dga=None, words=None, weights=None, mean=None, std=None, threshold=0.5, meta=None):
        self.benign = benign or {}
        self.dga = dga or {}
        self.benign_total = sum(self.benign.values())
        self.dga_total = sum(self.dga.values())
        self.vocab = len(set(self.benign) | set(self.dga)) or 1
        self.words = words or set()
        self.weights = weights or [0.0] * (len(F.NAMES) + 1)
        self.mean = mean or [0.0] * len(F.NAMES)
        self.std = std or [1.0] * len(F.NAMES)
        self.threshold = threshold
        self.meta = meta or {}

    def raw(self, label):
        return F.features(label, self)

    def prob(self, label):
        x = self.raw(label)
        z = self.weights[-1] + sum(w * (v - m) / s for w, v, m, s in zip(self.weights, x, self.mean, self.std))
        return 1 / (1 + math.exp(-max(-40, min(40, z))))

    def explain(self, label):
        """The features that pushed this label the most, as (name, value, push)."""
        x = self.raw(label)
        pushes = [(n, v, w * (v - m) / s) for n, v, w, m, s in zip(F.NAMES, x, self.weights, self.mean, self.std)]
        return sorted(pushes, key=lambda p: -p[2])

    def save(self, path):
        data = {"meta": self.meta, "threshold": self.threshold, "weights": self.weights, "mean": self.mean, "std": self.std,
                "benign": self.benign, "dga": self.dga, "words": sorted(self.words)}
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"))

    @classmethod
    def load(cls, path=None):
        path = path or os.path.join(HERE, "model.json.gz")
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(d["benign"], d["dga"], set(d["words"]), d["weights"], d["mean"], d["std"], d["threshold"], d["meta"])


_DEFAULT = None


def default():
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Model.load()
    return _DEFAULT


def gram_table(labels, min_count=2):
    c = Counter()
    for l in labels:
        c.update(F.grams(l))
    return {k: v for k, v in c.items() if v >= min_count}


def train(benign, dga, words, epochs=6, lr=0.05, l2=1e-4, seed=0, log=print):
    """benign, dga: lists of labels. Letter-run tables are built from half of each list and
    the weights fitted on the other half, so the tables are not judged on labels they memorised."""
    rng = random.Random(seed)
    b, d = benign[:], dga[:]
    rng.shuffle(b)
    rng.shuffle(d)
    m = Model(gram_table(b[: len(b) // 2]), gram_table(d[: len(d) // 2]), words)
    rows = [(l, 0) for l in b[len(b) // 2:]] + [(l, 1) for l in d[len(d) // 2:]]
    X = [m.raw(l) for l, _ in rows]
    y = [t for _, t in rows]
    k = len(F.NAMES)
    m.mean = [sum(r[i] for r in X) / len(X) for i in range(k)]
    m.std = [max(1e-6, math.sqrt(sum((r[i] - m.mean[i]) ** 2 for r in X) / len(X))) for i in range(k)]
    Z = [[(r[i] - m.mean[i]) / m.std[i] for i in range(k)] for r in X]
    pos = sum(y)
    cw = {1: len(y) / (2 * pos), 0: len(y) / (2 * (len(y) - pos))}     # balance the two classes
    w = [0.0] * (k + 1)
    idx = list(range(len(Z)))
    for ep in range(epochs):
        rng.shuffle(idx)
        loss = 0.0
        for i in idx:
            z = w[-1] + sum(a * b for a, b in zip(w, Z[i]))
            p = 1 / (1 + math.exp(-max(-40, min(40, z))))
            g = (p - y[i]) * cw[y[i]]
            for j in range(k):
                w[j] -= lr * (g * Z[i][j] + l2 * w[j])
            w[-1] -= lr * g
            loss += -cw[y[i]] * math.log(max(1e-12, p if y[i] else 1 - p))
        log(f"epoch {ep + 1}: loss {loss / len(idx):.4f}")
        lr *= 0.6
    m.weights = w
    return m


PLAIN = {"benign_3gram": "letter runs rare in real names", "dga_3gram": "letter runs common in malware names",
         "entropy": "very random letters", "consonant_run": "long run of consonants",
         "switches": "digits mixed into letters", "word_cover": "few dictionary words"}


def reasons(m, label, n=3):
    """Plain-words reasons for a high score: only features whose push has a clear meaning."""
    return [PLAIN[k] for k, _, push in m.explain(label) if push > 0.15 and k in PLAIN][:n]
