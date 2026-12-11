"""Numbers that describe how a domain label looks. Machine-made labels tend to be
long, random-looking, hard to pronounce, and made of letter runs that real names rarely use."""
import math
from collections import Counter

VOWELS = set("aeiouy")
NAMES = ["length", "entropy", "digit_ratio", "vowel_ratio", "consonant_run", "switches", "hyphens",
         "unique_ratio", "benign_3gram", "dga_3gram", "word_cover", "hexlike"]


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def grams(label, n=3):
    s = "^" + label + "$"
    return [s[i:i + n] for i in range(len(s) - n + 1)]


def mean_logprob(label, table, total, vocab):
    g = grams(label)
    if not g:
        return 0.0
    return sum(math.log((table.get(x, 0) + 1) / (total + vocab)) for x in g) / len(g)


def word_cover(label, words, maxlen=16):
    """Share of the label's letters covered by dictionary words of 4+ letters (best split)."""
    n = len(label)
    if n == 0 or not words:
        return 0.0
    best = [0] * (n + 1)
    for i in range(1, n + 1):
        best[i] = best[i - 1]
        for j in range(max(0, i - maxlen), i - 3):
            if label[j:i] in words:
                best[i] = max(best[i], best[j] + (i - j))
    return best[n] / n


def features(label, model):
    s = label.lower()
    letters = [ch for ch in s if ch.isalpha()]
    digits = sum(ch.isdigit() for ch in s)
    run = cur = 0
    for ch in s:
        cur = cur + 1 if ch.isalpha() and ch not in VOWELS else 0
        run = max(run, cur)
    sw = sum(1 for a, b in zip(s, s[1:]) if a.isdigit() != b.isdigit())
    n = max(len(s), 1)
    return [
        len(s),
        entropy(s),
        digits / n,
        (sum(ch in VOWELS for ch in letters) / len(letters)) if letters else 0.0,
        run,
        sw / n,
        s.count("-"),
        len(set(s)) / n,
        mean_logprob(s, model.benign, model.benign_total, model.vocab),
        mean_logprob(s, model.dga, model.dga_total, model.vocab),
        word_cover(s, model.words),
        1.0 if len(s) >= 8 and all(ch in "0123456789abcdef" for ch in s) else 0.0,
    ]
