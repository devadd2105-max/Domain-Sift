"""Split a host name into its registrable label and public suffix, using Mozilla's
Public Suffix List (a copy ships with the package; see public_suffix_list.dat)."""
import os

_RULES = None
LOCAL = ("local", "localdomain", "localhost", "lan", "internal", "home.arpa")   # names that only work inside a network


def _load(path=None):
    global _RULES
    path = path or os.path.join(os.path.dirname(__file__), "public_suffix_list.dat")
    normal, wild, exc = set(), set(), set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            try:
                rule = rule.encode("idna").decode("ascii") if not rule.isascii() else rule
            except UnicodeError:
                continue
            if rule.startswith("!"):
                exc.add(rule[1:])
            elif rule.startswith("*."):
                wild.add(rule[2:])
            else:
                normal.add(rule)
    _RULES = (normal, wild, exc)
    return _RULES


def clean(host):
    host = (host or "").strip().strip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    return host


def is_local(host):
    host = clean(host)
    return any(host == end or host.endswith("." + end) for end in LOCAL)


def split(host):
    """Return (subdomains, label, suffix). 'mail.ox.ac.uk' -> ('mail', 'ox', 'ac.uk').
    Unknown endings count as a one-part suffix, as the list itself says to do."""
    normal, wild, exc = _RULES or _load()
    parts = clean(host).split(".")
    if len(parts) < 2 or not all(parts):
        return "", parts[0] if parts else "", ""
    n = 1
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        if cand in exc:
            n = len(parts) - i - 1
            break
        if cand in normal:
            n = max(n, len(parts) - i)
        if i + 1 < len(parts) and ".".join(parts[i + 1:]) in wild:
            n = max(n, len(parts) - i)
    if n >= len(parts):
        return "", "", ".".join(parts)
    return ".".join(parts[:-n - 1]), parts[-n - 1], ".".join(parts[-n:])


def registrable(host):
    sub, label, suffix = split(host)
    return f"{label}.{suffix}" if label else ""
