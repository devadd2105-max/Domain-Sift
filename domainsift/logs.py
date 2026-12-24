"""Read DNS logs and find machines that look up many machine-made names.

Accepted input: Zeek dns.log (tab-separated with a #fields line, or JSON lines),
a CSV with a header that names the query column (query, name, domain or qname) and
optionally client (client, src, id.orig_h, source) and rcode (rcode, rcode_name),
or a plain list with one name per line."""
import csv
import gzip
import io
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import model as M
from . import psl

RCODES = {"3": "NXDOMAIN", "0": "NOERROR", "2": "SERVFAIL", "5": "REFUSED"}


@dataclass
class Record:
    ts: float
    client: str
    query: str
    rcode: str


def _open(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8", "replace")


def _pick(names, options):
    low = {n.lower(): n for n in names}
    return next((low[o] for o in options if o in low), None)


def read(path):
    text = _open(path)
    lines = text.splitlines()
    first = next((l for l in lines if l.strip()), "")
    out = []
    if first.startswith("#separator") or any(l.startswith("#fields") for l in lines[:12]):
        fields = None
        for l in lines:
            if l.startswith("#fields"):
                fields = l.split("\t")[1:]
                continue
            if l.startswith("#") or not fields:
                continue
            row = dict(zip(fields, l.split("\t")))
            out.append(Record(_num(row.get("ts")), row.get("id.orig_h", "-"), row.get("query", ""),
                              row.get("rcode_name") or RCODES.get(row.get("rcode", ""), row.get("rcode", "-"))))
        return out
    if first.lstrip().startswith("{"):
        for l in lines:
            try:
                row = json.loads(l)
            except (ValueError, RecursionError):
                continue
            if not isinstance(row, dict):
                continue
            q = row.get("query") or row.get("qname") or row.get("name") or ""
            rc = row.get("rcode_name") or RCODES.get(str(row.get("rcode", "")), str(row.get("rcode", "-")))
            out.append(Record(_num(row.get("ts")), str(row.get("id.orig_h") or row.get("client") or row.get("src") or "-"), str(q), str(rc)))
        return out
    if "," in first and _pick(first.split(","), ["query", "name", "domain", "qname"]):
        rdr = csv.DictReader(io.StringIO(text))
        qc = _pick(rdr.fieldnames, ["query", "name", "domain", "qname"])
        cc = _pick(rdr.fieldnames, ["client", "src", "id.orig_h", "source", "src_ip"])
        rc = _pick(rdr.fieldnames, ["rcode", "rcode_name"])
        tc = _pick(rdr.fieldnames, ["ts", "time", "timestamp"])
        for row in rdr:
            r = row.get(rc, "-") if rc else "-"
            out.append(Record(_num(row.get(tc)) if tc else 0.0, row.get(cc, "-") if cc else "-", row.get(qc) or "", RCODES.get(r, r)))
        return out
    for l in lines:
        l = l.strip()
        if l and not l.startswith("#"):
            out.append(Record(0.0, "-", l.split()[0], "-"))
    return out


def _num(v):
    """A time as seconds since 1970. Text such as 2026-11-01T05:06:40Z works too; with no zone it is UTC."""
    try:
        n = float(v)
    except (TypeError, ValueError, OverflowError):
        try:
            d = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
            n = (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        except (ValueError, OverflowError):
            return 0.0
    return n if math.isfinite(n) else 0.0


@dataclass
class Client:
    address: str
    lookups: int = 0
    names: set = field(default_factory=set)            # distinct registrable names
    flagged: dict = field(default_factory=dict)        # registrable name -> score
    nx_flagged: set = field(default_factory=set)
    answered_flagged: set = field(default_factory=set)
    first: float = 0.0
    last: float = 0.0
    flag_first: float = 0.0      # first and last lookup of a flagged name (0 = the log gave no time)
    flag_last: float = 0.0
    verdict: str = ""
    reason: str = ""


@dataclass
class Result:
    path: str
    records: int = 0
    skipped: int = 0              # names with no public suffix (single labels, local names)
    clients: dict = field(default_factory=dict)
    scores: dict = field(default_factory=dict)       # registrable name -> score
    threshold: float = 0.5


def analyse(path, m=None, min_names=10, nx_share=0.5):
    """A machine is reported when it looked up `min_names` or more different machine-made-looking
    names. When the log has answer codes, it must also have got 'no such domain' for at least
    `nx_share` of them, which is how DGA malware behaves: it tries many names and few exist."""
    m = m or M.default()
    res = Result(path, threshold=m.threshold)
    cache = {}
    for r in read(path):
        res.records += 1
        sub, label, suffix = psl.split(r.query)
        if not label or not suffix or psl.is_local(r.query):
            res.skipped += 1
            continue
        reg = f"{label}.{suffix}"
        c = res.clients.get(r.client) or res.clients.setdefault(r.client, Client(r.client, first=r.ts))
        c.lookups += 1
        c.last = max(c.last, r.ts)
        c.names.add(reg)
        if label not in cache:
            cache[label] = m.prob(label)
        p = cache[label]
        res.scores[reg] = p
        if p >= m.threshold:
            c.flagged[reg] = p
            if r.ts > 0:
                c.flag_first = min(c.flag_first or r.ts, r.ts)
                c.flag_last = max(c.flag_last, r.ts)
            if r.rcode.upper() == "NXDOMAIN":
                c.nx_flagged.add(reg)
            elif r.rcode.upper() in ("NOERROR", "0"):
                c.answered_flagged.add(reg)
    for c in res.clients.values():
        n = len(c.flagged)
        known = len(c.nx_flagged) + len(c.answered_flagged)
        share = len(c.nx_flagged) / known if known else None
        if n >= min_names and (share is None or share >= nx_share):
            c.verdict = "likely infected" if share is not None else "suspicious"
            c.reason = (f"{n} machine-made-looking names" + (f", {len(c.nx_flagged)} of them did not exist" if share is not None else "")
                        + (f"; {len(c.answered_flagged)} did resolve" if c.answered_flagged else ""))
        elif n:
            c.verdict = "watch"
            c.reason = f"{n} odd-looking name{'s' if n != 1 else ''}, below the {min_names}-name bar" if n < min_names else \
                f"{n} odd-looking names, but most of them exist ({len(c.answered_flagged)} answered)"
        else:
            c.verdict = "quiet"
    return res
