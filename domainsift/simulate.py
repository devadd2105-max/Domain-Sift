"""Labelled practice DNS logs in Zeek's dns.log format.

A 20-machine office (10.30.0.x) looks up everyday sites. On top of that come things
that look odd but are harmless: Chrome's start-up probes (random single words that
never exist), CDN host names full of random letters, and a vendor's hashed telemetry
names. Then 0 to 2 machines are "infected" with a made-up name generator written for
this project. Its names end in .example, so none of them can be a real site.
When a list of public DGA names is passed in, the infected machines use those instead."""
import hashlib
import random

OFFICE = [f"10.30.0.{i}" for i in range(10, 30)]
SITES = ["google.com", "www.google.com", "mail.google.com", "fonts.googleapis.com", "www.gstatic.com", "youtube.com",
         "i.ytimg.com", "microsoft.com", "login.microsoftonline.com", "outlook.office365.com", "teams.microsoft.com",
         "update.microsoft.com", "apple.com", "icloud.com", "zoom.us", "github.com", "api.github.com", "stackoverflow.com",
         "wikipedia.org", "en.wikipedia.org", "bbc.co.uk", "straitstimes.com", "channelnewsasia.com", "moe.gov.sg",
         "singpass.gov.sg", "dbs.com.sg", "ocbc.com", "grab.com", "shopee.sg", "lazada.sg", "spotify.com", "netflix.com",
         "slack.com", "notion.so", "canva.com", "dropbox.com", "adobe.com", "linkedin.com", "reddit.com", "x.com",
         "instagram.com", "whatsapp.net", "facebook.com", "amazon.com", "cloudflare.com", "akamaihd.net", "python.org",
         "pypi.org", "npmjs.com", "docker.io", "ubuntu.com", "mozilla.org", "duckduckgo.com", "openai.com", "anthropic.com"]
HEADER = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tdns",
          "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name",
          "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring"]
RESOLVER = "10.30.0.2"


def toy_dga(seed, day, n):
    """A made-up generator: hash the seed and the day, read letters out of the hash."""
    out = []
    for i in range(n):
        h = hashlib.sha256(f"{seed}-{day}-{i}".encode()).digest()
        size = 10 + h[0] % 9
        out.append("".join("abcdefghijklmnopqrstuvwxyz"[b % 26] for b in h[1:1 + size]) + ".example")
    return out


def write_day(path, seed, infected=None, pool=None, hours=4.0):
    """Write one day; return the answer key {client: 'infected' or 'clean'}."""
    rng = random.Random(seed)
    if infected is None:
        infected = rng.sample(OFFICE, rng.choice([0, 1, 1, 2]))
    t0 = 1793500000.0 + seed * 86400
    rows = []

    def q(t, host, name, rcode="NOERROR", qtype="A"):
        rows.append((t, host, name, qtype, rcode))

    for host in OFFICE:
        for _ in range(rng.randint(150, 400)):
            q(t0 + rng.uniform(0, hours * 3600), host, rng.choice(SITES))
        for _ in range(rng.randint(1, 4)):                      # Chrome start-up probes: 3 random single labels
            t = t0 + rng.uniform(0, hours * 3600)
            for _ in range(3):
                q(t, host, "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(7, 15))), "NXDOMAIN")
        for _ in range(rng.randint(5, 30)):                     # CDN names with random-looking labels that resolve
            lab = "d" + "".join(rng.choice("0123456789abcdefghijklmnopqrstuvwxyz") for _ in range(13))
            q(t0 + rng.uniform(0, hours * 3600), host, f"{lab}.cloudfront.net")
        for _ in range(rng.randint(10, 40)):                    # hashed telemetry under the vendor's own domain
            q(t0 + rng.uniform(0, hours * 3600), host, f"{rng.getrandbits(48):012x}.telemetry.vendorstats.com")
    families = {}
    for host in infected:
        if pool:                                   # {family: [names]}: one family per machine
            fam = rng.choice(sorted(pool))
            families[host] = fam
            names = rng.sample(pool[fam], min(len(pool[fam]), rng.randint(40, 200)))
        else:
            names = toy_dga(f"{seed}{host}", seed, rng.randint(40, 200))
        start = t0 + rng.uniform(0, hours * 1800)
        live = rng.randrange(len(names))
        for i, name in enumerate(names):
            q(start + i * rng.uniform(0.2, 3), host, name, "NOERROR" if i == live else "NXDOMAIN")
    rows.sort()
    with open(path, "w") as fh:
        fh.write("\n".join(HEADER) + "\n")
        for i, (t, host, name, qtype, rcode) in enumerate(rows):
            fh.write(f"{t:.6f}\tC{seed:03d}{i:06d}\t{host}\t{rng.randint(1024, 65535)}\t{RESOLVER}\t53\tudp\t{name}\t{qtype}\t{rcode}\n")
        fh.write("#close\t-\n")
    return {h: ("infected:" + families.get(h, "toy") if h in infected else "clean") for h in OFFICE}
