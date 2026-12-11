"""Names written to get past the model, and real names that look machine-made."""
from . import model

EVASIONS = [
    ("Two dictionary words (like suppobox)", ["winterchocolate", "rivercompany", "gardenpencil", "silverhorse"]),
    ("Short random names (6 letters)", ["qzvbkt", "hxmwpl", "rjdkfu", "tbqnwz"]),
    ("Random but pronounceable syllables", ["bakomelu", "tirasonu", "felomika", "rubetano"]),
    ("Brand plus digits", ["paypal2291", "netflix-4471", "google7730", "apple0193"]),
]
HARMLESS = [
    ("CDN host names", ["d3k9x2abcd1e2f", "e1a2b3c4d5f6", "a248e1d7f0"]),
    ("Short real brands", ["xkcd", "qq", "bbc", "ikea", "sgx"]),
    ("Malay and Indonesian names", ["kerajaan", "pendidikan", "tokopedia", "jabatanpengangkutan"]),
    ("Welsh and Polish place names", ["llanfairpwllgwyngyll", "szczebrzeszyn", "przemysl", "cwmystwyth"]),
    ("Chinese pinyin", ["zhongguoyinhang", "xinhuanet", "qianjiang", "zhejiang"]),
    ("Long hashed asset names", ["5f4dcc3b5aa765d61d8327deb882cf99", "9e107d9d372bb6826bd81d3542a419d6"]),
]


def run():
    m = model.default()
    rows = []
    for kind, group in (("evasion", EVASIONS), ("harmless", HARMLESS)):
        for name, labels in group:
            hit = [l for l in labels if m.prob(l) >= m.threshold]
            rows.append((kind, name, f"{len(hit)}/{len(labels)} flagged", ", ".join(hit)))
    return rows


if __name__ == "__main__":
    for r in run():
        print(" | ".join(r))
