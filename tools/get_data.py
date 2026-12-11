"""Download the public data used to train and score Domain-Sift into data/raw/.
About 31 MB. Nothing here is run; it is only read."""
import os
import sys
import urllib.request

FILES = {
    "hsts.json": "https://raw.githubusercontent.com/chromium/chromium/main/net/http/transport_security_state_static.json",
    "dga_full.csv": "https://raw.githubusercontent.com/chrmor/DGA_domains_dataset/master/dga_domains_full.csv",
    "words_alpha.txt": "https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt",
}

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join("data", "raw")
    os.makedirs(out, exist_ok=True)
    for name, url in FILES.items():
        print("fetching", url)
        urllib.request.urlretrieve(url, os.path.join(out, name))
    print("done:", out)
