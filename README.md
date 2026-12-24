<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Domain-Sift: DNS logs in, infected machines out" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Domain-Sift/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Domain-Sift/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Domain-Sift

Domain-Sift spots machine-made domain names and the machines that look them up. Some malware does not hard-code where its control server is. Instead it makes up hundreds of random-looking names a day (a domain generation algorithm, or DGA, MITRE ATT&CK [T1568.002](https://attack.mitre.org/techniques/T1568/002/)) and tries each one until it finds the one the attacker registered. On a network that shows up as one machine asking for many strange names that do not exist. Domain-Sift scores each name, then reads a DNS log and reports the machines that behave like that. Python 3.10+ with no other packages.

## How it works

1. **Cut each name to the part someone registered**, using Mozilla's [Public Suffix List](https://publicsuffix.org/): `mail.ox.ac.uk` becomes `ox`, `x7k2.ddns.net` becomes `x7k2`. Single words with no ending (such as Chrome's start-up probes) and local names (ending in `.local`, `.localdomain`, `.lan`, `.internal` or `.home.arpa`) are skipped.
2. **Score the label** with a small logistic-regression model over 12 numbers: length, randomness, digits, vowels, the longest run of consonants, how often digits and letters switch, and how common its three-letter runs are in real names and in known malware names. Every score comes with reasons in plain words.
3. **Judge each machine.** A machine is reported when it looked up 10 or more different machine-made-looking names and at least half of them did not exist. Content delivery networks also use random-looking names, but those names resolve, so they go on a watch list instead.

## Try it

```bash
python -m domainsift check google.com x7kqzjwpztr.com cvyh1po636avyrsxebwbkn7.ddns.net
python -m domainsift simulate office.log --seed 7 --truth office.truth.json   # a labelled practice DNS log
python -m domainsift scan office.log                                          # also reads JSON lines, CSV or a plain list
python -m domainsift scan office.log --format html -o report.html
python -m domainsift evaluate logs-heldout
python -m domainsift evaluate hard
python -m unittest discover -s tests

# to rebuild the model and score it on public data (about 31 MB to download)
python tools/get_data.py && python tools/train.py
python -m domainsift evaluate names-test
python -m domainsift evaluate logs-heldout --real
```

The scan reads Zeek's `dns.log` (tab-separated or JSON), a CSV whose header names a `query` column, or a plain list of names. A sample log and its reports are in [samples/](samples/) and [reports/](reports/).

## Results

**Names.** Normal names come from Chromium's [HSTS preload list](https://source.chromium.org/chromium/chromium/src/+/main:net/http/transport_security_state_static.json) (89,032 registrable labels). Machine-made names come from the dataset of [Cucchiarelli et al. (2021)](https://github.com/chrmor/DGA_domains_dataset), which collected 13,500 names from each of 25 malware families from 360 Netlab's public feed. Every label goes into train (60%), dev (20%) or test (20%) by a hash of its letters, so the split never changes. Eight families, every third one in name order, were kept out of training and tuning completely, to show how it does on malware it has never seen. The cut-off was set on dev so that 1% of normal names are flagged.

| Test split (run once) | Caught |
|---|---|
| Normal names wrongly flagged | 195 of 17,779 (1.1%) |
| 17 families seen in training | 34,789 of 45,150 (77.1%) |
| 8 families never seen | 12,702 of 21,404 (59.3%) |

By family, it catches 96% or more of corebot, cryptolocker, emotet, murofet, padcrypt, qadars, ramdo, ranbyus, rovnix and tinba, even though cryptolocker and tinba were never seen. It catches about half of conficker, pushdo and vawtrak, whose names are short. It catches almost none of matsnu, nymaim and suppobox, which glue real words together.

**Machines.** Each practice day is a 20-machine office over four hours: everyday sites, Chrome's start-up probes, CDN names full of random letters, and a vendor's hashed telemetry names. Zero to two machines are infected.

| | Days | Infected machines found | Clean machines flagged |
|---|---|---|---|
| Seeds 1 to 10, made-up generator (used while choosing the rule) | 10 | 8 of 8 | 0 of 192 |
| Seeds 101 to 120, made-up generator (held out) | 20 | 22 of 22 | 0 of 378 |
| Seeds 101 to 120, real names from the 8 never-seen families | 20 | 16 of 22 | 0 of 378 |

All 6 missed machines were running matsnu or nymaim. The made-up generator was written for this project, so its 100% is an upper bound; the row with real malware names is the more honest number.

**Robustness.** 2,000 deliberately damaged logs (flipped bytes, cut short, wrong separators, non-Latin names): no unhandled errors.

## Honest limits

`python -m domainsift evaluate hard` runs names written to slip past the model and real names that look odd.

| Case | Flagged |
|---|---|
| Two dictionary words glued together | 0 of 4 |
| Short random names, 6 letters | 3 of 4 |
| Random but pronounceable syllables | 0 of 4 |
| A brand name plus digits | 0 of 4 |
| CDN host names (harmless) | 1 of 3 |
| Short real brands such as xkcd, qq, bbc (harmless) | 1 of 5 |
| Malay and Indonesian names (harmless) | 0 of 4 |
| Welsh and Polish place names (harmless) | 1 of 4 |
| Chinese pinyin (harmless) | 0 of 4 |
| Long hashed asset names (harmless) | 0 of 2 |

- Malware that builds names from a dictionary is mostly invisible to it. Telling those apart needs other signals, such as how new the domain is or who registered it, which Domain-Sift does not look up.
- The normal names come from sites that chose to be on Chrome's HTTPS list, which leans towards government, company and personal sites. Names that look unlike them, such as some non-English names, are more likely to be flagged.
- A 1% false-alarm rate per name is why it judges machines rather than single names. Even so, one name-level score is a hint, not a verdict.
- Malware that tries only a few names a day, or whose names mostly resolve, stays under the machine rule.

## Safety and sources

Domain-Sift only reads names and logs. It never looks anything up on the internet. The practice infection uses a made-up generator written for this project whose names all end in `.example`, so none can be a real site; no malware code was run to make any data. The machine-made names used for training are public research data.

- The Public Suffix List ships in `domainsift/public_suffix_list.dat` under the Mozilla Public License 2.0.
- The dictionary words inside the model come from [dwyl/english-words](https://github.com/dwyl/english-words) (public domain).
- If you use the DGA data, cite Cucchiarelli, A., Morbidoni, C., Spalazzi, L., Baldi, M., *Algorithmically generated malicious domain names detection based on n-grams features*, Expert Systems with Applications 170 (2021).

## Layout

```
domainsift/psl.py            registrable part of a name, from the Public Suffix List
domainsift/features.py       the 12 numbers
domainsift/model.py          logistic regression, plain-words reasons; weights in model.json.gz
domainsift/logs.py           DNS log readers and the per-machine rule
domainsift/report.py         text, Markdown, JSON and HTML reports
domainsift/simulate.py       labelled practice office logs
domainsift/data.py           public data splits
domainsift/evaluate.py       name scores on the public test split
domainsift/evaluate_logs.py  machine scores on practice days
domainsift/hard_cases.py     evasions and harmless look-alikes
tools/get_data.py, train.py  download the public data and rebuild the model
```
