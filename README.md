# OnionTrace

A passive, OSINT-based framework that links Tor onion services to clearnet infrastructure
by correlating technical and identity clues, with a confidence score for each match.
College major project, B.Tech (Cyber Security), [university / session JUL-DEC 2026].

## Ethics and scope
- Only our own lab onion services are ever visited (the collector refuses any other address).
- All collection is passive and read-only. No exploitation, no private data, no real operators.
- Clearnet hosts are simulated (RFC 2544 range 198.18.0.0/15 plus 203.0.113.0/24).
- Intended use: authorized investigators. Results show detection of planted mistakes in a
  controlled lab, not identification of real people.

## How it works
1. Lab: 5 Dockerized onion services (4 with a planted leak, 1 clean control).
2. Collector: fetches each page through Tor and extracts clues (page-layout hash, server
   banner, email, Bitcoin testnet address, tracker ID).
3. Database (PostgreSQL): every clue is stored once; services and hosts both point to it.
4. Universe: 300 simulated decoy hosts plus one planted "twin" per leaky shop.
5. Scoring: each shared clue is weighted by rarity, ln(N / df), so rare clues count more
   than common ones. Matches below a score of 3.0 are reported as "no confident match".

## Setup
Requirements: Ubuntu/Kali, Docker, Tor, PostgreSQL, Python 3.
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    psql -h localhost -U onion -d onion -f db/oniontrace_dump.sql
    export ONION_DB_PASSWORD='...'
    python make_lab.py && sudo docker-compose up -d --build
    python make_lab.py addresses
    python collector.py all
    python universe.py 300

## Usage
    python oniontrace.py analyze 2          # one shop (number or .onion address)
    python oniontrace.py evaluate --csv results.csv
    python oniontrace.py ablate

## Results
## Results

Evaluated in a controlled lab: 5 Dockerised Tor onion shops (4 with one planted leak each, 1 clean control) searched against a simulated clearnet of 304 hosts (300 decoys + 4 planted twins). Confident-match threshold: score ≥ 3.0. Reproduce with `python oniontrace.py evaluate` and `python oniontrace.py ablate`.

### Per-shop outcome

| Shop | Planted leak | True host rank | Result |
|------|--------------|----------------|--------|
| 1 | Email address | 1 | Found |
| 2 | Page template | 1 | Found |
| 3 | Bitcoin address (testnet) | 1 | Found |
| 4 | Tracker ID | 1 | Found |
| 5 | None (control) | - | Correctly no confident match (best score 0.95) |

### Summary metrics

| Metric | Value |
|--------|-------|
| Leaky shops | 4 |
| Precision@1 | 1.00 |
| Precision@3 | 1.00 |
| Mean reciprocal rank (MRR) | 1.00 |
| Recall (confident matches) | 1.00 |
| Control false alarms | 0 |

### Ablation (one clue type removed at a time)

| Clues used | Precision@1 | Recall | Control false alarms |
|------------|-------------|--------|----------------------|
| All clues | 1.00 | 1.00 | 0 |
| Without page template | 0.75 | 0.75 | 0 |
| Without server banner | 1.00 | 1.00 | 0 |
| Without tracker ID | 0.75 | 0.75 | 0 |
| Without email | 0.75 | 0.75 | 0 |
| Without Bitcoin address | 0.75 | 0.75 | 0 |

### Key findings
- Rarity (IDF) weighting works: a rare planted clue scores about 5.7, while a common server banner scores only about 0.95, which stays below the 3.0 threshold.
- Each rare clue type is decisive for the shop it identifies. Removing it loses that shop.
- The clean control shop raised no false alarm.

### Limitations
These results show that OnionTrace detects **planted** operator mistakes in a **controlled lab with simulated clearnet data**. They do not show identification of real operators. The lab is small (4 leaky shops), the leaks are exact matches, and the 3.0 threshold was tuned on this lab. Only 5 of 11 designed clue types are implemented.

## Implemented vs future work
Implemented: page-template, server-banner, email, Bitcoin-address and tracker-ID signals;
rarity-weighted scoring; evaluation and ablation.
Future work: TLS-certificate, SSH-key, favicon and PGP signals; real blockchain clustering;
stylometry; live Censys/Shodan lookups; web dashboard.

## References
See the project synopsis.
