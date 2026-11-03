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
[Paste the output of `evaluate` here]

[Paste the output of `ablate` here]

## Implemented vs future work
Implemented: page-template, server-banner, email, Bitcoin-address and tracker-ID signals;
rarity-weighted scoring; evaluation and ablation.
Future work: TLS-certificate, SSH-key, favicon and PGP signals; real blockchain clustering;
stylometry; live Censys/Shodan lookups; web dashboard.

## References
See the project synopsis.
