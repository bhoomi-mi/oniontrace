# OnionTrace

**De-Anonymizing Onion Service Operators through Infrastructure Fingerprinting and Identity Correlation**

B.Tech (Cyber Security) major project, Shri Vaishnav Institute of Information Technology (SVIIT), Indore. Session July-Dec 2026.
Team: _[add team member names]_ · Guide: _[add guide name]_

OnionTrace is a **passive correlation tool**. It collects "clues" from an onion service (page template, server banner, tracker ID, email address, Bitcoin address), stores them in a shared PostgreSQL fingerprint dictionary, and ranks clearnet hosts that share the **rarest** clues with it. A clue carried by one host is strong evidence; a clue carried by thousands is almost none.

> **Scope and ethics.** OnionTrace does **not** attack Tor, confirm traffic or break anonymity. It was tested only on our own lab onion services and on public data. A match is a lead for an investigator, not proof of anyone's identity. See [Ethics](#ethics-and-safeguards) and [Limitations](#limitations).

---

## Contents
1. [How it works](#how-it-works)
2. [Results](#results)
3. [Repository layout](#repository-layout)
4. [Setup (Kali Linux)](#setup-kali-linux)
5. [Running the pipeline](#running-the-pipeline)
6. [Using the tool](#using-the-tool)
7. [Getting the HTTP Archive sample](#getting-the-http-archive-sample)
8. [Ethics and safeguards](#ethics-and-safeguards)
9. [Limitations](#limitations)
10. [References](#references)

---

## How it works

```
Lab onion shops (Docker + Tor)  ->  collector.py  ->  PostgreSQL clue dictionary  <-  clearnet hosts
 + 17 virtual shops (DB rows)          (via Tor)         (schema "oniontrace")        (HTTP Archive sample
                                                                |                      + planted twins)
                                                                v
                                                  oniontrace.py  /  dashboard.py
                                             analyze · evaluate · ablate · sweep
```

**Scoring.** Every shared clue gets a rarity weight `w = ln(N / df)`, where `N` is the number of clearnet hosts and `df` the number of hosts carrying that clue. A host's score is the sum of the weights of the clues it shares with the service.

**Confident-match rule.** A result is reported as a *confident match* only if both hold:
1. **One host clearly wins** (no tie for first place), and
2. the evidence includes **at least one rare clue**: shared by at most `--max-df` hosts (default 20).

Otherwise the tool says why: for example "3 hosts tie for first place (ambiguous)" or "only common evidence". This rule does not depend on how big the haystack is. (Our first version used a fixed score limit of 3.0, which gave four false alarms once real-scale data was added.)

**Clue types implemented:** page template hash, server banner, tracker ID, email, Bitcoin address. The database also defines six more (TLS certificate, SSH host key, favicon, ETag pattern, PGP key, username) for future work.

---

## Results

Evaluated in a controlled lab with ground truth: **22 onion services** (5 real Docker Tor shops + 17 virtual shops), **17 with a planted leak** and **5 clean controls**, searched against **6,489 clearnet hosts** (6,001 real websites from the public HTTP Archive crawl + 488 simulated and planted hosts). Rarity limit `max-df = 20`.

| Metric | Value |
|---|---|
| Leaky services | 17 |
| Precision@1 | 0.65 |
| Precision@3 | 0.71 |
| Mean reciprocal rank (MRR) | 0.69 |
| Recall (confident matches) | 0.59 |
| Control false alarms | 0 of 5 |

### By scenario

| Scenario | Services | Outcome |
|---|---|---|
| Real lab leaks (email, page template, Bitcoin, tracker) | 4 | 4 found at rank 1 |
| Exact clue (virtual) | 4 | 4 found at rank 1 |
| Multi-clue (two shared clues) | 2 | 2 found, higher score |
| Shared hosting (clue on 2, 5, 10 hosts) | 3 | 3 missed: the operator cannot be told apart |
| Near-miss (email differs by one character) | 2 | 2 missed: exact matching only |
| Weak-only (only a common template shared) | 1 | 1 missed |
| Moderate clues (two clues on ~30 and ~25 hosts) | 1 | 1 missed: unique winner, but no rare clue |
| Controls (clean, shared by 40, shared by 10, moderate look-alike, real control shop) | 5 | 5 correctly quiet |

### Ablation: remove one clue type at a time

| Clues used | Precision@1 | Recall | Control false alarms |
|---|---|---|---|
| All clues | 0.65 | 0.59 | 0 |
| Without page template | 0.53 | 0.47 | 0 |
| Without server banner | 0.65 | 0.59 | 0 |
| Without tracker ID | 0.47 | 0.47 | 0 |
| Without email | 0.47 | 0.47 | 0 |
| Without Bitcoin address | 0.53 | 0.47 | 0 |

### Sweep: how strict should "rare" be?

| `--max-df` | Precision@1 | Recall | Control false alarms |
|---|---|---|---|
| 1, 2, 5, 10, 20 | 0.65 | 0.59 | 0 |
| 50, 100, 300, 1000, 3000 | 0.65 | 0.65 | 1 |

A lenient limit finds one more leak but accuses an innocent host (a look-alike control built to be indistinguishable from the leak). We chose 20 as the cautious setting.

**Honest summary:** the method finds a planted leak whenever the clue is rare, even among thousands of real hosts. When many hosts share a clue, the data cannot separate the operator from innocent hosts, and the tool reports ambiguity instead of guessing. These are lab results with planted clues; they do not measure accuracy on real operators.

Raw outputs: [`results_v2_final.csv`](results_v2_final.csv), [`sweep_v2.csv`](sweep_v2.csv).

---

## Repository layout

| File / folder | Purpose |
|---|---|
| `db/schema.sql` | PostgreSQL schema `oniontrace` (tables, views, clue types) |
| `v2_migration.sql` | Makes the host IP optional so real websites can be stored by hostname |
| `lab/`, `docker-compose.yml` | The 5 onion shops (Docker, Tor, nginx) |
| `make_lab.py` | Builds shops 2-5 and `docker-compose.yml`; `make_lab.py addresses` writes `lab_addresses.txt` |
| `collector.py` | Visits lab onion shops through Tor and stores their clues |
| `universe.py` | Builds the clearnet side: planted twin hosts + ground truth (`python universe.py 0` for no simulated decoys) |
| `virtual_shops.py` | Adds 17 virtual shops covering the test scenarios |
| `import_public.py` | Loads the HTTP Archive CSV as real clearnet hosts |
| `oniontrace.py` | Command-line tool: `analyze`, `evaluate`, `ablate`, `sweep` |
| `dashboard.py` | Streamlit dashboard (read-only) |
| `lab_addresses.txt` | Lab onion addresses and their planted leak type (generated) |

---

## Setup (Kali Linux)

Tested on a Kali Linux VM (VirtualBox).

**1. System packages**
```bash
sudo apt update
sudo apt install -y docker.io docker-compose tor postgresql python3-venv
sudo systemctl start docker tor postgresql
```

**2. Database** (user `onion`, database `onion`; choose your own password)
```bash
sudo -u postgres psql -c "CREATE USER onion WITH PASSWORD 'choose-a-password';"
sudo -u postgres psql -c "CREATE DATABASE onion OWNER onion;"
psql -h localhost -U onion -d onion -f db/schema.sql
psql -h localhost -U onion -d onion -f v2_migration.sql
```

**3. Python environment**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install psycopg2-binary "requests[socks]" beautifulsoup4 streamlit
```

**4. Database password** (needed in every new terminal; never commit it)
```bash
export ONION_DB_PASSWORD='choose-a-password'
```
Optional: `ONION_DB_HOST` (default `localhost`), `ONION_DB_NAME` (`onion`), `ONION_DB_USER` (`onion`).

---

## Running the pipeline

**A. Build and start the lab** (needs Docker and Tor running)
```bash
python make_lab.py                      # creates shops 2-5 + docker-compose.yml (shop 1 is in the repo)
sudo docker-compose up -d --build
sleep 60                                # let Tor publish the onion addresses
python make_lab.py addresses            # writes lab_addresses.txt
python collector.py all                 # visits each shop through Tor, stores clues
```

**B. Build the evidence base** (order matters: `universe.py` clears the host tables)
```bash
python universe.py 0                    # planted twin hosts + ground truth, no simulated decoys
python virtual_shops.py                 # 17 virtual test shops
python import_public.py httparchive_sample.csv   # real websites (see below)
```

**C. Evaluate**
```bash
python oniontrace.py evaluate --csv results_v2_final.csv
python oniontrace.py ablate
python oniontrace.py sweep --csv sweep_v2.csv
```

Stop the lab with `sudo docker-compose down`.

---

## Using the tool

```bash
python oniontrace.py analyze 1                          # shop number 1-5, or a full .onion address
python oniontrace.py analyze virtualshop09.onion --top 5
python oniontrace.py analyze 1 --max-df 50              # change the rarity limit
python oniontrace.py evaluate                           # all services vs ground truth + per-scenario table
python oniontrace.py ablate                             # remove one clue type at a time
python oniontrace.py sweep                              # try rarity limits from 1 to 3000
```

Example verdicts printed by `analyze`:
```
VERDICT: confident match -> 203.0.113.10/32  (unique best host; rarest shared clue is on 1 host(s))
VERDICT: no confident match  (only common evidence (rarest shared clue is on 25 hosts, limit 20))
VERDICT: no confident match  (10 hosts tie for first place (ambiguous))
```

**Dashboard**
```bash
streamlit run dashboard.py      # opens http://localhost:8501
```
Tabs: *Analyze a service*, *Evaluation*, *Ablation & sweep*, *About & ethics*. The sidebar slider sets `max-df` live.

---

## Getting the HTTP Archive sample

The real-website data comes from the public [HTTP Archive](https://httparchive.org) crawl, queried in Google BigQuery (free tier) and exported as CSV. The CSV is **not** included in this repository. Create `httparchive_sample.csv` with the columns `page,server,tracker`:

```sql
SELECT
  page,
  MAX(IF(is_main_document,
         (SELECT value FROM UNNEST(response_headers) WHERE LOWER(name) = 'server' LIMIT 1),
         NULL)) AS server,
  MAX(REGEXP_EXTRACT(url, r'googletagmanager\.com/gtag/js\?id=([A-Za-z0-9-]+)')) AS tracker
FROM `httparchive.crawl.requests`
WHERE date = '<latest crawl date>' AND client = 'desktop' AND is_root_page
GROUP BY page
HAVING server IS NOT NULL
LIMIT 30000
```
Check the column names in the BigQuery schema tab and the dry-run cost estimate before running. `LIMIT` does not reduce the cost of the scan. Our own code never fetches anything from any website.

---

## Ethics and safeguards

- Only our **own lab onion services** are visited. `collector.py` refuses any address not listed in `lab_addresses.txt`.
- Every request is written to the `crawl_request` audit table.
- Real-world data is limited to the **public HTTP Archive crawl**. No real site or person is named as a finding.
- Simulated hosts use reserved test ranges (198.18.0.0/15 and 203.0.113.0/24), so no real server is involved.
- The method is **passive**. It does not attack Tor, confirm traffic or try to break anonymity.
- Lab emails use the reserved `example.test` domain; the Bitcoin address is a fake testnet value.
- The database password is read from an environment variable and is never stored in code.

## Limitations

- 22 services (17 leaky): one more or fewer find moves recall by about 0.06.
- Only 5 of the 22 services are live Tor shops; the 17 virtual shops are database rows that test scoring, not collection.
- Planted leaks are exact; real operators leak less often and less cleanly.
- The real HTTP Archive data holds only server banners and tracker IDs, and names sites rather than servers (no IP addresses). Email, Bitcoin and page-template clues exist only on planted hosts.
- Matching is exact: a one-character typo defeats it.
- The rarity limit of 20 was chosen after seeing the controls and the sweep, so it is tuned to this lab.
- A match is a lead for an investigator, not proof of identity.

**Future work:** TLS certificate, SSH host key, favicon, PGP and username clues; fuzzy matching; real Internet-scan data with IPs (for example Censys, within legal limits); Bitcoin transaction-graph analysis; stylometry; VPN and hosting-range attribution; a larger noisy lab with precision-recall curves.

## References

1. M. W. Al Nabki et al., "Classifying illegal activities on Tor network based on web textual contents," EACL, 2017.
2. A. Biryukov, I. Pustogarov, R.-P. Weinmann, "Trawling for Tor hidden services," IEEE S&P, 2013.
3. A. Biryukov et al., "Content and popularity analysis of Tor hidden services," arXiv:1308.6768.
4. I. Sanchez-Rola, D. Balzarotti, I. Santos, "The onions have eyes," WWW, 2017.
5. M. Weber et al., "Anti-money laundering in Bitcoin," arXiv:1908.02591.
6. N. Christin, "Traveling the Silk Road," WWW, 2013.
7. R. Dingledine, N. Mathewson, P. Syverson, "Tor: The second-generation onion router," USENIX Security, 2004.
8. Z. Durumeric et al., "A search engine backed by Internet-wide scanning," ACM CCS, 2015.
9. G. Branwen et al., "Dark Net Market archives, 2011-2015," gwern.net/dnm-archive.
10. HTTP Archive, httparchive.org.

## Disclaimer

Academic prototype for research and education. Do not use it to investigate real individuals or systems you are not authorised to examine.
