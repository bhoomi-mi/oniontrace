"""Load a real public-web sample (HTTP Archive export) into the clearnet table.

  python import_public.py httparchive_sample.csv

CSV columns (header required):  page,server,tracker
  page    = the site's URL or hostname          (required)
  server  = the HTTP 'Server' header, if any
  tracker = Google tag / Analytics ID, if any    (e.g. G-ABC123XYZ0 or UA-1234-1)
Only public, already-collected crawl data is read. Nothing is fetched from any website.
Run it AFTER universe.py and virtual_shops.py. Safe to re-run (old import is replaced).
"""
import csv
import os
import sys
from urllib.parse import urlparse

import psycopg2
from psycopg2.extras import execute_values

T_TRACKER, T_BANNER = 7, 5
SOURCE = "httparchive"


def connect():
    return psycopg2.connect(
        host=os.environ.get("ONION_DB_HOST", "localhost"),
        dbname=os.environ.get("ONION_DB_NAME", "onion"),
        user=os.environ.get("ONION_DB_USER", "onion"),
        password=os.environ["ONION_DB_PASSWORD"],
        options="-c search_path=oniontrace",
    )


def hostname(page):
    page = page.strip()
    host = urlparse(page if "://" in page else "//" + page).hostname
    return host.lower() if host else None


def main(path):
    # 1. read the CSV, one record per unique hostname
    records = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            h = hostname(row.get("page") or "")
            if not h or h in records:
                continue
            records[h] = ((row.get("server") or "").strip(), (row.get("tracker") or "").strip())
    if not records:
        sys.exit("No usable rows found. Check the CSV header: page,server,tracker")

    conn = connect()
    cur = conn.cursor()
    cur.execute("DELETE FROM clearnet_host WHERE source=%s", (SOURCE,))     # replace an older import

    # 2. fingerprints: insert each distinct value once, remember its id
    wanted = {(T_BANNER, s) for s, _ in records.values() if s} | {(T_TRACKER, t) for _, t in records.values() if t}
    execute_values(cur, "INSERT INTO fingerprint (type_id, value) VALUES %s ON CONFLICT (type_id, value) DO NOTHING",
                   sorted(wanted))
    cur.execute("SELECT type_id, value, fp_id FROM fingerprint WHERE type_id IN (%s, %s)", (T_BANNER, T_TRACKER))
    fp_id = {(t, v): i for t, v, i in cur.fetchall()}

    # 3. hosts (no IP: the public data names sites, not servers)
    hosts = sorted(records)
    execute_values(cur, "INSERT INTO clearnet_host (hostname, source, is_decoy) VALUES %s "
                        "ON CONFLICT DO NOTHING", [(h, SOURCE, True) for h in hosts])
    cur.execute("SELECT hostname, host_id FROM clearnet_host WHERE source=%s", (SOURCE,))
    host_id = dict(cur.fetchall())

    # 4. host <-> fingerprint links
    links = []
    for h, (server, tracker) in records.items():
        if server:
            links.append((host_id[h], fp_id[(T_BANNER, server)]))
        if tracker:
            links.append((host_id[h], fp_id[(T_TRACKER, tracker)]))
    execute_values(cur, "INSERT INTO host_fingerprint (host_id, fp_id) VALUES %s ON CONFLICT DO NOTHING", links)
    conn.commit()
    cur.execute("SELECT count(*) FROM clearnet_host")
    print(f"OK  imported hosts={len(hosts)}  links={len(links)}  total clearnet hosts now={cur.fetchone()[0]}")
    conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python import_public.py <file.csv>")
    main(sys.argv[1])
