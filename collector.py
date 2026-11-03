import hashlib
import json
import os
import re
import sys

import psycopg2
import requests
from bs4 import BeautifulSoup

PROXIES = {"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"}
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
BTC_RE = re.compile(r"\b(?:bc1|tb1)[a-z0-9]{25,60}\b")
TRACKER_RE = re.compile(r"\b(?:UA-\d{4,10}-\d{1,3}|G-[A-Z0-9]{8,12})\b")
T_TRACKER, T_STRUCT, T_BANNER, T_EMAIL, T_BTC = 7, 4, 5, 8, 11


def connect():
    return psycopg2.connect(
        host=os.environ.get("ONION_DB_HOST", "localhost"),
        dbname=os.environ.get("ONION_DB_NAME", "onion"),
        user=os.environ.get("ONION_DB_USER", "onion"),
        password=os.environ["ONION_DB_PASSWORD"],
        options="-c search_path=oniontrace",
    )


def lab_plan():
    plan = {}
    with open("lab_addresses.txt") as f:
        for line in f:
            parts = line.split()
            if parts:
                plan[parts[0]] = parts[1] if len(parts) > 1 else "none"
    return plan


def add_fp(cur, type_id, value):
    cur.execute(
        "INSERT INTO fingerprint (type_id, value) VALUES (%s, %s) "
        "ON CONFLICT (type_id, value) DO NOTHING", (type_id, value))
    cur.execute("SELECT fp_id FROM fingerprint WHERE type_id=%s AND value=%s", (type_id, value))
    return cur.fetchone()[0]


def fetch(url):
    return requests.get(url, proxies=PROXIES, timeout=180)


def collect(address):
    if not address.endswith(".onion"):
        sys.exit("Address must end with .onion")
    if address not in lab_plan():
        sys.exit("Refusing: address is not in lab_addresses.txt (we only visit our own lab).")

    url = "http://" + address
    r = fetch(url)
    soup = BeautifulSoup(r.text, "html.parser")
    tag_sequence = ",".join(t.name for t in soup.find_all(True))

    clues = [(T_STRUCT, hashlib.sha256(tag_sequence.encode()).hexdigest())]
    if r.headers.get("Server"):
        clues.append((T_BANNER, r.headers["Server"]))
    clues += [(T_EMAIL, e.lower()) for e in sorted(set(EMAIL_RE.findall(r.text)))]
    clues += [(T_BTC, b) for b in sorted(set(BTC_RE.findall(r.text)))]
    clues += [(T_TRACKER, t) for t in sorted(set(TRACKER_RE.findall(r.text)))]

    conn = connect()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO onion_service (onion_address, source, is_lab) VALUES (%s, 'lab', TRUE) "
        "ON CONFLICT (onion_address) DO UPDATE SET last_seen = now() RETURNING service_id",
        (address,))
    service_id = cur.fetchone()[0]
    cur.execute(
        "INSERT INTO crawl_request (service_id, url, status_code, headers, body_sha256) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING request_id",
        (service_id, url, r.status_code, json.dumps(dict(r.headers)),
         hashlib.sha256(r.content).hexdigest()))
    request_id = cur.fetchone()[0]
    for type_id, value in clues:
        fp_id = add_fp(cur, type_id, value)
        cur.execute(
            "INSERT INTO service_fingerprint (service_id, fp_id, request_id) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING", (service_id, fp_id, request_id))
    conn.commit()
    conn.close()
    print(f"OK  {address[:12]}...  status={r.status_code}  service_id={service_id}  clues_saved={len(clues)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python collector.py <address>.onion   |   python collector.py all")
    if sys.argv[1] == "all":
        for addr in lab_plan():
            try:
                collect(addr)
            except Exception as e:
                print(f"FAILED {addr[:12]}...  {type(e).__name__}: {e}")
    else:
        collect(sys.argv[1])
