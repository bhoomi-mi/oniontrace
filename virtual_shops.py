"""OnionTrace virtual shops: 17 extra test shops with realistic, messy leak scenarios.

  python virtual_shops.py          (run AFTER universe.py; safe to re-run)

The 5 real Docker shops prove the collector works. These 15 shops exist only as database rows
(clue profiles), so we can test harder cases without 20 containers. Every host is simulated
(198.19.0.0/16, a reserved benchmarking range) - no real server is involved.

Scenarios (the label is stored in ground_truth.leak_type):
  exact_*            twin host shares ONE rare clue            -> should be found
  multi_clue         twin shares TWO rare clues                -> found, higher score
  shared_hosting_K   clue is shared by K hosts (shared hosting) -> twin cannot be told apart
  near_miss          twin has the email with ONE character changed -> not found (honest miss)
  weak_only          twin shares only common things            -> not found (honest miss)
  moderate_clues_30  ONE host shares two clues that ~30 / ~25 hosts carry -> unique best, but only moderately rare evidence
  control_moderate_30 same pattern, but it is NOT the operator           -> the trap: looks the same as the line above
  control_clean      no twin, no shared clue                   -> correctly quiet
  control_shared_K   no twin, but a clue shared by K unrelated hosts -> quiet if K is large
"""
import hashlib
import os
import random
import sys

import psycopg2

T_STRUCT, T_BANNER, T_TRACKER, T_EMAIL, T_BTC = 4, 5, 7, 8, 11
rng = random.Random(7)                                  # fixed seed -> same result every run

# (label, kind, how many shared-by hosts or None)
PLAN = [
    ("exact_email", "exact", T_EMAIL), ("exact_btc", "exact", T_BTC),
    ("exact_tracker", "exact", T_TRACKER), ("exact_template", "exact", T_STRUCT),
    ("multi_clue", "multi", None), ("multi_clue", "multi", None),
    ("shared_hosting_2", "shared", 2), ("shared_hosting_5", "shared", 5), ("shared_hosting_10", "shared", 10),
    ("near_miss", "near", None), ("near_miss", "near", None),
    ("weak_only", "weak", None),
    ("moderate_clues_30", "mid", 30), ("control_moderate_30", "mid_control", 30),
    ("control_clean", "control", 0), ("control_shared_40", "control", 40), ("control_shared_10", "control", 10),
]


def connect():
    return psycopg2.connect(
        host=os.environ.get("ONION_DB_HOST", "localhost"),
        dbname=os.environ.get("ONION_DB_NAME", "onion"),
        user=os.environ.get("ONION_DB_USER", "onion"),
        password=os.environ["ONION_DB_PASSWORD"],
        options="-c search_path=oniontrace",
    )


def add_fp(cur, type_id, value):
    cur.execute("INSERT INTO fingerprint (type_id, value) VALUES (%s, %s) "
                "ON CONFLICT (type_id, value) DO NOTHING", (type_id, value))
    cur.execute("SELECT fp_id FROM fingerprint WHERE type_id=%s AND value=%s", (type_id, value))
    return cur.fetchone()[0]


class Ips:
    """hands out unused simulated IPs in 198.19.x.y"""
    def __init__(self):
        self.i = 0

    def next(self):
        self.i += 1
        return f"198.19.{self.i // 250}.{self.i % 250 + 1}"


def add_host(cur, ips):
    cur.execute("INSERT INTO clearnet_host (ip, source, is_decoy) VALUES (%s, 'virtual-sim', TRUE) "
                "RETURNING host_id", (ips.next(),))
    return cur.fetchone()[0]


def link(cur, host_id, fp_id):
    cur.execute("INSERT INTO host_fingerprint (host_id, fp_id) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING", (host_id, fp_id))


def main():
    conn = connect()
    cur = conn.cursor()

    # most common banner already in the universe = the 'distractor' every shop and twin shares
    cur.execute("""SELECT f.fp_id FROM fingerprint f JOIN host_fingerprint hf USING (fp_id)
                   WHERE f.type_id=%s GROUP BY f.fp_id ORDER BY count(*) DESC LIMIT 1""", (T_BANNER,))
    row = cur.fetchone()
    if not row:
        sys.exit("No clearnet universe found. Run universe.py first.")
    banner = row[0]
    default_page = hashlib.sha256(b"default-nginx-welcome-page").hexdigest()

    # clean up an earlier run of this script (answer-key rows first: they point at services/hosts)
    cur.execute("DELETE FROM ground_truth WHERE service_id IN (SELECT service_id FROM onion_service WHERE source='virtual')")
    cur.execute("DELETE FROM onion_service WHERE source='virtual'")
    cur.execute("DELETE FROM clearnet_host WHERE source='virtual-sim'")

    ips = Ips()
    for n, (label, kind, arg) in enumerate(PLAN, 1):
        address = f"virtualshop{n:02d}.onion"
        cur.execute("INSERT INTO onion_service (onion_address, source, is_lab) VALUES (%s,'virtual',FALSE) "
                    "RETURNING service_id", (address,))
        sid = cur.fetchone()[0]

        # the shop's own clues
        email = f"owner{n:02d}-{rng.randint(1000, 9999)}@shop.example.test"
        own = {
            T_EMAIL: add_fp(cur, T_EMAIL, email),
            T_STRUCT: add_fp(cur, T_STRUCT, default_page if kind == "weak" else
                             hashlib.sha256(f"template-{n}-{rng.getrandbits(32)}".encode()).hexdigest()),
            T_BANNER: banner,
        }
        if kind in ("exact", "multi") and (arg == T_BTC or kind == "multi"):
            own[T_BTC] = add_fp(cur, T_BTC, f"tb1qvirtual{n:02d}{rng.getrandbits(80):x}")
        if kind == "exact" and arg == T_TRACKER:
            own[T_TRACKER] = add_fp(cur, T_TRACKER, f"UA-{900100 + n}-1")
        if kind in ("mid", "mid_control"):
            own[T_TRACKER] = add_fp(cur, T_TRACKER, f"UA-{900200 + n}-1")
        for fp in own.values():
            cur.execute("INSERT INTO service_fingerprint (service_id, fp_id) VALUES (%s,%s)", (sid, fp))

        true_host = None
        if kind == "exact":
            true_host = add_host(cur, ips)
            link(cur, true_host, own[arg])
            link(cur, true_host, banner)
        elif kind == "multi":
            true_host = add_host(cur, ips)
            link(cur, true_host, own[T_EMAIL])
            link(cur, true_host, own[T_BTC])
            link(cur, true_host, banner)
        elif kind == "shared":                         # twin + (K-1) unrelated hosts all share the clue
            true_host = add_host(cur, ips)
            for h in [true_host] + [add_host(cur, ips) for _ in range(arg - 1)]:
                link(cur, h, own[T_EMAIL])
                link(cur, h, banner)
        elif kind == "near":                           # one character of the email is different
            true_host = add_host(cur, ips)
            link(cur, true_host, add_fp(cur, T_EMAIL, email.replace("owner", "0wner", 1)))
            link(cur, true_host, banner)
        elif kind == "weak":                           # only common things in common
            true_host = add_host(cur, ips)
            for h in [true_host] + [add_host(cur, ips) for _ in range(300)]:   # a template 300+ hosts use
                link(cur, h, own[T_STRUCT])
                link(cur, h, banner)
        elif kind in ("mid", "mid_control"):           # two moderately common clues; ONE host has both
            a = add_host(cur, ips)
            for h in [a] + [add_host(cur, ips) for _ in range(arg - 1)]:          # arg hosts share the email
                link(cur, h, own[T_EMAIL])
                link(cur, h, banner)
            for h in [a] + [add_host(cur, ips) for _ in range(arg - 6)]:          # arg-5 hosts share the tracker
                link(cur, h, own[T_TRACKER])
                link(cur, h, banner)
            true_host = a if kind == "mid" else None
        elif kind == "control" and arg:                # unrelated hosts happen to share a clue
            for _ in range(arg):
                h = add_host(cur, ips)
                link(cur, h, own[T_EMAIL])
                link(cur, h, banner)
        cur.execute("INSERT INTO ground_truth (service_id, host_id, leak_type) VALUES (%s,%s,%s)",
                    (sid, true_host, label))
        print(f"{address}  {label:<20} twin_host_id={true_host}")
    conn.commit()
    cur.execute("SELECT count(*) FROM clearnet_host")
    print(f"OK  virtual shops={len(PLAN)}  clearnet hosts now={cur.fetchone()[0]}")
    conn.close()


if __name__ == "__main__":
    main()
