import hashlib
import os
import random
import sys

import psycopg2

T_TRACKER, T_STRUCT, T_BANNER, T_EMAIL, T_BTC = 7, 4, 5, 8, 11
LEAK_TYPE = {"email": T_EMAIL, "template": T_STRUCT, "btc": T_BTC, "tracker": T_TRACKER}
random.seed(42)


def connect():
    return psycopg2.connect(
        host=os.environ.get("ONION_DB_HOST", "localhost"),
        dbname=os.environ.get("ONION_DB_NAME", "onion"),
        user=os.environ.get("ONION_DB_USER", "onion"),
        password=os.environ["ONION_DB_PASSWORD"],
        options="-c search_path=oniontrace",
    )


def lab_plan():
    plan = []
    with open("lab_addresses.txt") as f:
        for line in f:
            parts = line.split()
            if parts:
                plan.append((parts[0], parts[1] if len(parts) > 1 else "none"))
    return plan


def add_fp(cur, type_id, value):
    cur.execute(
        "INSERT INTO fingerprint (type_id, value) VALUES (%s, %s) "
        "ON CONFLICT (type_id, value) DO NOTHING", (type_id, value))
    cur.execute("SELECT fp_id FROM fingerprint WHERE type_id=%s AND value=%s", (type_id, value))
    return cur.fetchone()[0]


def add_host(cur, ip, decoy):
    cur.execute("INSERT INTO clearnet_host (ip, source, is_decoy) VALUES (%s, 'lab-sim', %s) "
                "RETURNING host_id", (ip, decoy))
    return cur.fetchone()[0]


def link(cur, host_id, fp_id):
    cur.execute("INSERT INTO host_fingerprint (host_id, fp_id) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING", (host_id, fp_id))


def service_clues(cur, address):
    cur.execute("SELECT service_id FROM onion_service WHERE onion_address=%s", (address,))
    row = cur.fetchone()
    if not row:
        sys.exit(f"Service {address[:12]}... not found. Run:  python collector.py all")
    cur.execute(
        "SELECT f.type_id, f.fp_id, f.value FROM service_fingerprint sf "
        "JOIN fingerprint f USING (fp_id) WHERE sf.service_id=%s", (row[0],))
    clues = {}
    for t, fp, v in cur.fetchall():
        clues.setdefault(t, (fp, v))
    return row[0], clues


def main(n_decoys):
    conn = connect()
    cur = conn.cursor()
    plan = lab_plan()
    shops = [(addr, leak) + service_clues(cur, addr) for addr, leak in plan]

    banner = next((c[T_BANNER][1] for _, _, _, c in shops if T_BANNER in c), "nginx/1.22.1")
    banners = [banner, banner, "Apache/2.4.57", "nginx/1.18.0", "Microsoft-IIS/10.0"]
    default_page = hashlib.sha256(b"default-nginx-welcome-page").hexdigest()

    cur.execute("TRUNCATE clearnet_host, host_fingerprint, ground_truth RESTART IDENTITY CASCADE")

    for i in range(n_decoys):
        host_id = add_host(cur, f"198.18.{i // 250}.{i % 250 + 1}", True)
        link(cur, host_id, add_fp(cur, T_BANNER, random.choice(banners)))
        if random.random() < 0.4:
            link(cur, host_id, add_fp(cur, T_STRUCT, default_page))
        else:
            link(cur, host_id, add_fp(cur, T_STRUCT,
                                      hashlib.sha256(str(random.getrandbits(64)).encode()).hexdigest()))
        if random.random() < 0.3:
            link(cur, host_id, add_fp(cur, T_EMAIL, f"user{random.randint(1, 10**6)}@example.test"))
        if random.random() < 0.1:
            link(cur, host_id, add_fp(cur, T_BTC, f"tb1qdecoy{random.getrandbits(80):x}"))
        if random.random() < 0.1:
            link(cur, host_id, add_fp(cur, T_TRACKER, f"UA-{random.randint(100000, 999999)}-1"))

    for idx, (addr, leak, service_id, clues) in enumerate(shops):
        if leak == "none":
            cur.execute("INSERT INTO ground_truth (service_id, host_id, leak_type) VALUES (%s, NULL, 'none')",
                        (service_id,))
            print(f"shop {idx + 1}: control, no twin")
            continue
        t = LEAK_TYPE[leak]
        if t not in clues:
            sys.exit(f"Shop {idx + 1} has no '{leak}' clue. Check the collector output / page.")
        twin = add_host(cur, f"203.0.113.{10 + idx}", False)
        link(cur, twin, clues[t][0])
        link(cur, twin, add_fp(cur, T_BANNER, banner))
        cur.execute("INSERT INTO ground_truth (service_id, host_id, leak_type) VALUES (%s, %s, %s)",
                    (service_id, twin, leak))
        print(f"shop {idx + 1}: leak={leak:<8} twin_host_id={twin}")
    conn.commit()
    conn.close()
    print(f"OK  decoys={n_decoys}  shops={len(shops)}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 300)
