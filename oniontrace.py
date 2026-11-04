"""OnionTrace command-line tool.

  python oniontrace.py analyze <address.onion | shop-number> [--top 5]
  python oniontrace.py evaluate [--csv results.csv]
  python oniontrace.py ablate
  (all accept --min-score, default 3.0 = the 'confident match' threshold)
"""
import argparse
import csv
import math
import os
import sys

import psycopg2

TYPE_NAMES = {4: "page template", 5: "server banner", 7: "tracker ID", 8: "email", 11: "bitcoin address"}


def connect():
    return psycopg2.connect(
        host=os.environ.get("ONION_DB_HOST", "localhost"),
        dbname=os.environ.get("ONION_DB_NAME", "onion"),
        user=os.environ.get("ONION_DB_USER", "onion"),
        password=os.environ["ONION_DB_PASSWORD"],
        options="-c search_path=oniontrace",
    )


def table(headers, rows):
    rows = [[str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(line)
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)))


def resolve(cur, arg):
    """accept a full address or a shop number (1-5, the order in lab_addresses.txt)"""
    if arg.isdigit():
        with open("lab_addresses.txt") as f:
            lines = [l.split()[0] for l in f if l.strip()]
        arg = lines[int(arg) - 1]
    cur.execute("SELECT service_id, onion_address FROM onion_service WHERE onion_address=%s", (arg,))
    row = cur.fetchone()
    if not row:
        sys.exit("Service not found in the database. Run:  python collector.py all")
    return row


def n_hosts(cur):
    cur.execute("SELECT count(*) FROM clearnet_host")
    return cur.fetchone()[0]


def rankings(cur, exclude=()):
    """service_id -> [(host_id, score, rank)], optionally ignoring some clue types (for ablation)."""
    cur.execute("""
        WITH cand AS (
          SELECT sf.service_id, hf.host_id, SUM(w.weight) AS score
          FROM service_fingerprint sf
          JOIN fingerprint f USING (fp_id)
          JOIN host_fingerprint hf USING (fp_id)
          JOIN fp_weight w USING (fp_id)
          WHERE f.type_id <> ALL(%s)
          GROUP BY sf.service_id, hf.host_id
          HAVING SUM(w.weight) > 0)
        SELECT service_id, host_id, score,
               RANK() OVER (PARTITION BY service_id ORDER BY score DESC) AS rnk
        FROM cand ORDER BY service_id, rnk, host_id""", (list(exclude) or [-1],))
    out = {}
    for s, h, sc, rk in cur.fetchall():
        out.setdefault(s, []).append((h, float(sc), rk))
    return out


def cmd_analyze(cur, args):
    service_id, address = resolve(cur, args.target)
    ln_n = math.log(n_hosts(cur))
    cur.execute("""
        SELECT hf.host_id, COALESCE(h.hostname, h.ip::text), SUM(w.weight) AS score,
               array_agg(ft.type_id::text || ':' || round(w.weight::numeric, 2)::text
                         ORDER BY w.weight DESC) AS evidence
        FROM service_fingerprint sf
        JOIN host_fingerprint hf USING (fp_id)
        JOIN fp_weight w USING (fp_id)
        JOIN fingerprint f USING (fp_id)
        JOIN fingerprint_type ft ON ft.type_id = f.type_id
        JOIN clearnet_host h ON h.host_id = hf.host_id
        WHERE sf.service_id = %s
        GROUP BY hf.host_id, h.hostname, h.ip HAVING SUM(w.weight) > 0
        ORDER BY score DESC, hf.host_id LIMIT %s""", (service_id, args.top))
    rows = cur.fetchall()
    print(f"Service: {address}")
    if not rows:
        print("No candidates at all.")
        return
    out = []
    for i, (host_id, ip, score, ev) in enumerate(rows, 1):
        pretty = ", ".join(f"{TYPE_NAMES.get(int(e.split(':')[0]), e.split(':')[0])} ({e.split(':')[1]})" for e in ev)
        out.append([i, ip, f"{min(100, round(100 * float(score) / ln_n))}%", f"{float(score):.2f}", pretty])
    table(["Rank", "Clearnet host", "Confidence", "Score", "Shared evidence (rarity weight)"], out)
    best = float(rows[0][2])
    if best >= args.min_score:
        print(f"\nVERDICT: confident match -> {rows[0][1]}  (score {best:.2f} >= {args.min_score})")
    else:
        print(f"\nVERDICT: no confident match (best score {best:.2f} < {args.min_score})")


def evaluate(cur, min_score, exclude=()):
    ranks = rankings(cur, exclude)
    cur.execute("""SELECT g.service_id, g.leak_type, g.host_id, s.onion_address
                   FROM ground_truth g JOIN onion_service s USING (service_id) ORDER BY g.service_id""")
    rows, leaky, p1, p3, rr, detected, control_fp = [], 0, 0, 0, 0.0, 0, 0
    for service_id, leak, true_host, address in cur.fetchall():
        cands = ranks.get(service_id, [])
        best = cands[0] if cands else None
        if true_host is None:                                        # control shop
            alarm = best is not None and best[1] >= min_score
            control_fp += alarm
            rows.append([service_id, leak, "-", "-", best and best[0] or "-",
                         f"{best[1]:.2f}" if best else "-", "FALSE ALARM" if alarm else "OK (no confident match)"])
            continue
        leaky += 1
        true_score = next((sc for h, sc, rk in cands if h == true_host), None)
        # pessimistic ties: every host scoring at least as high as the true host counts ahead of it
        true_rank = sum(1 for h, sc, rk in cands if sc >= true_score) if true_score is not None else None
        if true_rank == 1:
            p1 += 1
        if true_rank is not None and true_rank <= 3:
            p3 += 1
        rr += 1.0 / true_rank if true_rank else 0.0
        found = true_rank == 1 and true_score >= min_score
        detected += found
        rows.append([service_id, leak, true_host, true_rank or "not found", best[0] if best else "-",
                     f"{best[1]:.2f}" if best else "-", "FOUND" if found else "MISSED"])
    return rows, dict(leaky=leaky, p1=p1 / leaky if leaky else 0, p3=p3 / leaky if leaky else 0,
                      mrr=rr / leaky if leaky else 0, recall=detected / leaky if leaky else 0,
                      control_fp=control_fp)


def cmd_evaluate(cur, args):
    rows, m = evaluate(cur, args.min_score)
    headers = ["Shop", "Planted leak", "True host", "True host rank", "Best guess", "Score", "Result"]
    table(headers, rows)
    print(f"\nLeaky shops: {m['leaky']}   precision@1: {m['p1']:.2f}   precision@3: {m['p3']:.2f}"
          f"   MRR: {m['mrr']:.2f}   recall (confident): {m['recall']:.2f}"
          f"   control false alarms: {m['control_fp']}   (threshold {args.min_score})")
    # per-scenario summary: how each kind of leak (or control) fared
    groups = {}
    for r in rows:
        groups.setdefault(r[1], []).append(r)
    summary = []
    for leak, rs in groups.items():
        outcome = {}
        for r in rs:
            outcome[r[-1]] = outcome.get(r[-1], 0) + 1
        ranks = [str(r[3]) for r in rs if r[3] != "-"]
        summary.append([leak, len(rs), ", ".join(f"{n} {k}" for k, n in outcome.items()),
                        "/".join(ranks) if ranks else "-"])
    print("\nBy scenario:")
    table(["Scenario", "Shops", "Outcome", "True host rank(s)"], summary)
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(headers)
            w.writerows(rows)
        print(f"Saved {args.csv}")


def cmd_ablate(cur, args):
    out = []
    for label, excl in [("none (all clues)", ())] + [(f"without {n}", (t,)) for t, n in TYPE_NAMES.items()]:
        _, m = evaluate(cur, args.min_score, excl)
        out.append([label, f"{m['p1']:.2f}", f"{m['recall']:.2f}", m["control_fp"]])
    table(["Clues used", "precision@1", "recall (confident)", "control false alarms"], out)


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--min-score", type=float, default=3.0)
    p = argparse.ArgumentParser(prog="oniontrace")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", parents=[common])
    a.add_argument("target")
    a.add_argument("--top", type=int, default=5)
    e = sub.add_parser("evaluate", parents=[common])
    e.add_argument("--csv")
    sub.add_parser("ablate", parents=[common])
    args = p.parse_args()
    conn = connect()
    cur = conn.cursor()
    {"analyze": cmd_analyze, "evaluate": cmd_evaluate, "ablate": cmd_ablate}[args.cmd](cur, args)
    conn.close()


if __name__ == "__main__":
    main()
