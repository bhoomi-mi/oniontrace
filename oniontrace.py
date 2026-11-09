"""OnionTrace command-line tool.

  python oniontrace.py analyze <address.onion | shop-number> [--top 5]
  python oniontrace.py evaluate [--csv results.csv]
  python oniontrace.py ablate
  python oniontrace.py sweep [--csv sweep.csv]
  (all accept --max-df, default 20)

A result is a 'confident match' only if BOTH are true:
  1. one host clearly beats all others (no tie for first place), and
  2. the evidence includes at least one clue shared by at most --max-df clearnet hosts.
Rule 2 does not depend on how big the haystack is, so it keeps working on real-scale data.
"""
import argparse
import csv
import math
import os
import sys

import psycopg2

TYPE_NAMES = {4: "page template", 5: "server banner", 7: "tracker ID", 8: "email", 11: "bitcoin address"}
SWEEP_CAPS = [1, 2, 5, 10, 20, 50, 100, 300, 1000, 3000]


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
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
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
    """service_id -> [(host_id, score, rank, rarest)] best first.
    rarest = df of the rarest clue the host shares with the service (smaller = stronger evidence).
    Optionally ignores some clue types (for ablation)."""
    cur.execute("""
        WITH cand AS (
          SELECT sf.service_id, hf.host_id,
                 ROUND(SUM(w.weight)::numeric, 6) AS score, MIN(w.df) AS rarest
          FROM service_fingerprint sf
          JOIN fingerprint f USING (fp_id)
          JOIN host_fingerprint hf USING (fp_id)
          JOIN fp_weight w USING (fp_id)
          WHERE f.type_id <> ALL(%s)
          GROUP BY sf.service_id, hf.host_id
          HAVING SUM(w.weight) > 0)
        SELECT service_id, host_id, score, RANK() OVER (PARTITION BY service_id ORDER BY score DESC) AS rnk, rarest
        FROM cand ORDER BY service_id, score DESC, host_id""", (list(exclude) or [-1],))
    out = {}
    for s, h, sc, rk, rarest in cur.fetchall():
        out.setdefault(s, []).append((h, float(sc), rk, rarest))
    return out


def verdict(cands, max_df):
    """-> (is_confident, reason). cands = ranked list from rankings()."""
    if not cands:
        return False, "no shared clues at all"
    best = cands[0]
    ties = sum(1 for c in cands if c[1] >= best[1])
    if ties > 1:
        return False, f"{ties} hosts tie for first place (ambiguous)"
    if best[3] > max_df:
        return False, f"only common evidence (rarest shared clue is on {best[3]} hosts, limit {max_df})"
    return True, f"unique best host; rarest shared clue is on {best[3]} host(s)"


def cmd_analyze(cur, args):
    service_id, address = resolve(cur, args.target)
    ln_n = math.log(n_hosts(cur))
    cur.execute("""
        SELECT hf.host_id, COALESCE(h.hostname, h.ip::text), SUM(w.weight) AS score,
               array_agg(f.type_id::text || ':' || round(w.weight::numeric, 2)::text || ':' || w.df::text
                         ORDER BY w.weight DESC) AS evidence
        FROM service_fingerprint sf
        JOIN host_fingerprint hf USING (fp_id)
        JOIN fp_weight w USING (fp_id)
        JOIN fingerprint f USING (fp_id)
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
    for i, (host_id, name, score, ev) in enumerate(rows, 1):
        pretty = ", ".join(
            f"{TYPE_NAMES.get(int(t), t)} (weight {w}, on {df} hosts)"
            for t, w, df in (e.split(":") for e in ev))
        out.append([i, name, f"{min(100, round(100 * float(score) / ln_n))}%", f"{float(score):.2f}", pretty])
    table(["Rank", "Clearnet host", "Confidence", "Score", "Shared evidence"], out)
    ok, why = verdict(rankings(cur).get(service_id, []), args.max_df)
    print(f"\nVERDICT: {'confident match -> ' + str(rows[0][1]) if ok else 'no confident match'}  ({why})")


def evaluate(cur, max_df, exclude=()):
    ranks = rankings(cur, exclude)
    cur.execute("""SELECT g.service_id, g.leak_type, g.host_id
                   FROM ground_truth g ORDER BY g.service_id""")
    rows, leaky, p1, p3, rr, detected, control_fp = [], 0, 0, 0, 0.0, 0, 0
    for service_id, leak, true_host in cur.fetchall():
        cands = ranks.get(service_id, [])
        best = cands[0] if cands else None
        ok, _ = verdict(cands, max_df)
        if true_host is None:                                        # control shop
            control_fp += ok
            rows.append([service_id, leak, "-", "-", best[0] if best else "-",
                         f"{best[1]:.2f}" if best else "-", "FALSE ALARM" if ok else "OK (no confident match)"])
            continue
        leaky += 1
        mine = next((c for c in cands if c[0] == true_host), None)
        # pessimistic ties: every host scoring at least as high as the true host counts ahead of it
        true_rank = sum(1 for c in cands if c[1] >= mine[1]) if mine else None
        p1 += true_rank == 1
        p3 += bool(true_rank and true_rank <= 3)
        rr += 1.0 / true_rank if true_rank else 0.0
        found = true_rank == 1 and mine[3] <= max_df
        detected += found
        rows.append([service_id, leak, true_host, true_rank or "not found", best[0] if best else "-",
                     f"{best[1]:.2f}" if best else "-", "FOUND" if found else "MISSED"])
    n = leaky or 1
    return rows, dict(leaky=leaky, p1=p1 / n, p3=p3 / n, mrr=rr / n, recall=detected / n, control_fp=control_fp)


def cmd_evaluate(cur, args):
    rows, m = evaluate(cur, args.max_df)
    headers = ["Shop", "Planted leak", "True host", "True host rank", "Best guess", "Score", "Result"]
    table(headers, rows)
    print(f"\nLeaky shops: {m['leaky']}   precision@1: {m['p1']:.2f}   precision@3: {m['p3']:.2f}"
          f"   MRR: {m['mrr']:.2f}   recall (confident): {m['recall']:.2f}"
          f"   control false alarms: {m['control_fp']}   (max-df {args.max_df})")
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
        _, m = evaluate(cur, args.max_df, excl)
        out.append([label, f"{m['p1']:.2f}", f"{m['recall']:.2f}", m["control_fp"]])
    table(["Clues used", "precision@1", "recall (confident)", "control false alarms"], out)


def cmd_sweep(cur, args):
    """How strict should 'rare' be? Try several max-df limits."""
    out = []
    for cap in SWEEP_CAPS:
        _, m = evaluate(cur, cap)
        out.append([cap, f"{m['p1']:.2f}", f"{m['recall']:.2f}", m["control_fp"]])
    print(f"Clearnet hosts: {n_hosts(cur)}   (a clue counts as rare if shared by at most max-df hosts)")
    table(["max-df", "precision@1", "recall (confident)", "control false alarms"], out)
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["max_df", "precision_at_1", "recall_confident", "control_false_alarms"])
            w.writerows(out)
        print(f"Saved {args.csv}")


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--max-df", type=int, default=20,
                        help="a clue is 'rare' if shared by at most this many hosts (default 20)")
    p = argparse.ArgumentParser(prog="oniontrace")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", parents=[common])
    a.add_argument("target")
    a.add_argument("--top", type=int, default=5)
    e = sub.add_parser("evaluate", parents=[common])
    e.add_argument("--csv")
    sub.add_parser("ablate", parents=[common])
    s = sub.add_parser("sweep", parents=[common])
    s.add_argument("--csv")
    args = p.parse_args()
    conn = connect()
    cur = conn.cursor()
    {"analyze": cmd_analyze, "evaluate": cmd_evaluate, "ablate": cmd_ablate, "sweep": cmd_sweep}[args.cmd](cur, args)
    conn.close()


if __name__ == "__main__":
    main()
