"""Bandwidth / storage / time experiment: plain transfer vs convergent encryption.

Each trial starts a fresh server, then every user uploads all of their files in turn
(user1 first, then user2, ...). Bytes are counted at the application layer on the
client socket. Users are shuffled per trial (seeded) so upload order varies.
"""
import argparse
import json
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dedup.client import Client           # noqa: E402
from dedup.server import DedupServer      # noqa: E402


def load(data_dir):
    meta = json.load(open(os.path.join(data_dir, "meta.json")))
    users = {}
    for u, files in meta["users"].items():
        users[u] = [(f["file"], open(os.path.join(data_dir, u, f["file"]), "rb").read(), f["kind"]) for f in files]
    return meta, users


def one_trial(users, mode, order, verify=False, link=None):
    srv = DedupServer()
    addr = srv.start_background()
    sent = 0
    elapsed = 0.0
    timing = {"chunk": 0.0, "crypto": 0.0, "network": 0.0}
    chunks_total = chunks_uploaded = 0
    per_kind = {}
    for u in order:
        c = Client(addr, u, link)
        tu = time.perf_counter()
        for fname, data, kind in users[u]:
            fid = f"{u}/{fname}"
            r = c.upload_plain(fid, data) if mode == "plain" else c.upload_ce(fid, data)
            chunks_total += r["chunks"]
            chunks_uploaded += r["uploaded"]
            k = per_kind.setdefault(kind, [0, 0])
            k[0] += r["chunks"]; k[1] += r["uploaded"]
        elapsed += time.perf_counter() - tu
        sent += c.cs.sent
        for k in timing:
            timing[k] += c.timing[k]
        if verify and mode == "ce":            # correctness check, not timed or counted
            c.cs.rate = None
            for fname, data, _ in users[u]:
                assert c.download_ce(f"{u}/{fname}") == data, "download mismatch"
        c.close()
    st = Client(addr).stats()
    srv.shutdown(); srv.server_close()
    storage = st["chunk_bytes"] if mode == "ce" else st["raw_bytes"]
    return {"sent": sent, "storage": storage, "time": elapsed, "timing": timing,
            "chunks_total": chunks_total, "chunks_uploaded": chunks_uploaded, "per_kind": per_kind}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data")
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--out", default="results/transfer.json")
    p.add_argument("--link-mbps", type=float, default=None, help="emulate a slower upload link")
    a = p.parse_args()
    meta, users = load(a.data)
    out = {"link_mbps": a.link_mbps, "dataset": {"total_bytes": meta["total_bytes"], "overlap_pct": meta["overlap_pct"],
                       "users": len(users), "files": sum(len(v) for v in users.values())},
           "trials": {"plain": [], "ce": []}}
    for t in range(a.trials):
        order = sorted(users)
        random.Random(t).shuffle(order)
        for mode in ("plain", "ce"):
            r = one_trial(users, mode, order, verify=(t == 0), link=a.link_mbps)
            out["trials"][mode].append(r)
            print(f"trial {t} {mode:5s} sent={r['sent']/2**20:7.2f} MB storage={r['storage']/2**20:7.2f} MB "
                  f"time={r['time']:.2f}s uploaded {r['chunks_uploaded']}/{r['chunks_total']} chunks")
    s = {}
    for mode, rs in out["trials"].items():
        s[mode] = {k: statistics.mean(r[k] for r in rs) for k in ("sent", "storage", "time")}
        s[mode]["time_sd"] = statistics.stdev(r["time"] for r in rs) if len(rs) > 1 else 0
        s[mode]["timing"] = {k: statistics.mean(r["timing"][k] for r in rs) for k in rs[0]["timing"]}
    s["bandwidth_saved_pct"] = 100 * (1 - s["ce"]["sent"] / s["plain"]["sent"])
    s["storage_saved_pct"] = 100 * (1 - s["ce"]["storage"] / s["plain"]["storage"])
    s["time_overhead_pct"] = 100 * (s["ce"]["time"] / s["plain"]["time"] - 1)
    s["per_kind_ce"] = out["trials"]["ce"][0]["per_kind"]
    out["summary"] = s
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump(out, open(a.out, "w"), indent=1)
    print(json.dumps({k: v for k, v in s.items()}, indent=1))


if __name__ == "__main__":
    main()
