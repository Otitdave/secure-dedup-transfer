"""Transfer experiment across all modes.

  plain     : no encryption, no dedup (baseline)
  ce-fixed  : convergent encryption, 64 KB fixed chunks
  ce-cdc    : convergent encryption, content-defined chunks
  sa-fixed  : server-aided (OPRF key server), fixed chunks
  sa-cdc    : server-aided, content-defined chunks

Each trial starts fresh servers, then every user uploads all files in turn.
Bytes are counted at the application layer. Key-server traffic is counted separately.
"""
import argparse
import json
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from Crypto.PublicKey import RSA          # noqa: E402
from dedup.client import Client           # noqa: E402
from dedup.keyserver import KeyServer     # noqa: E402
from dedup.server import DedupServer      # noqa: E402

ALL_MODES = ["plain", "ce-fixed", "ce-cdc", "sa-fixed", "sa-cdc"]


def load(data_dir):
    meta = json.load(open(os.path.join(data_dir, "meta.json")))
    users = {u: [(f["file"], open(os.path.join(data_dir, u, f["file"]), "rb").read(), f["kind"])
                 for f in files] for u, files in meta["users"].items()}
    return meta, users


def one_trial(users, mode, order, rsa_key, rate, link, verify):
    srv = DedupServer(); addr = srv.start_background()
    ks = kaddr = None
    if mode.startswith("sa"):
        ks = KeyServer(rate=rate, rsa_key=rsa_key); kaddr = ks.start_background()
    chunking = mode.split("-")[1] if "-" in mode else "fixed"
    sent = ks_bytes = 0
    elapsed = 0.0
    timing = {"chunk": 0.0, "crypto": 0.0, "keyserver": 0.0, "network": 0.0}
    chunks_total = chunks_uploaded = 0
    per_kind = {}
    for u in order:
        c = Client(addr, u, link, key_addr=kaddr)
        tu = time.perf_counter()
        for fname, data, kind in users[u]:
            fid = f"{u}/{fname}"
            if mode == "plain":
                r = c.upload_plain(fid, data)
            elif mode.startswith("ce"):
                r = c.upload_ce(fid, data, chunking)
            else:
                r = c.upload_sa(fid, data, chunking)
            chunks_total += r["chunks"]; chunks_uploaded += r["uploaded"]
            k = per_kind.setdefault(kind, [0, 0]); k[0] += r["chunks"]; k[1] += r["uploaded"]
        elapsed += time.perf_counter() - tu
        sent += c.cs.sent
        if c.ks:
            ks_bytes += c.ks.sent + c.ks.recv
        for k in timing:
            timing[k] += c.timing[k]
        if verify and mode != "plain":
            c.cs.rate = None
            for fname, data, _ in users[u]:
                assert c.download_ce(f"{u}/{fname}") == data, "download mismatch"
        c.close()
    st = srv.store.stats()
    srv.shutdown(); srv.server_close()
    if ks:
        ks.stop()
    storage = st["raw_bytes"] if mode == "plain" else st["chunk_bytes"]
    return {"sent": sent, "keyserver_bytes": ks_bytes, "storage": storage, "time": elapsed,
            "timing": timing, "chunks_total": chunks_total, "chunks_uploaded": chunks_uploaded,
            "per_kind": per_kind}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data")
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--modes", default=",".join(ALL_MODES))
    p.add_argument("--rate", type=float, default=None, help="key-server requests/s per client (None = no limit)")
    p.add_argument("--link-mbps", type=float, default=None)
    p.add_argument("--out", default="results_new/transfer_v2.json")
    a = p.parse_args()
    meta, users = load(a.data)
    rsa_key = RSA.generate(2048)
    modes = a.modes.split(",")
    out = {"link_mbps": a.link_mbps, "keyserver_rate": a.rate,
           "dataset": {"total_bytes": meta["total_bytes"], "overlap_pct": meta["overlap_pct"],
                       "users": len(users), "files": sum(len(v) for v in users.values())},
           "trials": {m: [] for m in modes}}
    for t in range(a.trials):
        order = sorted(users); random.Random(t).shuffle(order)
        for m in modes:
            r = one_trial(users, m, order, rsa_key, a.rate, a.link_mbps, verify=(t == 0))
            out["trials"][m].append(r)
            print(f"trial {t} {m:9s} sent={r['sent']/2**20:6.2f} MB ks={r['keyserver_bytes']/2**10:6.1f} KB "
                  f"storage={r['storage']/2**20:6.2f} MB time={r['time']:.2f}s "
                  f"chunks {r['chunks_uploaded']}/{r['chunks_total']}", flush=True)
    s = {}
    for m, rs in out["trials"].items():
        s[m] = {k: statistics.mean(r[k] for r in rs) for k in ("sent", "keyserver_bytes", "storage", "time")}
        s[m]["time_sd"] = statistics.stdev(r["time"] for r in rs) if len(rs) > 1 else 0.0
        s[m]["timing"] = {k: statistics.mean(r["timing"][k] for r in rs) for k in rs[0]["timing"]}
        s[m]["per_kind"] = rs[0]["per_kind"]
        s[m]["chunks"] = [rs[0]["chunks_uploaded"], rs[0]["chunks_total"]]
    if "plain" in s:
        for m in modes:
            if m != "plain":
                s[m]["bandwidth_saved_pct"] = 100 * (1 - (s[m]["sent"] + s[m]["keyserver_bytes"]) / s["plain"]["sent"])
                s[m]["storage_saved_pct"] = 100 * (1 - s[m]["storage"] / s["plain"]["storage"])
                s[m]["time_vs_plain_pct"] = 100 * (s[m]["time"] / s["plain"]["time"] - 1)
    out["summary"] = s
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    json.dump(out, open(a.out, "w"), indent=1)
    for m in modes:
        x = s[m]
        print(f"{m:9s} sent {x['sent']/2**20:6.2f} MB  stored {x['storage']/2**20:6.2f} MB  "
              f"time {x['time']:.2f}+-{x['time_sd']:.2f}s  "
              f"bw saved {x.get('bandwidth_saved_pct', 0):5.1f}%  storage saved {x.get('storage_saved_pct', 0):5.1f}%")


if __name__ == "__main__":
    main()
