"""Concurrent-upload race (Adithyakrishna's question).

N clients upload the same 8 MB file (128 chunks) at the same time, or with a start
offset between them, over an emulated link. Without the fix, every client that
asks CHECK before the first upload finishes is told the chunks are missing and
sends them too. With the fix (claim=True), the first client claims the chunks and
the others are told "pending" and wait.

Measures: chunks actually sent (ideal = 128), wasted MB, and time until all done.
"""
import argparse
import json
import os
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dedup.client import Client       # noqa: E402
from dedup.server import DedupServer  # noqa: E402

FILE = os.urandom(8 * 1024 * 1024)


def run(n, offset, claim, link):
    srv = DedupServer(); addr = srv.start_background()
    clients = [Client(addr, f"u{i}", link_mbps=link) for i in range(n)]
    bar = threading.Barrier(n)
    out, done = {}, {}

    def go(i):
        bar.wait()
        t0 = time.perf_counter()
        time.sleep(i * offset)
        out[i] = clients[i].upload_ce(f"f{i}", FILE, claim=claim)
        done[i] = time.perf_counter() - t0
    th = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    [t.start() for t in th]; [t.join() for t in th]
    for i, c in enumerate(clients):
        c.cs.rate = None
        assert c.download_ce(f"f{i}") == FILE
        c.close()
    st = srv.store.stats(); srv.shutdown(); srv.server_close()
    return {"chunks_sent": sum(o["uploaded"] for o in out.values()),
            "wasted_mb": st["dup_put_bytes"] / 2**20, "all_done_s": max(done.values()),
            "last_client_s": done[n - 1] - (n - 1) * offset}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--link-mbps", type=float, default=100.0)
    p.add_argument("--out", default="results_new/race.json")
    a = p.parse_args()
    configs = [(n, 0.0) for n in (2, 4, 8)] + [(2, o) for o in (0.1, 0.3, 0.6, 1.0)]
    res = []
    for n, off in configs:
        for claim in (False, True):
            rs = [run(n, off, claim, a.link_mbps) for _ in range(a.trials)]
            row = {"clients": n, "offset_s": off, "fix": claim,
                   "chunks_sent": statistics.mean(r["chunks_sent"] for r in rs),
                   "ideal": 128,
                   "wasted_mb": statistics.mean(r["wasted_mb"] for r in rs),
                   "all_done_s": statistics.mean(r["all_done_s"] for r in rs),
                   "last_client_s": statistics.mean(r["last_client_s"] for r in rs)}
            res.append(row)
            print(f"n={n} offset={off:.1f}s fix={'on ' if claim else 'off'} chunks sent {row['chunks_sent']:6.1f}/128 "
                  f"wasted {row['wasted_mb']:5.1f} MB  all done {row['all_done_s']:.2f}s  "
                  f"last client {row['last_client_s']:.2f}s", flush=True)
    json.dump({"link_mbps": a.link_mbps, "file_mb": 8, "trials": a.trials, "rows": res}, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
