"""Payslip (confirmation-of-file) attack against server-aided encryption.

Same victims and template as attack_cof.py, but files are uploaded in SA mode, so
the attacker can no longer derive keys offline: every guess needs one OPRF
evaluation from the rate-limited key server.

Scenarios (each runs for --window seconds against one victim, full salary range):
  no-limit        key server has no rate limit (cost of OPRF alone)
  single          one attacker identity, per-client limit --rate
  sybil           new identity for every request, per-client limit only
  sybil+global    new identity for every request, plus a global limit --global-rate
Then a demo: single identity, attacker knows the salary to within +-2,000, run to the end.
"""
import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from Crypto.PublicKey import RSA           # noqa: E402
from dedup.ce import encrypt_chunk         # noqa: E402
from dedup.client import Client            # noqa: E402
from dedup.keyserver import KeyServer      # noqa: E402
from dedup.oprf import OPRFClient          # noqa: E402
from dedup.protocol import recv_msg, send_msg  # noqa: E402
from dedup.server import DedupServer       # noqa: E402
from make_dataset import PAYSLIP_TEMPLATE  # noqa: E402

LO, HI = 50000, 200000


def setup(meta, data_dir, rsa_key, rate, global_rate):
    srv = DedupServer(); addr = srv.start_background()
    ks = KeyServer(rate=rate, global_rate=global_rate, rsa_key=rsa_key); kaddr = ks.start_background()
    v = Client(addr, "hr", key_addr=kaddr)
    for ps in meta["payslips"]:
        v.upload_sa(ps["emp"], open(os.path.join(data_dir, "payslips", f"payslip_{ps['emp']}.txt"), "rb").read())
    v.close()
    return srv, ks, addr, kaddr


def attack(addr, kaddr, ps, lo, hi, window, sybil, batch):
    atk = Client(addr, "mallory", key_addr=kaddr)
    oprf: OPRFClient = atk.oprf
    t0 = time.perf_counter()
    tested, found, sid, denied = 0, None, 0, 0
    sal = lo
    while sal <= hi and found is None and time.perf_counter() - t0 < window:
        cands = list(range(sal, min(sal + batch, hi + 1)))
        texts = [PAYSLIP_TEMPLATE.format(emp=ps["emp"], name=ps["name"], salary=s).encode() for s in cands]
        blinds = [oprf.blind(hashlib.sha256(t).digest()) for t in texts]
        sid += 1
        send_msg(atk.ks, {"op": "SIGN", "client": f"mallory{sid}" if sybil else "mallory",
                          "blinded": [hex(b[0]) for b in blinds]})
        h, _ = recv_msg(atk.ks)
        if "error" in h:
            denied += 1
            time.sleep(h["retry_after"])        # retry as soon as allowed
            continue
        tags = {}
        for s, t, (_, r_inv, x), sig in zip(cands, texts, blinds, h["sigs"]):
            key = oprf.finalize(int(sig, 16), r_inv, x)
            tags[encrypt_chunk(t, key)[2]] = s
        missing = set(atk.check(list(tags)))
        hits = [s for tg, s in tags.items() if tg not in missing]
        if hits:
            found = hits[0]
        tested += len(cands)
        sal += batch
    dt = time.perf_counter() - t0
    atk.close()
    return {"tested": tested, "seconds": dt, "rate_per_s": tested / dt, "found": found,
            "correct": found == ps["salary"], "denied_requests": denied, "identities": sid if sybil else 1}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data")
    p.add_argument("--rate", type=float, default=100.0)
    p.add_argument("--global-rate", type=float, default=200.0)
    p.add_argument("--window", type=float, default=30.0)
    p.add_argument("--batch", type=int, default=32)
    p.add_argument("--out", default="results_new/attack_sa.json")
    a = p.parse_args()
    meta = json.load(open(os.path.join(a.data, "meta.json")))
    rsa_key = RSA.generate(2048)
    victim = meta["payslips"][0]
    space = HI - LO + 1
    res = {"config": vars(a), "search_space": space, "victim": victim["emp"], "scenarios": {}}
    for name, rate, glob, sybil in [("no-limit", None, None, False),
                                    ("single", a.rate, None, False),
                                    ("sybil", a.rate, None, True),
                                    ("sybil+global", a.rate, a.global_rate, True)]:
        srv, ks, addr, kaddr = setup(meta, a.data, rsa_key, rate, glob)
        r = attack(addr, kaddr, victim, LO, HI, a.window, sybil, a.batch)
        r["expected_hours_one_victim"] = (space / 2) / r["rate_per_s"] / 3600
        res["scenarios"][name] = r
        print(f"{name:13s} {r['tested']:6d} guesses in {r['seconds']:.1f}s = {r['rate_per_s']:7.1f}/s "
              f"-> expected {r['expected_hours_one_victim']*60:7.1f} min per victim "
              f"(identities used: {r['identities']})", flush=True)
        srv.shutdown(); srv.server_close(); ks.stop()

    # demo: narrowed range, run to completion with a single identity
    srv, ks, addr, kaddr = setup(meta, a.data, rsa_key, a.rate, None)
    true = victim["salary"]
    lo, hi = max(LO, true - 2000), min(HI, true + 2000)
    r = attack(addr, kaddr, victim, lo, hi, 1e9, False, a.batch)
    r["range"] = [lo, hi]
    res["narrow_demo"] = r
    print(f"narrow demo  range {lo}-{hi}: found={r['found']} (true {true}) after {r['tested']} guesses, {r['seconds']:.1f}s")
    srv.shutdown(); srv.server_close(); ks.stop()
    json.dump(res, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
