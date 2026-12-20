"""Live demo for the presentation video, using real files.

    python scripts/demo.py                 # pauses before each step (press Enter)
    python scripts/demo.py --no-pause --salary 87250   # runs straight through

Real files come from demo_files/alice and demo_files/bob (copies of course files:
an exact duplicate PDF, two edited versions of the same slide deck, two near-identical
PDF exports, and two different files). Put any files you like in those folders.

Steps
  1. Alice and Bob upload their folders with convergent encryption, fixed 64 KB chunks
  2. The same uploads with content-defined chunking
  3. Four people upload the same real PDF at the same moment (race, then the fix)
  4. Attack on convergent encryption: guess a salary you type in
  5. The same attack against server-aided encryption (key server + rate limits)
"""
import argparse
import hashlib
import os
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from Crypto.PublicKey import RSA               # noqa: E402
from dedup.ce import encrypt_chunk             # noqa: E402
from dedup.client import Client                # noqa: E402
from dedup.keyserver import KeyServer          # noqa: E402
from dedup.protocol import recv_msg, send_msg  # noqa: E402
from dedup.server import DedupServer           # noqa: E402

FILES = os.path.join(ROOT, "demo_files")
PAUSE = True
TEMPLATE = ("ACME LTD - MONTHLY PAYSLIP\nEmployee ID: E1000\nName: Alice\nPeriod: 2026-10\n"
            "Department: Operations\nAnnual salary (CAD): {salary}\nThis document is confidential.\n")
LO, HI = 50_000, 200_000
SUMMARY = []


def step(title, what):
    print("\n" + "=" * 78 + f"\n{title}\n" + "-" * 78)
    for line in what:
        print("  " + line)
    print("=" * 78)
    if PAUSE:
        input("(press Enter to run) ")


def mb(n):
    return f"{n / 2**20:6.2f} MB"


def short(name, n=46):
    return name if len(name) <= n else name[:n - 3] + "..."


def read_folder(user):
    d = os.path.join(FILES, user)
    return [(f, open(os.path.join(d, f), "rb").read()) for f in sorted(os.listdir(d))]


# ---------------------------------------------------------------------------
def upload_folders(chunking):
    srv = DedupServer(); addr = srv.start_background()
    total_plain = total_sent = 0
    clients = {}
    for user in ("alice", "bob"):
        c = Client(addr, user)
        clients[user] = c
        print(f"\n{user.capitalize()} uploads {os.path.join('demo_files', user)}:")
        print(f"  {'file':46s} {'size':>9s} {'chunks sent':>13s} {'sent':>10s}")
        for name, data in read_folder(user):
            before = c.cs.sent
            r = c.upload_ce(f"{user}/{name}", data, chunking=chunking)
            sent = c.cs.sent - before
            total_plain += len(data); total_sent += sent
            print(f"  {short(name):46s} {mb(len(data))} {r['uploaded']:>5d} / {r['chunks']:<5d} {mb(sent)}")
    st = clients["alice"].stats()
    saved = 100 * (1 - total_sent / total_plain)
    print(f"\n  Total file data: {mb(total_plain)}   actually sent: {mb(total_sent)}   "
          f"saved: {saved:.1f}%")
    print(f"  Server stores {st['unique_chunks']} unique encrypted chunks = {mb(st['chunk_bytes'])}")
    # Bob downloads everything back and we compare to the originals on disk
    ok = all(clients["bob"].download_ce(f"bob/{n}") == d for n, d in read_folder("bob"))
    print(f"  Bob downloads all his files and decrypts them: "
          f"{'every byte matches the originals' if ok else 'MISMATCH'}")
    for c in clients.values():
        c.close()
    srv.shutdown(); srv.server_close()
    return saved


def demo_fixed():
    step("STEP 1  Real files, convergent encryption, fixed 64 KB chunks",
         ["Alice and Bob each have 4 real course files. Bob has: an exact copy of",
          "Alice's paper, an edited version of her RS4 slides, a re-export of the",
          "same study guide, and a different update PDF.",
          "Each file is cut into chunks, each chunk is encrypted with key = SHA-256(chunk),",
          "and the client only sends chunks the server does not already have."])
    saved = upload_folders("fixed")
    name, data = read_folder("alice")[0]
    key, blob, tag = encrypt_chunk(data[:64 * 1024])
    print(f"\n  What the server actually stores for the first chunk of '{short(name, 30)}':")
    print(f"    plaintext : {data[:32]!r}")
    print(f"    ciphertext: {blob[:32].hex()}")
    SUMMARY.append(("Real files, fixed chunks", f"{saved:.1f}% bandwidth saved"))


def demo_cdc():
    step("STEP 2  The same real files with content-defined chunking",
         ["Fixed chunks break when content shifts: one inserted byte moves every",
          "later boundary. Content-defined chunking picks boundaries from the bytes",
          "themselves (rolling hash), so after an edit the boundaries line up again.",
          "Watch the RS4 slide deck line for Bob."])
    saved = upload_folders("cdc")
    SUMMARY.append(("Real files, content-defined chunks", f"{saved:.1f}% bandwidth saved"))


# ---------------------------------------------------------------------------
def demo_race():
    name, data = read_folder("alice")[0]
    step("STEP 3  Four people upload the same real PDF at the same moment",
         [f"File: {name} ({len(data) / 2**20:.1f} MB), 100 Mbps link per person.",
          "If they all ask 'do you have these chunks?' before anyone finishes,",
          "the server says 'no' to everyone and they all send the whole file.",
          "Fix: the first client claims the chunks; the others are told 'pending' and wait."])
    n_chunks = None
    for claim in (False, True):
        srv = DedupServer(); addr = srv.start_background()
        cs = [Client(addr, f"user{i}", link_mbps=100) for i in range(4)]
        bar, out = threading.Barrier(4), {}

        def go(i):
            bar.wait()
            out[i] = cs[i].upload_ce(f"f{i}", data, claim=claim)
        t0 = time.perf_counter()
        th = [threading.Thread(target=go, args=(i,)) for i in range(4)]
        [t.start() for t in th]; [t.join() for t in th]
        dt = time.perf_counter() - t0
        st = srv.store.stats()
        n_chunks = st["unique_chunks"]
        sent = sum(o["uploaded"] for o in out.values())
        label = "with 'pending' fix" if claim else "without fix       "
        print(f"  {label}: {sent:4d} chunks sent (ideal {n_chunks}), wasted {mb(st['dup_put_bytes'])}, "
              f"done in {dt:.1f}s, server stores {st['unique_chunks']} chunks")
        if not claim:
            SUMMARY.append(("Race, 4 uploaders, no fix", f"{sent} chunks sent for {n_chunks}"))
        else:
            SUMMARY.append(("Race, 4 uploaders, with fix", f"{sent} chunks sent for {n_chunks}"))
        [c.close() for c in cs]; srv.shutdown(); srv.server_close()


# ---------------------------------------------------------------------------
def ask_salary(given):
    if given:
        return given
    if not PAUSE:
        return 87_250
    while True:
        s = input(f"  Type a secret salary between {LO:,} and {HI:,} (no commas): ").strip()
        if s.isdigit() and LO <= int(s) <= HI:
            return int(s)
        print("  Please type a whole number in that range.")


def demo_attack_ce(salary_arg):
    step("STEP 4  Attack on convergent encryption: guess the salary",
         ["HR uploads Alice's payslip. The attacker knows the payslip template and",
          "everything on it except the salary. For every possible salary it builds the",
          "file, encrypts it exactly like a normal client (key = hash of the file), and",
          "asks the server 'do you already have this chunk?'. A 'yes' reveals the salary."])
    salary = ask_salary(salary_arg)
    path = os.path.join(FILES, "payslip_alice.txt")
    with open(path, "w", newline="\n") as f:
        f.write(TEMPLATE.format(salary=salary))
    srv = DedupServer(); addr = srv.start_background()
    v = Client(addr, "hr")
    v.upload_ce("payslip", open(path, "rb").read())
    v.close()
    print(f"  HR uploaded {os.path.relpath(path, ROOT)} (salary hidden inside, encrypted).")
    atk = Client(addr, "mallory")
    t0 = time.perf_counter()
    found, tried = None, 0
    for start in range(LO, HI + 1, 500):
        batch = {encrypt_chunk(TEMPLATE.format(salary=s).encode())[2]: s
                 for s in range(start, min(start + 500, HI + 1))}
        missing = set(atk.check(list(batch)))
        tried += len(batch)
        print(f"  trying salaries {start:,}-{start + 499:,} ... {tried:,} guesses so far", end="\r")
        hits = [s for t, s in batch.items() if t not in missing]
        if hits:
            found = hits[0]
            break
    dt = time.perf_counter() - t0
    print(" " * 78, end="\r")
    print(f"  FOUND: salary = {found:,}  after {tried:,} guesses in {dt:.1f} s ({tried / dt:,.0f} guesses/s)")
    atk.close(); srv.shutdown(); srv.server_close()
    SUMMARY.append(("Attack on convergent encryption", f"found in {dt:.1f} s"))
    return salary


# ---------------------------------------------------------------------------
def sa_attack(addr, kaddr, salary_range, seconds, sybil, label):
    atk = Client(addr, "mallory", key_addr=kaddr)
    lo, hi = salary_range
    t0 = time.perf_counter()
    tried, s, sid, found = 0, lo, 0, None
    while s <= hi and found is None and time.perf_counter() - t0 < seconds:
        cands = list(range(s, min(s + 16, hi + 1)))
        texts = [TEMPLATE.format(salary=x).encode() for x in cands]
        blinds = [atk.oprf.blind(hashlib.sha256(t).digest()) for t in texts]
        sid += 1
        send_msg(atk.ks, {"op": "SIGN", "client": f"mallory{sid}" if sybil else "mallory",
                          "blinded": [hex(b[0]) for b in blinds]})
        h, _ = recv_msg(atk.ks)
        if "error" in h:
            time.sleep(h["retry_after"])
            continue
        tags = {}
        for x, t, (_, r_inv, xx), sig in zip(cands, texts, blinds, h["sigs"]):
            tags[encrypt_chunk(t, atk.oprf.finalize(int(sig, 16), r_inv, xx))[2]] = x
        missing = set(atk.check(list(tags)))
        hits = [x for tg, x in tags.items() if tg not in missing]
        if hits:
            found = hits[0]
        tried += len(cands); s += len(cands)
        el = time.perf_counter() - t0
        print(f"  {label}: {tried:5d} guesses in {el:4.1f} s = {tried / el:6.1f}/s", end="\r")
    el = time.perf_counter() - t0
    rate = tried / el
    print(f"  {label}: {tried:5d} guesses in {el:4.1f} s = {rate:6.1f}/s"
          + (f"  -> ~{75_000 / rate / 60:.0f} min on average to find a salary" if found is None else ""))
    atk.close()
    return rate, found, el, tried


def demo_attack_sa(rsa_key, salary):
    step("STEP 5  The same attack against server-aided encryption",
         ["Now the key is not hash(file). The client must ask a separate key server",
          "(blinded, so the key server never sees the file). The key server allows",
          "10 keys per second per user. We run the attacker three ways for 10 s each,",
          "then show the attack still works if the attacker can narrow the range."])
    srv = DedupServer(); addr = srv.start_background()
    ks = KeyServer(rate=10, rsa_key=rsa_key); kaddr = ks.start_background()
    v = Client(addr, "hr", key_addr=kaddr)
    v.upload_sa("payslip", TEMPLATE.format(salary=salary).encode())
    v.close()
    offline = encrypt_chunk(TEMPLATE.format(salary=salary).encode())[2]
    probe = Client(addr, "mallory")
    print(f"  Old trick (key = hash of the right file) found on server? "
          f"{'YES' if not probe.check([offline]) else 'NO - offline guessing no longer works'}")
    probe.close()
    r1, *_ = sa_attack(addr, kaddr, (LO, HI), 10, False, "one identity           ")
    r2, *_ = sa_attack(addr, kaddr, (LO, HI), 10, True, "new identity each time ")
    srv.shutdown(); srv.server_close(); ks.stop()

    srv = DedupServer(); addr = srv.start_background()
    ks = KeyServer(rate=10, global_rate=20, rsa_key=rsa_key); kaddr = ks.start_background()
    v = Client(addr, "hr", key_addr=kaddr)
    v.upload_sa("payslip", TEMPLATE.format(salary=salary).encode())
    v.close()
    r3, *_ = sa_attack(addr, kaddr, (LO, HI), 10, True, "many ids + global 20/s ")
    srv.shutdown(); srv.server_close(); ks.stop()

    srv = DedupServer(); addr = srv.start_background()
    ks = KeyServer(rate=10, rsa_key=rsa_key); kaddr = ks.start_background()
    v = Client(addr, "hr", key_addr=kaddr)
    v.upload_sa("payslip", TEMPLATE.format(salary=salary).encode())
    v.close()
    lo, hi = max(LO, salary - 200), min(HI, salary + 200)
    print(f"\n  Attacker who already knows the salary is within {lo:,}-{hi:,}, one identity:")
    _, found, el, tried = sa_attack(addr, kaddr, (lo, hi), 1e9, False, "narrow search          ")
    print(f"  FOUND: salary = {found:,} after {tried} guesses in {el:.0f} s  "
          "-> slower, but not impossible")
    srv.shutdown(); srv.server_close(); ks.stop()
    SUMMARY.append(("Server-aided, one identity", f"{r1:.0f} guesses/s"))
    SUMMARY.append(("Server-aided, new identity each request", f"{r2:.0f} guesses/s (limit bypassed)"))
    SUMMARY.append(("Server-aided, plus global limit", f"{r3:.0f} guesses/s"))


def main():
    global PAUSE
    p = argparse.ArgumentParser()
    p.add_argument("--no-pause", action="store_true")
    p.add_argument("--salary", type=int, default=None)
    a = p.parse_args()
    PAUSE = not a.no_pause
    print("Privacy-Preserving Deduplication for Encrypted File Transfers - live demo")
    print("Starting servers on this machine and generating the key server's RSA key...")
    rsa_key = RSA.generate(2048)
    demo_fixed()
    demo_cdc()
    demo_race()
    salary = demo_attack_ce(a.salary)
    demo_attack_sa(rsa_key, salary)
    print("\n" + "=" * 78 + "\nSUMMARY\n" + "-" * 78)
    for k, v in SUMMARY:
        print(f"  {k:42s} {v}")
    print("=" * 78)


if __name__ == "__main__":
    main()
