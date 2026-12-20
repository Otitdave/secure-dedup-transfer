# Results (Nov 29, 2026)

All numbers measured on one Windows 11 laptop (Python 3.12, loopback; slower links emulated
with upload pacing). Raw data: `results_new/*.json`. Charts: `results_new/plots/`.
Dataset: `make_dataset.py --seed 466` -> 49.0 MB, 5 users, 40 files, 31.0% duplicate content,
10 payslips. Tests: 18/18 pass (`python -m unittest tests.test_core tests.test_new`).

## 1. Savings (chart 1)

| mode | uploaded | stored | bandwidth saved* | storage saved | chunks sent |
|---|---|---|---|---|---|
| plain | 49.01 MB | 48.96 MB | - | - | 803 / 803 |
| CE, fixed 64 KB | 37.04 MB | 36.87 MB | 24.4% | 24.7% | 606 / 803 |
| CE, content-defined | 34.56 MB | 34.41 MB | 29.5% | 29.7% | 538 / 779 |
| server-aided, fixed | 37.04 MB | 36.87 MB | 22.8% | 24.7% | 606 / 803 |
| server-aided, content-defined | 34.56 MB | 34.41 MB | 27.9% | 29.7% | 538 / 779 |

\*includes key-server traffic (~0.8 MB of OPRF requests/replies).
Content-defined chunking closes most of the gap: 24.7% -> 29.7% storage saved vs 31% possible.
The remaining ~1.3% is the chunks right around each edit.

## 2. Time (charts 2 and 6)

Loopback, no network limit, mean of 5 runs:
plain 0.22 s, CE fixed 0.75 s, CE CDC 1.65 s, SA fixed 8.54 s, SA CDC 9.10 s.

100 Mbps link, key server limit 100 keys/s per user, mean of 3 runs:

| plain | CE fixed | CE CDC | SA fixed | SA CDC |
|---|---|---|---|---|
| 5.13 s | 4.82 s | 5.18 s | 12.12 s | 12.30 s |

Link sweep (1 run each), upload time in seconds:

| link | plain | CE fixed | CE CDC | SA fixed |
|---|---|---|---|---|
| 50 Mbps | 9.8 | 8.5 | 8.8 | 16.5 |
| 100 Mbps | 5.1 | 4.8 | 5.2 | 12.1 |
| 500 Mbps | 1.6 | 2.5 | 2.7 | 9.9 |

- On slow links CE is *faster* than plain because it sends 24% fewer bytes.
- Crossover: around 100 Mbps. Above that, encryption CPU costs more than the bytes saved (Christopher's question).
- Server-aided costs ~8 s extra on this dataset. That is almost all RSA signing in the
  Python key server (~100 keys/s on this CPU), not network traffic.

## 3. Payslip attack (chart 3)

Convergent encryption: **10/10 salaries recovered**, 643,500 guesses in 59.6 s
(10,788 guesses/s, ~6 s per victim, batch of 500 guesses per dedup check).

Server-aided, measured for 15 s each against one victim (per-identity limit 10 keys/s):

| attacker | guesses/s | expected time per salary (75,000 guesses) |
|---|---|---|
| no rate limit | 110 | ~11 min (limited only by key-server CPU) |
| 1 identity, 10/s limit | 12 | ~1.7 h |
| many identities (52 used) | 111 | ~11 min - per-identity limit fully bypassed |
| many identities + global 20/s limit | 23 | ~54 min |

- Server-aided makes guessing ~100x slower even with no limit, and ~900x slower with a per-identity limit.
- It does **not** make it impossible: an attacker who knows the salary to within +-2,000 found it
  (199,304) after 2,016 guesses in 196 s using a single identity.
- A per-identity limit alone is defeated by creating identities (Rahil/Tristan's point). A global
  limit restores most of the protection, but also caps honest users.
- The first ~64 keys come from the bucket's burst, so the measured 12/s and 23/s are a bit above 10/s and 20/s.

## 4. Rate-limit trade-off (chart 4)

Honest upload of all 49 MB in SA mode (1 run each): 25 keys/s -> 20.5 s, 50 -> 10.9 s, 100 -> 9.2 s.
Attacker time per salary at those limits (1 identity, computed as 75,000 / rate): 50 min, 25 min, 12.5 min.
Note: at 100/s the limit is barely binding because the key server's CPU tops out around 100/s.

## 5. Concurrent uploads (chart 5)

8 MB file (128 chunks), 100 Mbps per client, mean of 2 runs:

| clients | start offset | chunks sent, no fix | wasted | chunks sent, with fix | wasted |
|---|---|---|---|---|---|
| 2 | 0 | 256 | 8.0 MB | 128 | 0 |
| 4 | 0 | 512 | 24.0 MB | 128 | 0 |
| 8 | 0 | 1,010 | 55.1 MB | 128 | 0 |
| 2 | 0.1 s | 242 | 7.1 MB | 128 | 0 |
| 2 | 0.3 s | 212 | 5.2 MB | 128 | 0 |
| 2 | 0.6 s | 170 | 2.6 MB | 128 | 0 |
| 2 | 1.0 s | 128 | 0 | 128 | 0 |

- Adithyakrishna's race is real: storage stays at one copy, but every simultaneous uploader sends the whole file.
- The "pending" claim fix sends each chunk exactly once. Finish time is about the same (1.57 s vs 1.37 s with 8 clients).
- New side channel to mention: "pending" tells a client that someone else is uploading that chunk right now.

## Bugs found while testing

- `make_dataset.py` wrote payslips with Windows line endings, so the attack recovered 0/10 on Windows.
  Fixed with `newline="\n"`.
- Key server bucket smaller than the client's batch (32) deadlocked at 25 keys/s. Burst is now at least 64.

## Limitations

- One machine: key server, storage server and attacker share a CPU; no real network latency.
- Link speed is emulated by pacing each client's sends, not a shared physical link.
- Link sweep, rate sweep and race tests use 1-2 runs (time limit); main table uses 3-5.
- Dataset is random bytes plus small edits; payslips are the worst case for CE (tiny, predictable).
