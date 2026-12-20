#!/usr/bin/env bash
# Runs every experiment one after another (never in parallel: timings share one CPU).
set -e
cd "$(dirname "$0")/.."
R=results_new
echo "== 1. main comparison, loopback, no key-server limit"
python scripts/run_experiments_v2.py --trials 5 --out $R/transfer_v2_loopback.json
echo "== 2. main comparison, 100 Mbps link, key server 100 req/s per client"
python scripts/run_experiments_v2.py --trials 3 --link-mbps 100 --rate 100 --out $R/transfer_v2_100mbps_rate100.json
echo "== 3. key-server rate trade-off (honest upload time)"
for r in 25 50 100 200 500; do
  python scripts/run_experiments_v2.py --trials 2 --modes ce-fixed,sa-fixed --rate $r --out $R/rate_$r.json | tail -2
done
echo "== 4. link-speed sweep"
for l in 10 50 100 500; do
  python scripts/run_experiments_v2.py --trials 2 --modes plain,ce-fixed,ce-cdc,sa-fixed --link-mbps $l --out $R/link_$l.json | tail -4
done
echo "== 5. concurrent-upload race"
python scripts/race_test.py --trials 5 --out $R/race.json
echo "== 6. attack on server-aided encryption"
cd scripts && PYTHONPATH=. python attack_sa.py --data ../data --out ../$R/attack_sa.json
echo "== ALL DONE"
