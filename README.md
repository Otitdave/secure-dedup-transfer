# secure-dedup-transfer

Privacy-preserving deduplication for encrypted file transfers on a LAN.
CSC 579 project, University of Victoria, Fall 2026. David Otitolaye and Saqib Syed.

Compares convergent encryption (CE) with DupLESS-style server-aided encryption (SA),
with fixed 64 KB or content-defined chunking. Final report and video:
https://csc466-otitolaye.netlify.app

## Layout
- `dedup/chunker.py`   fixed 64 KB and content-defined (gear hash) chunking
- `dedup/ce.py`        key = SHA-256(chunk), deterministic nonce, AES-256-GCM, tag = SHA-256(ciphertext)
- `dedup/oprf.py`      RSA-2048 blind-signature OPRF (client side)
- `dedup/keyserver.py` key server with per-user and optional global token-bucket limits
- `dedup/server.py`    storage server: CHECK (with claims) / PUT / MANIFEST / LIST / GET, kept on disk
- `dedup/client.py`    plain, CE and SA upload and download
- `dedup/protocol.py`  length-prefixed messages, byte counting, optional link pacing
- `scripts/`           dataset, experiments, attacks, race test, plots, desktop client and attacker apps
- `tests/`             18 unit and end-to-end tests
- `results_new/`       raw JSON results used in the report

## Run
```
pip install -r requirements.txt
python -m unittest discover -v tests
python -m dedup.keyserver            # creates its own RSA key on first run
python -m dedup.server --port 9000
python scripts/client_app.py
python scripts/attacker_app.py
```
On Windows, START_DEMO.bat starts the servers and apps.

`scripts/demo.py` uploads whatever files you put in `demo_files/alice` and `demo_files/bob`
(the sample files we used are not included).
