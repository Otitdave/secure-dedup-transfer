"""Storage server.

Operations
  HELLO    {user}                  -> {ok}               (who is on this connection; used for the log)
  CHECK    {tags: [...], claim?}   -> {missing, pending?} (dedup check; this reply is the side channel)
  PUT      {tag} + body            -> {ok}               (store one encrypted chunk if new)
  PUT_RAW  {file_id, idx} + body   -> {ok}               (plain mode: store unencrypted chunk, no dedup)
  MANIFEST {file_id, owner, tags, name?, size?} -> {ok}
  LIST     {owner}                 -> {files: [{file_id, name, size, chunks}]}
  GET_MANIFEST {file_id}           -> {tags}
  GET      {tag}                   -> body
  STATS    {}                      -> storage numbers

With a storage folder (--store) every encrypted chunk is written to disk as
<store>/chunks/<tag>.bin and the file list to <store>/manifests.json, so data
survives a restart. The server only ever holds ciphertext; chunk keys stay with
the clients.
"""
import hashlib
import json
import os
import socket
import socketserver
import threading
import time

from .protocol import CountingSocket, recv_msg, send_msg

CLAIM_TTL = 5.0   # seconds before an unfinished claim can be taken over


def _mb(n):
    return f"{n / 2**20:.2f} MB"


class Store:
    def __init__(self, folder=None):
        self.lock = threading.Lock()
        self.chunks = {}       # tag -> encrypted blob (deduplicated)
        self.raw = {}          # (file_id, idx) -> plaintext chunk (plain mode, no dedup)
        self.manifests = {}    # file_id -> {owner, tags, name, size}
        self.bytes_received = 0
        self.claims = {}       # tag -> (connection id, time) while an upload is in flight
        self.dup_puts = 0      # PUTs of a chunk the server already had (wasted uploads)
        self.dup_put_bytes = 0
        self.folder = folder
        if folder:
            os.makedirs(os.path.join(folder, "chunks"), exist_ok=True)
            for f in os.listdir(os.path.join(folder, "chunks")):
                if f.endswith(".bin"):
                    with open(os.path.join(folder, "chunks", f), "rb") as fh:
                        self.chunks[f[:-4]] = fh.read()
            mp = os.path.join(folder, "manifests.json")
            if os.path.exists(mp):
                with open(mp) as fh:
                    self.manifests = json.load(fh)

    def save_chunk(self, tag, blob):
        if self.folder:
            with open(os.path.join(self.folder, "chunks", tag + ".bin"), "wb") as fh:
                fh.write(blob)

    def save_manifests(self):
        if self.folder:
            tmp = os.path.join(self.folder, "manifests.json.tmp")
            with open(tmp, "w") as fh:
                json.dump(self.manifests, fh)
            os.replace(tmp, os.path.join(self.folder, "manifests.json"))

    def stats(self):
        with self.lock:
            logical = sum(m.get("size", 0) for m in self.manifests.values())
            return {
                "unique_chunks": len(self.chunks),
                "chunk_bytes": sum(len(b) for b in self.chunks.values()),
                "raw_bytes": sum(len(b) for b in self.raw.values()),
                "manifests": len(self.manifests),
                "logical_bytes": logical,
                "bytes_received": self.bytes_received,
                "dup_puts": self.dup_puts,
                "dup_put_bytes": self.dup_put_bytes,
            }


class Handler(socketserver.BaseRequestHandler):
    def log(self, msg):
        if self.server.verbose:
            print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def handle(self):
        store: Store = self.server.store
        cs = CountingSocket(self.request)
        user = f"{self.client_address[0]}:{self.client_address[1]}"
        sess = {"checked": 0, "missing": 0, "pending": 0, "new": 0, "new_bytes": 0, "dup": 0}
        dl = {"file": None, "chunks": 0, "bytes": 0}
        # questions about chunks that were never followed by an upload: what a guessing attacker looks like
        probe = {"asked": 0, "total": 0, "last_log": 0.0}

        def note_probe(n):
            probe["asked"] += n
            probe["total"] += n
            now = time.monotonic()
            if probe["asked"] >= 200 and now - probe["last_log"] > 3:
                probe["last_log"] = now
                self.log(f"{user:8s} WARNING has asked about {probe['total']:,} chunks without uploading "
                         f"them (looks like a guessing attack)")
        try:
            while True:
                try:
                    h, body = recv_msg(cs)
                except (ConnectionError, OSError):
                    break
                op = h.get("op")
                if op == "HELLO":
                    user = h.get("user", user)
                    send_msg(cs, {"ok": True})
                elif op == "CHECK" and h.get("claim"):
                    # race fix: the first client to ask about a missing chunk claims it;
                    # anyone else asking while that upload is in flight is told "pending"
                    now, me = time.monotonic(), id(self)
                    missing, pending = [], []
                    with store.lock:
                        for t in h["tags"]:
                            if t in store.chunks:
                                continue
                            c = store.claims.get(t)
                            if c and c[0] != me and now - c[1] < CLAIM_TTL:
                                pending.append(t)
                            else:
                                store.claims[t] = (me, now)
                                missing.append(t)
                    if not sess["checked"]:
                        sess["checked"], sess["missing"] = len(h["tags"]), len(missing)
                        sess["pending"] = len(pending)
                    send_msg(cs, {"missing": missing, "pending": pending})
                elif op == "CHECK":
                    with store.lock:
                        missing = [t for t in h["tags"] if t not in store.chunks]
                    if not sess["checked"]:
                        sess["checked"], sess["missing"] = len(h["tags"]), len(missing)
                    note_probe(len(h["tags"]))
                    send_msg(cs, {"missing": missing})
                elif op == "PUT":
                    if hashlib.sha256(body).hexdigest() != h["tag"]:
                        send_msg(cs, {"ok": False, "err": "tag mismatch"})
                        continue
                    with store.lock:
                        if h["tag"] in store.chunks:
                            store.dup_puts += 1
                            store.dup_put_bytes += len(body)
                            sess["dup"] += 1
                        else:
                            store.chunks[h["tag"]] = body
                            store.save_chunk(h["tag"], body)
                            sess["new"] += 1
                            sess["new_bytes"] += len(body)
                        store.claims.pop(h["tag"], None)
                    send_msg(cs, {"ok": True})
                elif op == "PUT_RAW":
                    with store.lock:
                        store.raw[(h["file_id"], h["idx"])] = body
                    send_msg(cs, {"ok": True})
                elif op == "MANIFEST":
                    with store.lock:
                        store.manifests[h["file_id"]] = {
                            "owner": h["owner"], "tags": h["tags"],
                            "name": h.get("name", h["file_id"]), "size": h.get("size", 0)}
                        store.save_manifests()
                    n = len(h["tags"])
                    unique = len(set(h["tags"]))
                    repeats = n - unique                       # same chunk twice inside this file
                    stored = unique - sess["new"] - sess["dup"]  # already on the server before
                    extra = f", {sess['dup']} sent twice (race)" if sess["dup"] else ""
                    extra += f", {sess['pending']} waited on another upload" if sess["pending"] else ""
                    parts = [f"{sess['new']} new chunks received ({_mb(sess['new_bytes'])})",
                             f"{stored} already on server"]
                    if repeats:
                        parts.append(f"{repeats} repeated inside this file")
                    self.log(f"{h['owner']:8s} UPLOAD  {h.get('name', h['file_id'])!r} "
                             f"({_mb(h.get('size', 0))}, {n} chunks): " + ", ".join(parts) + extra)
                    sess = {k: 0 for k in sess}
                    probe["asked"] = 0          # a real upload followed: not probing
                    send_msg(cs, {"ok": True})
                elif op == "LIST":
                    with store.lock:
                        files = [{"file_id": fid, "name": m.get("name", fid), "size": m.get("size", 0),
                                  "chunks": len(m["tags"])}
                                 for fid, m in store.manifests.items() if m["owner"] == h["owner"]]
                    send_msg(cs, {"files": files})
                elif op == "GET_MANIFEST":
                    with store.lock:
                        m = store.manifests.get(h["file_id"])
                    if m:
                        dl.update(file=m.get("name", h["file_id"]), chunks=0, bytes=0)
                    send_msg(cs, {"ok": m is not None, "tags": m["tags"] if m else []})
                elif op == "GET":
                    with store.lock:
                        blob = store.chunks.get(h["tag"])
                    if blob is not None and dl["file"]:
                        dl["chunks"] += 1; dl["bytes"] += len(blob)
                        if dl["chunks"] == h.get("total", -1):
                            self.log(f"{user:8s} DOWNLOAD {dl['file']!r}: sent {dl['chunks']} "
                                     f"encrypted chunks ({_mb(dl['bytes'])})")
                    send_msg(cs, {"ok": blob is not None}, blob or b"")
                elif op == "STATS":
                    send_msg(cs, store.stats())
                else:
                    send_msg(cs, {"ok": False, "err": "unknown op"})
        finally:
            if probe["asked"] >= 200:
                self.log(f"{user:8s} disconnected after asking about {probe['total']:,} chunks "
                         f"without uploading them")
            with store.lock:
                store.bytes_received += cs.recv


class DedupServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr=("127.0.0.1", 0), folder=None, verbose=False):
        super().__init__(addr, Handler)
        self.store = Store(folder)
        self.verbose = verbose
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def start_background(self):
        t = threading.Thread(target=self.serve_forever, daemon=True)
        t.start()
        return self.server_address


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to accept other machines on the LAN")
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--store", default="server_storage", help="folder for encrypted chunks")
    p.add_argument("--reset", action="store_true", help="delete everything stored before starting")
    a = p.parse_args()
    if a.reset and os.path.isdir(a.store):
        import shutil
        shutil.rmtree(a.store)
    srv = DedupServer((a.host, a.port), folder=a.store, verbose=True)
    st = srv.store.stats()
    print(f"Storage server listening on {a.host}:{a.port}")
    print(f"Storage folder: {os.path.abspath(a.store)}  "
          f"({st['unique_chunks']} encrypted chunks, {st['manifests']} files already stored)")
    print("Waiting for clients... (Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        st = srv.store.stats()
        print(f"\nStopped. Stored {st['manifests']} files ({_mb(st['logical_bytes'])}) "
              f"in {_mb(st['chunk_bytes'])} of encrypted chunks.")


if __name__ == "__main__":
    main()
