"""Desktop client for the dedup system: pick real files, upload, list, download.

    python scripts/client_app.py --user alice
    python scripts/client_app.py --user bob

Needs the servers running in their own terminals first:
    python -m dedup.server            (storage server, port 9000)
    python -m dedup.keyserver         (key server, port 9001; only for server-aided mode)

What happens on upload (same code as the experiments):
  file -> chunks -> per-chunk key (hash of chunk, or from the key server) -> AES-GCM
  -> ask the server which encrypted chunks it already has -> send only the missing ones.
Chunk keys never leave this computer: they are kept in client_data/<user>.json
(that file is what lets you decrypt your downloads, like a password manager entry).
"""
import argparse
import hashlib
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from dedup.client import Client  # noqa: E402
from dedup.payslip import HI, LO, payslip  # noqa: E402

MODES = {"Convergent encryption (key = hash of chunk)": "ce",
         "Server-aided encryption (key from key server)": "sa"}
CHUNKING = {"Content-defined chunks": "cdc", "Fixed 64 KB chunks": "fixed"}


def mb(n):
    return f"{n / 2**20:.2f} MB"


def parse_addr(s):
    host, _, port = s.strip().rpartition(":")
    return host or "127.0.0.1", int(port)


class App:
    def __init__(self, root, user, server, keyserver):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        root.title(f"Secure Dedup Client - {user}")
        root.geometry("980x640")
        style = ttk.Style()
        style.configure("Treeview", rowheight=24, font=("Segoe UI", 10))
        style.configure("TButton", padding=6)

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="User:").grid(row=0, column=0, sticky="w")
        self.user = tk.StringVar(value=user)
        ttk.Entry(top, textvariable=self.user, width=12).grid(row=0, column=1, sticky="w", padx=(0, 12))
        ttk.Label(top, text="Storage server:").grid(row=0, column=2, sticky="w")
        self.server = tk.StringVar(value=server)
        ttk.Entry(top, textvariable=self.server, width=18).grid(row=0, column=3, sticky="w", padx=(0, 12))
        ttk.Label(top, text="Key server:").grid(row=0, column=4, sticky="w")
        self.keyserver = tk.StringVar(value=keyserver)
        ttk.Entry(top, textvariable=self.keyserver, width=18).grid(row=0, column=5, sticky="w")

        ttk.Label(top, text="Encryption:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.mode = tk.StringVar(value=list(MODES)[0])
        ttk.Combobox(top, textvariable=self.mode, values=list(MODES), state="readonly", width=44
                     ).grid(row=1, column=1, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Label(top, text="Chunking:").grid(row=1, column=4, sticky="w", pady=(8, 0))
        self.chunking = tk.StringVar(value=list(CHUNKING)[0])
        ttk.Combobox(top, textvariable=self.chunking, values=list(CHUNKING), state="readonly", width=22
                     ).grid(row=1, column=5, sticky="w", pady=(8, 0))

        bar = ttk.Frame(root, padding=(8, 0, 8, 8))
        bar.pack(fill="x")
        self.buttons = [
            ttk.Button(bar, text="Upload files...", command=self.upload),
            ttk.Button(bar, text="Download selected...", command=self.download),
            ttk.Button(bar, text="Refresh", command=self.refresh),
            ttk.Button(bar, text="Create payslip...", command=self.make_payslip),
        ]
        for b in self.buttons:
            b.pack(side="left", padx=(0, 8))
        self.status = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.status, foreground="#52514e").pack(side="right")

        pane = ttk.PanedWindow(root, orient="vertical")
        pane.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        files = ttk.LabelFrame(pane, text="My files on the server", padding=4)
        self.tree = ttk.Treeview(files, columns=("size", "chunks", "how"), show="tree headings", height=7)
        self.tree.heading("#0", text="File")
        self.tree.heading("size", text="Size")
        self.tree.heading("chunks", text="Chunks")
        self.tree.heading("how", text="Uploaded with")
        self.tree.column("#0", width=430)
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("chunks", width=70, anchor="e")
        self.tree.column("how", width=300)
        self.tree.pack(fill="both", expand=True)
        pane.add(files, weight=1)
        logf = ttk.LabelFrame(pane, text="Activity", padding=4)
        self.log_box = tk.Text(logf, height=14, font=("Consolas", 10), wrap="word", state="disabled",
                               background="#fcfcfb")
        self.log_box.pack(fill="both", expand=True)
        pane.add(logf, weight=2)

        self.root.after(100, self.pump)
        self.refresh()

    # ---- helpers -----------------------------------------------------------
    def keystore_path(self):
        os.makedirs(os.path.join(ROOT, "client_data"), exist_ok=True)
        return os.path.join(ROOT, "client_data", f"{self.user.get().strip()}.json")

    def load_keys(self):
        p = self.keystore_path()
        return json.load(open(p)) if os.path.exists(p) else {}

    def save_keys(self, ks):
        json.dump(ks, open(self.keystore_path(), "w"), indent=1)

    def log(self, msg):
        self.q.put(("log", msg))

    def pump(self):
        try:
            while True:
                kind, val = self.q.get_nowait()
                if kind == "log":
                    self.log_box.configure(state="normal")
                    self.log_box.insert("end", val + "\n")
                    self.log_box.see("end")
                    self.log_box.configure(state="disabled")
                elif kind == "files":
                    self.tree.delete(*self.tree.get_children())
                    for f in val:
                        self.tree.insert("", "end", iid=f["file_id"], text=f["name"],
                                         values=(mb(f["size"]), f["chunks"], f.get("how", "")))
                elif kind == "status":
                    self.status.set(val)
                elif kind == "done":
                    self.busy = False
                    for b in self.buttons:
                        b.state(["!disabled"])
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def run(self, fn, *args):
        if self.busy:
            return
        self.busy = True
        for b in self.buttons:
            b.state(["disabled"])

        def work():
            try:
                fn(*args)
            except ConnectionRefusedError:
                self.log("Could not connect. Is the storage server running?  "
                         "(python -m dedup.server, and python -m dedup.keyserver for server-aided mode)")
            except Exception as e:  # show any error in the window instead of crashing
                self.log(f"Error: {type(e).__name__}: {e}")
            finally:
                try:
                    self._refresh()
                except Exception:
                    pass
                self.q.put(("done", None))
        threading.Thread(target=work, daemon=True).start()

    def connect(self, need_keyserver):
        key_addr = parse_addr(self.keyserver.get()) if need_keyserver else None
        return Client(parse_addr(self.server.get()), self.user.get().strip(), key_addr=key_addr)

    # ---- actions -----------------------------------------------------------
    def refresh(self):
        self.run(lambda: None)

    def _refresh(self):
        c = self.connect(False)
        files = c.list_files()
        st = c.stats()
        c.close()
        keys = self.load_keys()
        for f in files:
            k = keys.get(f["file_id"], {})
            f["how"] = k.get("how", "(no keys on this computer)")
        self.q.put(("files", sorted(files, key=lambda f: f["name"].lower())))
        saved = 100 * (1 - st["chunk_bytes"] / st["logical_bytes"]) if st["logical_bytes"] else 0
        self.q.put(("status", f"Server (all users): {st['manifests']} files, {mb(st['logical_bytes'])} "
                              f"stored as {mb(st['chunk_bytes'])} encrypted -> {saved:.0f}% saved"))

    def upload(self):
        paths = filedialog.askopenfilenames(title="Choose files to upload")
        if paths:
            self.run(self._upload, list(paths), MODES[self.mode.get()], CHUNKING[self.chunking.get()],
                     self.mode.get().split(" (")[0] + ", " + self.chunking.get().lower())

    def _upload(self, paths, mode, chunking, how):
        user = self.user.get().strip()
        c = self.connect(mode == "sa")
        keys = self.load_keys()
        total = sent_total = 0
        self.log(f"--- {user} uploads {len(paths)} file(s): {how}")
        for p in paths:
            name = os.path.basename(p)
            data = open(p, "rb").read()
            fid = f"{user}/{name}"
            before, t0 = c.cs.sent, time.perf_counter()
            ks0 = c.timing["keyserver"]
            if mode == "sa":
                r = c.upload_sa(fid, data, chunking, claim=True, name=name)
            else:
                r = c.upload_ce(fid, data, chunking, claim=True, name=name)
            dt = time.perf_counter() - t0
            sent = c.cs.sent - before
            total += len(data); sent_total += sent
            dedup = r["chunks"] - r["uploaded"]
            extra = f", key server {c.timing['keyserver'] - ks0:.1f}s" if mode == "sa" else ""
            pct = 100 * (1 - sent / max(len(data), 1))
            saving = f"{pct:.0f}% saved" if pct >= 0.5 else "no savings: new content, nothing to deduplicate"
            self.log(f"{name}  ({mb(len(data))})\n"
                     f"   {r['chunks']} chunks: {r['uploaded']} new -> sent, {dedup} already stored -> not sent\n"
                     f"   sent {mb(sent)} instead of {mb(len(data))}  ({saving}), {dt:.1f}s{extra}")
            keys[fid] = {"name": name, "size": len(data), "how": how,
                         "sha256": hashlib.sha256(data).hexdigest(),
                         "chunks": [[k.hex(), t] for k, t in c.keys[fid]]}
            self.save_keys(keys)
            first_tag = c.keys[fid][0][1]
            _, blob = c._rpc({"op": "GET", "tag": first_tag})
            self.log(f"   file starts with : {data[:24]!r}\n"
                     f"   server stores    : {blob[:24].hex()}...  (encrypted)")
        c.close()
        if len(paths) > 1:
            self.log(f"Total: sent {mb(sent_total)} for {mb(total)} of files "
                     f"({100 * (1 - sent_total / max(total, 1)):.0f}% saved)")

    def make_payslip(self):
        """Victim side of the attack demo: write a payslip with a secret salary and upload it."""
        name = self.user.get().strip().capitalize()
        salary = simpledialog.askinteger(
            "Create payslip", f"{name}'s secret annual salary ({LO:,} to {HI:,}):",
            minvalue=LO, maxvalue=HI, parent=self.root)
        if not salary:
            return
        folder = os.path.join(ROOT, "demo_files", "payslips")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"payslip_{name.lower()}.txt")
        with open(path, "wb") as f:
            f.write(payslip(name, salary))
        self.log(f"Created {os.path.relpath(path, ROOT)} for {name} (salary hidden inside the file)")
        self.run(self._upload, [path], MODES[self.mode.get()], CHUNKING[self.chunking.get()],
                 self.mode.get().split(" (")[0] + ", " + self.chunking.get().lower())

    def download(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Download", "Select one or more files in the list first.")
            return
        out = filedialog.askdirectory(title="Save downloaded files to...",
                                      initialdir=os.path.join(ROOT, "downloads"), mustexist=False)
        if out:
            self.run(self._download, list(sel), out)

    def _download(self, fids, out):
        os.makedirs(out, exist_ok=True)
        keys = self.load_keys()
        c = self.connect(False)
        for fid in fids:
            k = keys.get(fid)
            if not k:
                self.log(f"{fid}: no keys for this file on this computer, cannot decrypt")
                continue
            c.keys[fid] = [(bytes.fromhex(kh), t) for kh, t in k["chunks"]]
            t0 = time.perf_counter()
            data = c.download_ce(fid)
            path = os.path.join(out, k["name"])
            open(path, "wb").write(data)
            ok = hashlib.sha256(data).hexdigest() == k["sha256"]
            self.log(f"Downloaded {k['name']} ({mb(len(data))}) in {time.perf_counter() - t0:.1f}s "
                     f"-> {path}\n   decrypted and checked: "
                     f"{'identical to the original (SHA-256 matches)' if ok else 'DOES NOT MATCH'}")
        c.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--user", default="alice")
    p.add_argument("--server", default="127.0.0.1:9000")
    p.add_argument("--keyserver", default="127.0.0.1:9001")
    a = p.parse_args()
    root = tk.Tk()
    App(root, a.user, a.server, a.keyserver)
    root.mainloop()


if __name__ == "__main__":
    main()
