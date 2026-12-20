"""Attacker window: try to learn a victim's salary from the live storage server.

    python scripts/attacker_app.py

The victim first uploads a payslip ("Create payslip..." in Alice's or Bob's app).
The attacker never sees that file. It only uses what a normal client can do:
build candidate files, encrypt them, and ask the server "do you have this chunk?".
"""
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from dedup.attack import run_attack           # noqa: E402
from dedup.payslip import HI, LO, TEMPLATE   # noqa: E402

METHODS = {"Offline guessing (works if the victim used convergent encryption)": "offline",
           "Ask the key server for each guess (server-aided encryption)": "keyserver"}
IDENTITIES = {"One account": False, "New fake account for every request": True}


def parse_addr(s):
    host, _, port = s.strip().rpartition(":")
    return host or "127.0.0.1", int(port)


def fmt_time(sec):
    if sec < 90:
        return f"{sec:.0f} s"
    if sec < 5400:
        return f"{sec / 60:.0f} min"
    return f"{sec / 3600:.1f} h"


class AttackerApp:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.stop = threading.Event()
        root.title("Attacker - guess a salary through the dedup side channel")
        root.geometry("900x640")
        f = ttk.Frame(root, padding=10)
        f.pack(fill="x")

        def row(r, label, widget):
            ttk.Label(f, text=label).grid(row=r, column=0, sticky="w", pady=3)
            widget.grid(row=r, column=1, columnspan=3, sticky="w", pady=3)

        self.server = tk.StringVar(value="127.0.0.1:9000")
        self.keyserver = tk.StringVar(value="127.0.0.1:9001")
        srv = ttk.Frame(f)
        ttk.Entry(srv, textvariable=self.server, width=18).pack(side="left")
        ttk.Label(srv, text="   key server:").pack(side="left")
        ttk.Entry(srv, textvariable=self.keyserver, width=18).pack(side="left")
        row(0, "Storage server:", srv)

        self.victim = tk.StringVar(value="Alice")
        row(1, "Victim's name:", ttk.Entry(f, textvariable=self.victim, width=18))

        rng = ttk.Frame(f)
        self.lo = tk.StringVar(value=str(LO))
        self.hi = tk.StringVar(value=str(HI))
        ttk.Entry(rng, textvariable=self.lo, width=10).pack(side="left")
        ttk.Label(rng, text=" to ").pack(side="left")
        ttk.Entry(rng, textvariable=self.hi, width=10).pack(side="left")
        ttk.Label(rng, text="   (narrow it to simulate an attacker with inside knowledge)",
                  foreground="#52514e").pack(side="left")
        row(2, "Salary range to try:", rng)

        self.method = tk.StringVar(value=list(METHODS)[0])
        row(3, "Method:", ttk.Combobox(f, textvariable=self.method, values=list(METHODS),
                                       state="readonly", width=62))
        self.ident = tk.StringVar(value=list(IDENTITIES)[0])
        row(4, "Accounts:", ttk.Combobox(f, textvariable=self.ident, values=list(IDENTITIES),
                                         state="readonly", width=40))

        tpl = TEMPLATE.replace("{salary}", "?????").replace("{name}", "<victim>")
        ttk.Label(f, text="What the attacker knows (the company payslip template):\n" + tpl,
                  font=("Consolas", 9), foreground="#52514e", justify="left"
                  ).grid(row=5, column=0, columnspan=4, sticky="w", pady=(6, 4))

        btns = ttk.Frame(f)
        self.start_btn = ttk.Button(btns, text="Start attack", command=self.start)
        self.stop_btn = ttk.Button(btns, text="Stop", command=self.stop.set, state="disabled")
        self.start_btn.pack(side="left", padx=(0, 8))
        self.stop_btn.pack(side="left")
        btns.grid(row=6, column=0, columnspan=4, sticky="w", pady=6)

        stats = ttk.Frame(root, padding=(10, 0))
        stats.pack(fill="x")
        self.vars = {}
        for i, (k, label) in enumerate([("tried", "Guesses"), ("rate", "Guesses / second"),
                                        ("elapsed", "Elapsed"), ("eta", "Time for whole range"),
                                        ("current", "Trying salary"), ("denied", "Rate-limited")]):
            box = ttk.Frame(stats, padding=(0, 0, 18, 0))
            box.grid(row=0, column=i, sticky="w")
            ttk.Label(box, text=label, foreground="#52514e").pack(anchor="w")
            v = tk.StringVar(value="-")
            ttk.Label(box, textvariable=v, font=("Segoe UI", 15, "bold")).pack(anchor="w")
            self.vars[k] = v
        self.result = tk.StringVar(value="")
        ttk.Label(root, textvariable=self.result, font=("Segoe UI", 16, "bold"), padding=(10, 8)
                  ).pack(anchor="w")
        self.log_box = tk.Text(root, height=10, font=("Consolas", 10), state="disabled", background="#fcfcfb")
        self.log_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        root.after(100, self.pump)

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
                elif kind == "progress":
                    p = val
                    rate = p["tried"] / p["elapsed"] if p["elapsed"] else 0
                    self.vars["tried"].set(f"{p['tried']:,}")
                    self.vars["rate"].set(f"{rate:,.0f}")
                    self.vars["elapsed"].set(fmt_time(p["elapsed"]))
                    self.vars["eta"].set(fmt_time(self.span / rate) if rate else "-")
                    self.vars["current"].set(f"{p['current']:,}")
                    self.vars["denied"].set(f"{p['denied']}")
                elif kind == "result":
                    self.result.set(val)
                elif kind == "done":
                    self.start_btn.state(["!disabled"])
                    self.stop_btn.state(["disabled"])
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def start(self):
        try:
            lo, hi = int(self.lo.get().replace(",", "")), int(self.hi.get().replace(",", ""))
        except ValueError:
            self.result.set("Salary range must be two whole numbers")
            return
        method = METHODS[self.method.get()]
        sybil = IDENTITIES[self.ident.get()]
        victim = self.victim.get().strip().capitalize()
        self.span = hi - lo + 1
        self.stop.clear()
        self.result.set("Attacking...")
        for v in self.vars.values():
            v.set("-")
        self.start_btn.state(["disabled"])
        self.stop_btn.state(["!disabled"])
        how = "offline guessing" if method == "offline" else \
            ("key server, new account per request" if sybil else "key server, one account")
        self.log(f"--- {time.strftime('%H:%M:%S')} attack on {victim}'s payslip, "
                 f"salaries {lo:,}-{hi:,} ({self.span:,} candidates), {how}")

        def work():
            try:
                r = run_attack(parse_addr(self.server.get()),
                               parse_addr(self.keyserver.get()) if method == "keyserver" else None,
                               victim, lo, hi, method, sybil,
                               progress=lambda p: self.q.put(("progress", p)), stop=self.stop)
                summary = (f"{r['guesses']:,} guesses in {fmt_time(r['seconds'])} "
                           f"({r['rate']:,.0f}/s), rate-limited {r['denied']} times")
                if r["found"] is not None:
                    self.q.put(("result", f"FOUND: {victim}'s salary is {r['found']:,}"))
                    self.log(f"FOUND salary {r['found']:,}. {summary}")
                elif r["stopped"]:
                    self.q.put(("result", "Stopped by you (not found yet)"))
                    self.log(f"Stopped. {summary}")
                else:
                    self.q.put(("result", "Not found in this range"))
                    self.log(f"Not found. {summary}\n  If the victim used server-aided encryption, offline "
                             f"guessing cannot work: try 'Ask the key server'.\n  Otherwise check the "
                             f"victim's name and the salary range.")
            except ConnectionRefusedError:
                self.q.put(("result", "Could not connect to the servers"))
                self.log("Could not connect. Are the storage server (and key server) running?")
            except Exception as e:
                self.q.put(("result", f"Error: {e}"))
                self.log(f"Error: {type(e).__name__}: {e}")
            finally:
                self.q.put(("done", None))
        threading.Thread(target=work, daemon=True).start()


def main():
    root = tk.Tk()
    AttackerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
