"""Slide-ready charts from results_new/*.json (light background, PNG, 1600x900)."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = "results_new"
OUT = os.path.join(R, "plots")
os.makedirs(OUT, exist_ok=True)

SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
BLUE, ORANGE, AQUA, GRAY = "#2a78d6", "#eb6834", "#1baf7a", "#9a9993"

plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "text.color": INK, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.spines.top": False, "axes.spines.right": False, "font.size": 15,
    "axes.titlesize": 19, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "legend.frameon": False,
})


def load(name):
    with open(os.path.join(R, name)) as f:
        return json.load(f)


def fig(w=16, h=9):
    f, ax = plt.subplots(figsize=(w / 2, h / 2), dpi=200)
    ax.set_axisbelow(True)
    return f, ax


def save(f, name):
    f.tight_layout()
    f.savefig(os.path.join(OUT, name))
    plt.close(f)
    print("wrote", name)


LABEL = {"plain": "Plain", "ce-fixed": "CE, fixed", "ce-cdc": "CE, CDC",
         "sa-fixed": "Server-aided, fixed", "sa-cdc": "Server-aided, CDC"}

# 1. savings ---------------------------------------------------------------
d = load("transfer_v2_loopback.json")
s = d["summary"]
modes = [m for m in ["ce-fixed", "ce-cdc", "sa-fixed", "sa-cdc"] if m in s]
f, ax = fig()
y = range(len(modes))
bw = [s[m]["bandwidth_saved_pct"] for m in modes]
st = [s[m]["storage_saved_pct"] for m in modes]
h = 0.36
ax.barh([i - h / 2 for i in y], bw, h - 0.04, color=BLUE, label="Bandwidth saved")
ax.barh([i + h / 2 for i in y], st, h - 0.04, color=ORANGE, label="Storage saved")
for i in y:
    ax.text(bw[i] + 0.4, i - h / 2, f"{bw[i]:.1f}%", va="center", fontsize=13, color=INK)
    ax.text(st[i] + 0.4, i + h / 2, f"{st[i]:.1f}%", va="center", fontsize=13, color=INK)
ideal = d["dataset"]["overlap_pct"]
ax.axvline(ideal, color=INK2, lw=1.5, ls="--")
ax.text(ideal + 0.3, -0.55, f"duplicate\ncontent {ideal:.0f}%", color=INK2, fontsize=12, va="top")
ax.set_yticks(list(y), [LABEL[m] for m in modes]); ax.invert_yaxis()
ax.set_xlim(0, ideal + 9); ax.set_xlabel("% saved vs. plain transfer"); ax.grid(axis="y", visible=False)
f.suptitle("Savings by mode (49 MB, 5 users, 40 files)", x=0.02, ha="left", fontsize=19, fontweight="bold")
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2)
save(f, "1_savings.png")

# 2. upload time ----------------------------------------------------------
d2 = load("transfer_v2_100mbps_rate100.json")
modes2 = ["plain", "ce-fixed", "ce-cdc", "sa-fixed", "sa-cdc"]
f, ax = fig()
t = [d2["summary"][m]["time"] for m in modes2]
sd = [d2["summary"][m]["time_sd"] for m in modes2]
ax.bar(range(5), t, 0.6, yerr=sd, color=[GRAY, BLUE, BLUE, ORANGE, ORANGE], capsize=4,
       error_kw={"ecolor": INK2, "lw": 1})
for i, v in enumerate(t):
    ax.text(i, v + max(t) * 0.02, f"{v:.1f}s", ha="center", fontsize=13)
ax.set_xticks(range(5), [LABEL[m].replace(", ", "\n") for m in modes2])
ax.set_ylabel("seconds to upload all 40 files"); ax.grid(axis="x", visible=False)
f.suptitle("Upload time, 100 Mbps link", x=0.02, ha="left", fontsize=19, fontweight="bold")
save(f, "2_upload_time_100mbps.png")

# 3. attack speed ---------------------------------------------------------
ce = load("attack_ce_batch500.json")["summary"]
sa = load("attack_sa_rate10.json")["scenarios"]
rows = [("Convergent encryption", ce["total_guesses"] / ce["total_seconds"], GRAY)]
names = {"no-limit": "Server-aided, no rate limit", "single": "Server-aided, 1 identity (10/s)",
         "sybil": "Server-aided, many identities", "sybil+global": "Many identities + global 20/s"}
for k in ["no-limit", "single", "sybil", "sybil+global"]:
    rows.append((names[k], sa[k]["rate_per_s"], ORANGE))
f, ax = fig()
ax.barh(range(len(rows)), [r[1] for r in rows], 0.6, color=[r[2] for r in rows])
ax.set_xscale("log")
for i, (_, v, _) in enumerate(rows):
    mins = 75000 / v / 60
    tl = f"{mins*60:.0f} s" if mins < 1 else (f"{mins:.0f} min" if mins < 120 else f"{mins/60:.1f} h")
    if v > 1000:
        ax.text(v / 1.1, i, f"{v:,.0f}/s  (~{tl} per salary)", va="center", ha="right", fontsize=13, color="white")
    else:
        ax.text(v * 1.08, i, f"{v:,.0f}/s  (~{tl} per salary)", va="center", fontsize=13)
ax.set_yticks(range(len(rows)), [r[0] for r in rows]); ax.invert_yaxis()
ax.set_xlim(5, 30000)
ax.set_xlabel("guesses per second (log scale)"); ax.grid(axis="y", visible=False)
f.suptitle("Payslip attack: guesses per second", x=0.02, ha="left", fontsize=19, fontweight="bold")
save(f, "3_attack_rate.png")

# 4. rate-limit trade-off -------------------------------------------------
rates = [25, 50, 100]
hon = [load(f"rate_{r}.json")["summary"]["sa-fixed"]["time"] for r in rates]
f, (a1, a2) = plt.subplots(1, 2, figsize=(8, 4.5), dpi=200)
for a in (a1, a2):
    a.set_axisbelow(True)
a1.plot(rates, hon, color=ORANGE, lw=2, marker="o", ms=7)
a1.set_xscale("log"); a1.minorticks_off(); a1.set_xticks(rates, [str(r) for r in rates])
a1.set_xlabel("key-server limit (keys/s per user)"); a1.set_ylabel("seconds")
a1.set_title("Honest upload time (49 MB)", fontsize=15)
att_h = [75000 / r / 3600 for r in rates]
a2.plot(rates, att_h, color=BLUE, lw=2, marker="o", ms=7)
a2.set_xscale("log"); a2.minorticks_off(); a2.set_xticks(rates, [str(r) for r in rates])
a2.set_xlabel("key-server limit (keys/s per user)"); a2.set_ylabel("hours")
a2.set_title("Attacker time per salary", fontsize=15)
f.suptitle("Rate-limit trade-off", x=0.02, ha="left", fontsize=19, fontweight="bold")
save(f, "4_rate_tradeoff.png")

# 5. race -----------------------------------------------------------------
rc = load("race.json")["rows"]
f, ax = fig()
for fix, col, lab in [(False, ORANGE, "Without fix"), (True, BLUE, "With 'pending' claim")]:
    pts = [r for r in rc if r["offset_s"] == 0 and r["fix"] == fix]
    ax.plot([r["clients"] for r in pts], [r["chunks_sent"] for r in pts], color=col, lw=2, marker="o", ms=8, label=lab)
    ax.text(pts[-1]["clients"] + 0.15, pts[-1]["chunks_sent"], f"{pts[-1]['chunks_sent']:.0f}", va="center", fontsize=13)
ax.axhline(128, color=INK2, ls="--", lw=1.2)
ax.text(4.6, 150, "ideal: 128 chunks (one copy)", va="bottom", color=INK2, fontsize=13)
ax.set_xticks([2, 4, 8]); ax.set_xlabel("clients uploading the same 8 MB file at once")
ax.set_ylabel("chunks sent over the network"); ax.set_ylim(0)
f.suptitle("Concurrent uploads of the same file", x=0.02, ha="left", fontsize=19, fontweight="bold")
ax.legend(loc="upper left")
save(f, "5_race.png")

# 6. link sweep -----------------------------------------------------------
links = [50, 100, 500]
LF = {50: "link_50.json", 100: "transfer_v2_100mbps_rate100.json", 500: "link_500.json"}
f, ax = fig()
for m, col in [("plain", GRAY), ("ce-fixed", BLUE), ("ce-cdc", AQUA), ("sa-fixed", ORANGE)]:
    ys = [load(LF[l])["summary"][m]["time"] for l in links]
    ax.plot(links, ys, color=col, lw=2, marker="o", ms=7, label=LABEL[m])
ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1))
ax.set_xscale("log"); ax.minorticks_off(); ax.set_xticks(links, [str(l) for l in links])
ax.set_ylim(0); ax.set_xlabel("link speed (Mbps, log scale)"); ax.set_ylabel("seconds to upload all 40 files")
f.suptitle("Upload time vs. link speed", x=0.02, ha="left", fontsize=19, fontweight="bold")
save(f, "6_link_sweep.png")
