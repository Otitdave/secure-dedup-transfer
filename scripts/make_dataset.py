"""Generate a synthetic multi-user dataset with ~30% shared content.

Each user gets unique files plus copies of files from a shared pool (like course
media passed around a class). Some copies are lightly edited (a few bytes
inserted), which is realistic and also shows a weakness of fixed-size chunking.
Also writes predictable "payslip" files for the confirmation-of-file attack.
"""
import argparse
import json
import os
import random

PAYSLIP_TEMPLATE = (
    "ACME LTD - MONTHLY PAYSLIP\n"
    "Employee ID: {emp}\nName: {name}\nPeriod: 2026-10\n"
    "Department: Operations\nAnnual salary (CAD): {salary}\n"
    "This document is confidential.\n"
)


def rbytes(rng, n):
    return rng.randbytes(n)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="data")
    p.add_argument("--users", type=int, default=5)
    p.add_argument("--seed", type=int, default=466)
    a = p.parse_args()
    rng = random.Random(a.seed)

    pool = [rbytes(rng, rng.randint(256, 2048) * 1024) for _ in range(6)]
    meta = {"users": {}, "payslips": []}
    total = 0
    copy_bytes = 0
    for u in range(a.users):
        name = f"user{u + 1}"
        d = os.path.join(a.out, name)
        os.makedirs(d, exist_ok=True)
        files = []
        for i in range(4):                                   # unique files
            data = rbytes(rng, rng.randint(512, 2560) * 1024)
            files.append((f"own_{i}.bin", data, "unique"))
        for idx in rng.sample(range(len(pool)), 4):          # shared copies
            data = pool[idx]
            kind = "shared"
            if rng.random() < 0.25:                          # lightly edited copy
                off = rng.randint(0, len(data) - 1)
                data = data[:off] + rbytes(rng, 100) + data[off:]
                kind = "shared_edited"
            files.append((f"pool_{idx}.bin", data, kind))
        meta["users"][name] = []
        for fname, data, kind in files:
            with open(os.path.join(d, fname), "wb") as f:
                f.write(data)
            meta["users"][name].append({"file": fname, "bytes": len(data), "kind": kind})
            total += len(data)

    # nominal content overlap: bytes of pool content beyond its first appearance
    seen = set()
    for name, fl in meta["users"].items():
        for f in fl:
            if f["kind"].startswith("shared"):
                if f["file"] in seen:
                    copy_bytes += f["bytes"]
                seen.add(f["file"])

    pd = os.path.join(a.out, "payslips")
    os.makedirs(pd, exist_ok=True)
    for i in range(10):
        salary = rng.randint(50000, 200000)
        emp = f"E{1000 + i}"
        text = PAYSLIP_TEMPLATE.format(emp=emp, name=f"Employee {i + 1}", salary=salary)
        with open(os.path.join(pd, f"payslip_{emp}.txt"), "w", newline="\n") as f:  # keep \n on Windows so guesses match
            f.write(text)
        meta["payslips"].append({"emp": emp, "name": f"Employee {i + 1}", "salary": salary})

    meta["total_bytes"] = total
    meta["redundant_bytes"] = copy_bytes
    meta["overlap_pct"] = round(100 * copy_bytes / total, 2)
    with open(os.path.join(a.out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(f"total {total/2**20:.1f} MB, redundant {copy_bytes/2**20:.1f} MB, overlap {meta['overlap_pct']}%")


if __name__ == "__main__":
    main()
