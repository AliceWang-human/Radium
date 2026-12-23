"""Measure fresh Lab processes only. Never start an installed Barium or a network service."""
import argparse
import json
import math
import os
from pathlib import Path
import select
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent


def processes():
    table = {}
    rows = subprocess.check_output(
        ["/bin/ps", "-A", "-o", "pid=,ppid=,rss=,comm="], text=True
    )
    for row in rows.splitlines():
        pid, parent, rss, name = row.split(None, 3)
        table[int(pid)] = (int(parent), int(rss), Path(name).name)
    return table


def measure(binary, args, smoke):
    with tempfile.TemporaryDirectory(prefix="barium-sample-") as home:
        env = dict(HOME=home, CFFIXED_USER_HOME=home, TMPDIR=home, PATH="/usr/bin:/bin:/usr/sbin:/sbin")
        before = processes()
        start = time.monotonic()
        with subprocess.Popen([binary, *args], env=env, stdout=subprocess.PIPE, text=True) as app:
            try:
                if not select.select([app.stdout], [], [], 20)[0]:
                    raise RuntimeError("Lab did not paint in time")
                line = app.stdout.readline()
                elapsed = (time.monotonic() - start) * 1000
                if not line:
                    raise RuntimeError("Lab exited before painting")
                info = json.loads(line)
                if not info.get("ready") or info.get("nodes") != 3:
                    raise RuntimeError("Unexpected Lab state")
                time.sleep(0.2)
                at_paint = processes()
                tree = {app.pid}
                while True:
                    siblings = {pid for pid, (parent, _, _) in at_paint.items() if parent in tree}
                    if not siblings - tree:
                        break
                    tree.update(siblings)
                cores = {pid for pid in tree if at_paint[pid][2] == "boreal-lab-core"}
                if cores != {info["pid"]}:
                    raise RuntimeError("Expected exactly one owned Lab core")
                # On macOS WebKit services are often parented by launchd. Do not
                # silently attribute other apps' services to this process tree.
                webkit = {pid for pid in at_paint.keys() - before.keys() - tree
                          if at_paint[pid][2].startswith("com.apple.WebKit.")}
                remaining = app.communicate(timeout=10)[0]
                if app.returncode:
                    raise RuntimeError(f"Lab exited with status {app.returncode}")
                if smoke and json.loads(remaining) != {"cycles": 3, "reopened": True}:
                    raise RuntimeError("Reopen failed")
            finally:
                if app.poll() is None:
                    app.kill()
                    app.wait(timeout=5)
        time.sleep(0.2)
        after = processes()
        if cores & after.keys():
            raise RuntimeError("Orphaned Lab core")
        if list(Path(home).glob("barium-rust-lab-*")):
            raise RuntimeError("Lab session not cleaned up")
        transient = webkit - after.keys()
        return dict(ready_ms=round(elapsed, 2), tree_kib=sum(at_paint[p][1] for p in tree),
                    tree_processes=len(tree), core_kib=at_paint[info["pid"]][1],
                    transient_webkit_kib=sum(at_paint[p][1] for p in transient),
                    transient_webkit_count=len(transient))


def summary(rows):
    times = sorted(r["ready_ms"] for r in rows)
    return dict(n=len(times), median_ms=round(statistics.median(times), 2),
                p95_ms=times[math.ceil(len(times)*0.95)-1],
                tree_mib=round(statistics.median(r["tree_kib"] for r in rows)/1024, 2),
                core_mib=round(statistics.median(r["core_kib"] for r in rows)/1024, 2),
                estimated_total_mib=round(statistics.median(
                    r["tree_kib"] + r["transient_webkit_kib"] for r in rows)/1024, 2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("app", type=Path, help="Local Barium Rust Lab.app")
    cli.add_argument("--electron", type=Path, help="Unmodified Electron.app (optional)")
    cli.add_argument("--runs", type=int, default=1)
    options = cli.parse_args()
    app = options.app.resolve() / "Contents"
    smoke = not options.electron
    tests = {"rust": (app/"MacOS/barium-rust-lab", ["--smoke-test" if smoke else "--benchmark"])}
    if not smoke:
        tests["electron"] = (options.electron.resolve()/"Contents/MacOS/Electron",
                             [HERE/"electron.cjs", app/"Resources"])
    samples = {key: [] for key in tests}
    for i in range(options.runs):
        for key in (list(tests) if i % 2 == 0 else reversed(tests)):
            result = measure(*tests[key], smoke)
            samples[key].append(result)
            print(json.dumps(dict(shell=key, run=i + 1, **result)), flush=True)
    print(json.dumps({k: summary(v) for k, v in samples.items()}))
