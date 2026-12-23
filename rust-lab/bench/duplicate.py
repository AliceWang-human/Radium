"""Check the desktop lock with two fresh processes sharing a disposable home."""
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile

from run import processes


def check(app):
    binary = app.resolve() / "Contents/MacOS/barium-rust-lab"
    with tempfile.TemporaryDirectory(prefix="barium-lock-") as home:
        env = dict(HOME=home, TMPDIR=home, CFFIXED_USER_HOME=home,
                   PATH="/usr/bin:/bin:/usr/sbin:/sbin")
        with subprocess.Popen([binary, "--smoke-test"], env=env,
                              stdout=subprocess.PIPE, text=True) as first:
            try:
                if not select.select([first.stdout], [], [], 20)[0]:
                    raise RuntimeError("First launch timed out")
                state = json.loads(first.stdout.readline())
                if state.get("ready") is not True or state["nodes"] != 3:
                    raise RuntimeError("Expected the isolated Lab fixture")
                # A duplicate must return before the primary finishes its reopen
                # checks, with no second ready message or disruption of the core.
                other = subprocess.run([binary, "--benchmark"], env=env,
                                       stdout=subprocess.PIPE, timeout=20, check=True)
                active = processes()
                owned = {pid for pid, (ppid, _, name) in active.items()
                         if ppid == first.pid and name == "boreal-lab-core"}
                if other.stdout or first.poll() is not None or owned != {state["pid"]}:
                    raise RuntimeError("Duplicate launch did not preserve the primary session")
                rest = first.communicate(timeout=10)[0]
                if first.returncode or json.loads(rest) != {"reopened": True, "cycles": 3}:
                    raise RuntimeError("Primary reopen failed after duplicate launch")
            finally:
                if first.poll() is None:
                    first.kill()
                    first.wait(timeout=5)
        if state["pid"] in processes() or list(Path(home).glob("barium-rust-lab-*")):
            raise RuntimeError("Session was not cleaned up")
    print("PASS duplicate launch, same Lab core, 3 reopens, clean exit")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
