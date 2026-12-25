"""Packaged GUI smoke test. Use an empty home and verify the proxy and child PID."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def proxy():
    data = subprocess.check_output(["/usr/sbin/scutil", "--proxy"])
    if b"<dictionary>" not in data:
        raise RuntimeError("Unable to read proxy state")
    return hashlib.sha256(data).digest()


def smoke(app):
    binary = app.resolve() / "Contents/MacOS/barium-rust-desktop"
    if subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"]).split(b".")[0] != b"14":
        raise RuntimeError("Use a macOS 14 QA system")
    before = proxy()
    with tempfile.TemporaryDirectory(prefix="barium-desktop-check-") as home:
        env = dict(HOME=home, CFFIXED_USER_HOME=home, TMPDIR=home,
                   PATH="/usr/bin:/bin:/usr/sbin:/sbin")
        run = subprocess.run([binary, "--smoke-test"], env=env, stdout=subprocess.PIPE,
                             text=True, timeout=240, check=True)
        result = json.loads(run.stdout)
        pid = result.pop("pid")
        if (type(pid) is not int or pid <= 0 or
                result != {"ready": True, "pages": 9, "tray": True, "reopens": 3}):
            raise RuntimeError("Unexpected smoke result")
        probe = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "pid="], stdout=subprocess.PIPE)
        if probe.returncode != 1 or probe.stdout.strip():
            raise RuntimeError("Lab core still running or process check failed")
        if list(Path(home).glob("barium-rust-desktop-*")):
            raise RuntimeError("Temporary data not removed")
        if proxy() != before:
            raise RuntimeError("System proxy changed during smoke test")
        print(f"PASS nine pages, native menu, three reopens, PID {pid} reaped, proxy unchanged")


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))
