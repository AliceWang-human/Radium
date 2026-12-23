"""Record three sanitized v1.0.5 Lab replies and append two synthetic notifications."""
import argparse
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading

HERE = Path(__file__).resolve().parent
INSTANCE = "a" * 32


def capture(resources):
    requests = (HERE / "requests.jsonl").read_bytes().splitlines(keepends=True)
    expected = [("ping", {}), ("logs/setStream", {"enabled": True}), ("state/get", {})]
    if [json.loads(line) for line in requests] != [
        {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
        for i, (method, params) in enumerate(expected, 1)
    ]:
        raise ValueError("Only the three read-only Lab requests are allowed")
    core = resources / "bin/boreal-lab-core"
    if core.is_symlink() or not core.is_file() or not (resources / "rulesets").is_dir():
        raise ValueError("Missing Lab resources")
    with tempfile.TemporaryDirectory(prefix="barium-stdlib-record-") as home:
        data = Path(home) / "Library/Application Support/Boreal Lab"
        data.mkdir(parents=True)
        shutil.copyfile(HERE / "seed.json", data / "hacbox-state.json")
        with subprocess.Popen(
            [core, "--stdio", "--data-dir", data, "--ruleset-dir", resources / "rulesets"],
            cwd=home, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home,
                           "TMPDIR": home, "CFFIXED_USER_HOME": home},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as child:
            deadline = threading.Timer(15, child.kill)
            deadline.start()
            try:
                replies = {}
                child.stdin.write(requests[0])
                child.stdin.flush()
                for line in child.stdout:
                    frame = json.loads(line)
                    if "id" not in frame:
                        continue  # Discard all live notification text, even from the fixture.
                    key = frame["id"]
                    if (frame.get("jsonrpc") != "2.0" or key in replies or
                            key not in (1, 2, 3) or "error" in frame):
                        raise ValueError("Unexpected Lab response")
                    replies[key] = frame["result"]
                    if key == 1 and replies[1]["pong"] is True:
                        child.stdin.writelines(requests[1:])
                        child.stdin.flush()
                    if len(replies) == 3:
                        break
                child.stdin.close()
                if child.wait() or len(replies) != 3:
                    raise RuntimeError("Lab did not complete the read-only handshake")
                return replies
            finally:
                if child.poll() is None:
                    child.kill()
                deadline.cancel()


def sanitize(replies):
    ping, stream, state = (replies[i] for i in (1, 2, 3))
    if not re.fullmatch(r"sing-box \d+\.\d+\.\d+(?: \(go[\d.]+ darwin/(arm64|amd64)\))?", ping["version"]):
        raise ValueError("Unexpected core version")
    status = state["status"]
    revision = state["snapshotRevision"]
    drivers = {"edition": "lab", "perApp": False, "systemProxy": False, "tun": False}
    flags = ("systemProxyActive", "tunActive", "runningAsService")
    if (stream.get("enabled") is not True or status["macNetwork"] != drivers or
            status["state"] != "STOPPED" or any(status[k] is not False for k in flags) or
            status["serverInstanceId"] != state["serverInstanceId"] or
            not re.fullmatch("[0-9a-f]{32}", state["serverInstanceId"]) or
            type(revision) is not int or revision != status["statusRevision"]):
        raise ValueError("Expected an isolated and stopped Go Lab snapshot")
    snapshot = {
        "snapshotRevision": revision, "serverInstanceId": INSTANCE,
        **{key: [{} for _ in state[key]] for key in ("profiles", "groups", "rules")},
        "status": {"serverInstanceId": INSTANCE, "statusRevision": revision,
                   "state": status["state"], "macNetwork": drivers, **{k: status[k] for k in flags}},
    }
    results = [{"pong": ping["pong"], "version": ping["version"]}, {"enabled": stream["enabled"]}, snapshot]
    for key, result in enumerate(results, 1):
        yield {"jsonrpc": "2.0", "id": key, "result": result}
    # Synthetic protocol examples. No write RPC or real log line is needed.
    update = copy.deepcopy(snapshot)
    update["snapshotRevision"] = update["status"]["statusRevision"] = revision + 1
    yield {"jsonrpc": "2.0", "method": "event/stateSync", "params": update}
    yield {"jsonrpc": "2.0", "method": "event/log", "params": {
        "id": 1, "timestampMs": 1, "level": 3, "message": "synthetic Lab log"
    }}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("resources", type=Path)
    rows = sanitize(capture(parser.parse_args().resources.resolve()))
    text = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
    (HERE / "replay.jsonl").write_text(text, encoding="utf-8")
    print("Saved 3 sanitized replies and 2 synthetic notifications.")
