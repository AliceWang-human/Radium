#!/usr/bin/env python3
"""Offline release regression. Pass the unpacked Barium.app under /private/tmp."""

import argparse
import errno
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path


HOST = "127.0.0.1"
NODE = uuid.UUID("00000000-0000-4000-8000-000000000001")
AD_TAG = "geosite-category-ads-all"
TAGS = {"geoip-cn", "geosite-cn", "geosite-private", "geosite-telegram",
        "geosite-category-ai-!cn", "geosite-geolocation-!cn", AD_TAG}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def listener(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    sock.bind((HOST, 0))
    require(sock.getsockname()[0] == HOST and port(sock) >= 49152, "expected an ephemeral loopback port")
    sock.listen()
    sock.settimeout(5)
    return sock


def port(sock):
    return sock.getsockname()[1]


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        require(part, "unexpected end of test stream")
        data.extend(part)
    return bytes(data)


def echo(stream, payload):
    client, peer = stream
    client.sendall(payload)
    request = read_exact(peer, len(payload))
    require(request == payload, "fixture did not receive original payload")
    peer.sendall(request)
    require(read_exact(client, len(payload)) == payload, "echo mismatch")


def open_stream(stack, mixed, origin, node, mode):
    """The fake node accepts only this exact local target. It never forwards packets."""
    client = stack.enter_context(socket.create_connection((HOST, mixed), timeout=5))
    client.sendall(b"\x05\x01\x00")
    require(read_exact(client, 2) == b"\x05\x00", "SOCKS5 handshake failed")
    ip, dest = socket.inet_aton(HOST), port(origin).to_bytes(2, "big")
    # Supply the payload immediately so the default protocol sniffer can finish.
    request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    client.sendall(b"\x05\x01\x00\x01" + ip + dest + request)
    ready, _, _ = select.select([origin, node], [], [], 5)
    expected = node if mode == "GLOBAL" else origin
    require(ready == [expected], f"{mode} did not route the new stream to the expected fixture")
    peer = stack.enter_context(expected.accept()[0])
    peer.settimeout(5)
    if expected is node:
        # Decode only the VLESS TCP request to this loopback echo fixture.
        header = read_exact(peer, 18)
        require(header[:17] == b"\x00" + NODE.bytes, "unexpected fixture identity")
        read_exact(peer, header[17])
        require(read_exact(peer, 8) == b"\x01" + dest + b"\x01" + ip, "unexpected VLESS target")
        peer.sendall(b"\x00\x00")
    require(read_exact(peer, len(request)) == request, "wrong payload at test destination")
    peer.sendall(request)
    reply = read_exact(client, 4)
    require(reply[:3] == b"\x05\x00\x00", "SOCKS5 CONNECT failed")
    read_exact(client, {1: 4, 4: 16}[reply[3]] + 2)
    require(read_exact(client, len(request)) == request, "missing initial echo")
    return client, peer


class RPC:
    def __init__(self, process):
        self.process = process
        self.buffer = b""
        self.sequence = 0

    def __call__(self, method, **params):
        self.sequence += 1
        request = dict(jsonrpc="2.0", id=self.sequence, method=method, params=params)
        self.process.stdin.write((json.dumps(request) + "\n").encode())
        self.process.stdin.flush()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if b"\n" not in self.buffer:
                if not select.select([self.process.stdout], [], [], 0.25)[0]:
                    continue
                data = os.read(self.process.stdout.fileno(), 65536)
                require(data, f"{method} closed core output")
                self.buffer += data
                continue
            line, self.buffer = self.buffer.split(b"\n", 1)
            response = json.loads(line)
            if response.get("id") == self.sequence:
                require("error" not in response, f"{method} failed {response.get('error')}")
                return response["result"]
        raise TimeoutError(method)

    def settings(self, **values):
        return self("settings/update", settings=values, fields=list(values), reloadIfRunning=True)


@contextmanager
def core(resources, root, mixed, origin, node):
    home = root / "home"
    home.mkdir()
    data = home / "Library/Application Support/Boreal"
    exe = resources / "bin/boreal-core"
    rules = resources / "rulesets"
    # macOS may evaluate bind/listen before the address is known. Only
    # permit the three fixture ports. Verify the loopback endpoints before
    # core/start and accept traffic exclusively on sockets bound to HOST.
    profile = f"""(version 1)
(allow default)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/Applications")
                 (subpath "/Library/Keychains") (subpath "/Library/PrivilegedHelperTools"))
(deny file-write* (require-not (require-any (subpath (param "ROOT")) (literal "/dev/null"))))
(deny process-exec (require-not (literal (param "CORE"))))
(deny network*)
(allow network-bind network-inbound (local ip "*:{mixed}"))
(allow network-outbound (remote tcp "*:{origin}") (remote tcp "*:{node}"))
"""
    command = ["/usr/bin/sandbox-exec", "-D", f"ROOT={root}", "-D", f"CORE={exe}",
               "-p", profile, str(exe), "--stdio", "--data-dir", str(data),
               "--ruleset-dir", str(rules)]
    env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), TMPDIR=str(root),
               PATH="/usr/bin:/bin", LANG="en_US.UTF-8")
    with tempfile.TemporaryFile(dir=root) as errors, subprocess.Popen(
        command, env=env, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors
    ) as process:
        try:
            rpc = RPC(process)
            require(rpc("ping")["pong"], "core handshake failed")
            for tag in TAGS:
                name = tag + ".srs"
                require((data / "rulesets" / name).read_bytes() == (rules / name).read_bytes(),
                        f"package rule was not imported verbatim: {tag}")
            yield rpc
        finally:
            try:
                process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            if process.returncode:
                errors.seek(0)
                print(errors.read(4096).decode(errors="replace"), file=sys.stderr)
                raise RuntimeError(f"test core exited {process.returncode}")


def exercise(resources, initial, root):
    with ExitStack() as stack:
        origin, node = listener(stack), listener(stack)
        with listener(stack) as reservation:
            mixed = port(reservation)
        rpc = stack.enter_context(core(resources, root, mixed, port(origin), port(node)))
        rpc.settings(outboundMode=initial, allowLan=False, mixedPort=mixed,
                     systemProxyEnabled=False, tunEnabled=False, policyGroupsEnabled=False)
        link = f"vless://{NODE}@{HOST}:{port(node)}?security=none&type=tcp#fixture"
        added = rpc("import/text", text=link, groupName="Test")
        snapshot = rpc("profile/select", profileId=added["state"]["profiles"][0]["id"])
        # Reproduce the shipped defaults on GLOBAL. Exercise all seven files on RULE.
        if initial == "RULE":
            ads = next(r for r in snapshot["rules"] if r["ruleSets"] == AD_TAG)
            rpc("rule/save", **dict(ads, enabled=True))
        state = rpc("state/get")
        settings = state["settings"]
        require(len(state["profiles"]) == 1, "expected only the test node")
        config = state["profiles"][0]["config"]
        require(config["server"] == HOST and config["serverPort"] == port(node),
                "expected the loopback VLESS fixture")
        require(settings["mixedPort"] == mixed and settings["outboundMode"] == initial and
                not any(settings[k] for k in ("allowLan", "tunEnabled", "systemProxyEnabled",
                                               "policyGroupsEnabled")), "unsafe startup settings")
        snapshot = rpc("core/start")
        since = snapshot["status"]["connectedSinceMs"]
        modes = [initial, "RULE" if initial == "GLOBAL" else "GLOBAL", "DIRECT", initial]
        for index, mode in enumerate(modes):
            if index:
                snapshot = rpc.settings(outboundMode=mode)
            status = snapshot["status"]
            require(snapshot["settings"]["outboundMode"] == mode and status["state"] == "RUNNING"
                    and status["connectedSinceMs"] == since > 0 and status["mixedPort"] == mixed
                    and not status["systemProxyActive"] and not status["tunActive"],
                    f"{initial} step {index} to {mode}: state={status['state']}, "
                    f"same session={status['connectedSinceMs'] == since}, same port={status['mixedPort'] == mixed}")
            if mode == "RULE":
                preview = rpc("core/previewConfig")
                require(preview["valid"], "runtime rule configuration is invalid")
                rules = json.loads(preview["configJson"])["route"]["rule_set"]
                expected = TAGS if initial == "RULE" else TAGS - {AD_TAG}
                require({r["tag"] for r in rules} == expected, "incomplete set of active rules")
            if index == 0:
                original = open_stream(stack, mixed, origin, node, mode)
            else:
                with ExitStack() as current:
                    open_stream(current, mixed, origin, node, mode)
            echo(original, f"same-stream-{index}\n".encode())
        require(rpc("core/stop")["status"]["state"] == "STOPPED", "stop failed")
        for sock in original:
            try:
                require(sock.recv(1) == b"", "old stream still active after stop")
            except ConnectionResetError:
                pass
        with socket.socket() as probe:
            probe.settimeout(1)
            require(probe.connect_ex((HOST, mixed)) == errno.ECONNREFUSED, "mixed port still open")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    app = args.app.resolve(strict=True)
    require(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0, "requires a macOS user")
    require(Path("/private/tmp") in app.parents and app.suffix == ".app", "use a temporary .app")
    resources = app / "Contents/Resources"
    for path in [resources / "bin/boreal-core", *(resources / f"rulesets/{tag}.srs" for tag in TAGS)]:
        require(path.resolve(strict=True) == path and path.is_file(), "package file must be local")
    for run in range(1, 4):
        for initial in ("GLOBAL", "RULE"):
            with tempfile.TemporaryDirectory(prefix="barium-rules.", dir="/private/tmp") as root:
                exercise(resources, initial, Path(root))
            print(f"PASS {run}/3 {initial} cold start, bundled rules, new and retained flows, stop",
                  flush=True)


if __name__ == "__main__":
    main()
