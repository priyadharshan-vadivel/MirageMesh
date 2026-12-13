#!/usr/bin/env python3
"""Run event lines through Wazuh's logtest daemon on the manager (stdlib only, run as root).

    sudo python3 wazuh_logtest.py events.jsonl results.jsonl [--probe]

Socket path and framing are from Wazuh 4.14.11 source (framework/wazuh/core/common.py LOGTEST_SOCKET =
/var/ossec/queue/sockets/logtest; wazuh_socket.py frames messages with a 4-byte little-endian length).
The request/response JSON layout below is NOT verified from a fetched source: ``--probe`` prints the raw
response for the first line so it can be checked before a full run. Results hold what logtest returned;
nothing is interpreted here.
"""

from __future__ import annotations

import json
import socket
import struct
import sys

SOCK = "/var/ossec/queue/sockets/logtest"


def call(payload: dict[str, object]) -> dict[str, object]:
    data = json.dumps(payload).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(SOCK)
        s.sendall(struct.pack("<I", len(data)) + data)
        (n,) = struct.unpack("<I", _read(s, 4))
        return json.loads(_read(s, n))  # type: ignore[no-any-return]


def _read(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("logtest socket closed early")
        buf += chunk
    return buf


def request(event: str, token: str | None) -> dict[str, object]:
    params: dict[str, object] = {"event": event, "log_format": "json", "location": "mirage-mesh-lab"}
    if token:
        params["token"] = token
    return {"version": 1, "origin": {"name": "mirage-lab", "module": "wazuh_logtest.py"},
            "command": "log_processing", "parameters": params}


def main(argv: list[str]) -> int:
    probe = "--probe" in argv
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 2
    token: str | None = None
    with open(args[0], encoding="utf-8") as src, open(args[1], "w", encoding="utf-8") as out:
        for n, line in enumerate(src, 1):
            line = line.rstrip("\n")
            if not line:
                continue
            resp = call(request(line, token))
            if probe:
                print(json.dumps(resp, indent=1))
                return 0
            data = resp.get("data", {}) if isinstance(resp.get("data"), dict) else {}
            token = data.get("token", token) if isinstance(data, dict) else token  # type: ignore[assignment]
            out.write(json.dumps({"line": n, "response": resp}, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
