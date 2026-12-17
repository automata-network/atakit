#!/usr/bin/env python3
"""Exercise real local up, Portal signing and resume without Anvil or credentials."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def signed_identity(workload):
    sid = workload["session_id"]
    body = json.dumps({"message": "0x6869", "hash_fn": "sha256", "expected_session_id": sid})
    with closing(http.client.HTTPConnection("localhost", timeout=5)) as conn:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(5)
        conn.sock.connect(workload["portal_socket"])
        conn.request("POST", "/sign-message", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"Portal signing failed with HTTP {response.status}")
        signed = json.load(response)
    if not sid or signed["session_id"] != sid or not signed["signature"]:
        raise SystemExit("Portal did not sign with the reported local session")
    return sid, workload["workload_id"], signed["session_pubkey"]["fingerprint"]


def check(cli, initial):
    with tempfile.TemporaryDirectory(prefix="aemu.", dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        runtime = root / "rt"
        env = dict(HOME=str(root), PATH=str(root / "no-tools"), ATAKIT_CONFIG_DIR=str(root),
                   ATAKIT_DATA_DIR=str(root / "data"), ATAKIT_CACHE_DIR=str(root / "cache"))
        (root / "config.toml").touch()
        (root / "atakit-workload.toml").write_text("""format = 18
[workload]
name = "app"
version = "v1"
base-image-mode = "blacklist"
image = "app:latest"
atakit-portal = true
""")

        def run(command, *args, exe=cli, required=True):
            return subprocess.run(
                [exe, "emulator", command, "--runtime-dir", runtime, *args],
                cwd=root, env=env, capture_output=True, text=True, timeout=45, check=required,
            )

        def up(*args, **kwargs):
            return run("up", "--registration", "off", "--workload", ".", *args, **kwargs)

        def identity():
            status = json.loads(run("status", "--json").stdout)
            if (status["registration"] != "off" or status["state"] != "ready"
                    or status["rpc_url"] or status["upstream_rpc_url"] or "hardfork" in status):
                raise SystemExit("Expected a ready local emulator with no Anvil")
            return status["environment_id"], signed_identity(status["workloads"]["app"])

        conflicts = []

        def repeat(label, *args):
            files = [runtime / "launch.private.json", runtime / "checkpoint.json"]
            saved = [path.read_bytes() for path in files]
            result = up(*args, required=False)
            if [path.read_bytes() for path in files] != saved:
                raise SystemExit(f"{label} rewrote the local launch or checkpoint")
            if result.returncode:
                if "different launch description" not in result.stderr:
                    raise SystemExit(result.stderr)
                conflicts.append(label)
            if identity() != original:
                raise SystemExit(f"{label} changed the running environment or session")

        try:
            up(exe=initial)
            original = identity()
            repeat("unchanged arguments")
            repeat("explicit Osaka", "--hardfork", "osaka")
            repeat("explicit Prague", "--hardfork", "prague")
            repeat("fork URL", "--fork-url", "http://127.0.0.1:1")
            repeat("fork block", "--fork-block", "100")
            repeat("Anvil port", "--anvil-port", "19872")
            config = root / "atakit-emulator.toml"
            config.write_text('hardfork = "osaka"\n')
            repeat("TOML hardfork")
            config.unlink()

            changed = up("--output-socket", "./other.sock", required=False)
            if not changed.returncode or "different launch description" not in changed.stderr:
                raise SystemExit("Changing a live Portal socket should still be rejected")
            if identity() != original:
                raise SystemExit("Rejected socket change disturbed the active session")

            run("stop")
            up("--hardfork", "osaka")
            resumed = identity()
            if resumed[1] != original[1]:
                raise SystemExit("Resuming on Osaka changed the local session or signing identity")
            original = resumed
            repeat("Osaka to Prague", "--hardfork", "prague")
            run("stop")
            up("--hardfork", "prague")
            if identity()[1] != original[1]:
                raise SystemExit("Restart changed the local session or its signing identity")
            if conflicts:
                raise SystemExit("Resume succeeded but local up rejected " + ", ".join(conflicts))
            print("Repeated up and resume preserved the session and Portal signing identity")
        finally:
            if (runtime / "emulator-runtime.marker").exists():
                run("down")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("Usage: check-local-hardfork.py CLI [PREVIOUS_CLI]")
    current = Path(sys.argv[1]).resolve(strict=True)
    check(current, Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) == 3 else current)
