"""Startup-wait checks for ui/node-wait.sh. No real node required."""

import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WAIT = ROOT / "node-wait.sh"
START = ROOT / "start-mining.sh"
START_MINER = ROOT.parent / "miner-package" / "start-miner.sh"
INSTALL = ROOT.parent / "miner-package" / "install.sh"


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _write_stub(path, body):
    path.write_text("#!/usr/bin/env python3\n" + textwrap.dedent(body))
    path.chmod(0o755)


def _rpc_stub_source(port, delay):
    return f"""
    import json, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    time.sleep({delay})

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({{
                "jsonrpc": "2.0",
                "id": 1,
                "result": {{
                    "chain_id": "tachyoncoin-test",
                    "genesis_hash": "ab" * 32,
                    "height": 1,
                }},
            }}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    ThreadingHTTPServer(("127.0.0.1", {port}), Handler).serve_forever()
    """


def _run_wait(rpc, pid, log, timeout, extra_env=None):
    env = os.environ.copy()
    env["TACHYON_NODE_START_TIMEOUT"] = str(timeout)
    env["TACHYON_NODE_START_PROGRESS_SECS"] = "2"
    if extra_env:
        env.update(extra_env)
    started = time.monotonic()
    proc = subprocess.run(
        ["bash", str(WAIT), rpc, str(pid), str(log)],
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - started
    return proc, elapsed


def test_launcher_scripts_use_patient_wait():
    start = START.read_text()
    wait = WAIT.read_text()
    miner = START_MINER.read_text()
    install = INSTALL.read_text()
    assert "source \"$UI/node-wait.sh\"" in start
    assert "wait_for_node_rpc" in start
    assert "TACHYON_NODE_START_TIMEOUT" in start
    assert "seq 1 40" not in start.split("ngrok")[0]
    assert "The mainnet node did not start" in start
    assert "TACHYON_UI_PORT" in start
    assert "exec ./ui/start-mining.sh mainnet" in miner
    assert "TACHYON_UI_PORT" in miner
    assert "wait_for_node_rpc" in install
    assert "default 600" in wait
    # Existing UI autostart flag stays in the miner bridge, not rewritten here.
    proxy = (ROOT / "proxy.py").read_text()
    assert "TACHYON_AUTOSTART" in proxy


def test_fast_stub_node_returns_quickly():
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stub = tmp / "fast-node"
        log = tmp / "node.log"
        log.write_text("fast stub starting\n")
        _write_stub(stub, _rpc_stub_source(port, 0))
        proc = subprocess.Popen([sys.executable, str(stub)], stdout=log.open("a"), stderr=subprocess.STDOUT)
        try:
            result, elapsed = _run_wait(f"http://127.0.0.1:{port}", proc.pid, log, timeout=15)
            assert result.returncode == 0, result.stderr + result.stdout
            assert elapsed < 8, elapsed
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def test_slow_stub_node_waits_past_old_timeout():
    """A node that binds RPC after >20s must still be treated as healthy."""
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stub = tmp / "slow-node"
        log = tmp / "node.log"
        log.write_text("slow stub loading saved chain\n")
        _write_stub(stub, _rpc_stub_source(port, 22))
        proc = subprocess.Popen([sys.executable, str(stub)], stdout=log.open("a"), stderr=subprocess.STDOUT)
        try:
            result, elapsed = _run_wait(f"http://127.0.0.1:{port}", proc.pid, log, timeout=45)
            assert result.returncode == 0, result.stderr + result.stdout
            assert elapsed >= 20, elapsed
            combined = result.stdout + result.stderr
            assert "Still loading the saved chain" in combined
            assert "Node RPC is ready" in combined
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def test_crash_stub_fails_fast_without_waiting_out_timeout():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stub = tmp / "crash-node"
        log = tmp / "node.log"
        _write_stub(
            stub,
            """
            import sys
            sys.stderr.write("stub node crashed during bootstrap\\n")
            sys.exit(1)
            """,
        )
        log_handle = log.open("w")
        proc = subprocess.Popen([sys.executable, str(stub)], stdout=log_handle, stderr=subprocess.STDOUT)
        try:
            # Leave the child unreaped so a zombie PID would fool kill -0.
            result, elapsed = _run_wait("http://127.0.0.1:1", proc.pid, log, timeout=20)
            assert result.returncode == 1, result.stderr + result.stdout
            assert elapsed < 5, elapsed
            combined = result.stdout + result.stderr
            assert "exited while loading" in combined
            assert str(log) in combined
            assert "stub node crashed during bootstrap" in combined
        finally:
            log_handle.close()
            proc.poll()
            if proc.returncode is None:
                proc.kill()
                proc.wait(timeout=5)


def test_live_timeout_reports_still_running():
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stub = tmp / "hung-node"
        log = tmp / "node.log"
        log.write_text("hung stub never opens RPC\n")
        _write_stub(
            stub,
            """
            import time
            time.sleep(30)
            """,
        )
        proc = subprocess.Popen([sys.executable, str(stub)], stdout=log.open("a"), stderr=subprocess.STDOUT)
        try:
            result, elapsed = _run_wait(f"http://127.0.0.1:{port}", proc.pid, log, timeout=3)
            assert result.returncode == 2, result.stderr + result.stdout
            # date +%s is whole seconds, so a 3s timeout can fire a little early.
            assert elapsed >= 2, elapsed
            assert elapsed < 8, elapsed
            combined = result.stdout + result.stderr
            assert "still running" in combined
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    test_launcher_scripts_use_patient_wait()
    test_fast_stub_node_returns_quickly()
    test_crash_stub_fails_fast_without_waiting_out_timeout()
    test_live_timeout_reports_still_running()
    test_slow_stub_node_waits_past_old_timeout()
    print("ok")
