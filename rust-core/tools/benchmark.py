"""Same official client/load for Rust and Xray; local measurements, not a WAN claim."""
import argparse
import base64
import concurrent.futures
import contextlib
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import socket
import socketserver
import ssl
import statistics
import subprocess
import tempfile
import time
import urllib.parse
import uuid
from interop import (ROOT, CREATE_FLAGS, TlsEcho, create_tls_certificate, exact,
                     port, process, service, socks_connect, wait_port)

BLOCK = bytes(range(256)) * 256

def blocks(size):
    for offset in range(0, size, len(BLOCK)):
        yield BLOCK[:size - offset]

def receive_digest(reader, size):
    digest = hashlib.sha256()
    while size:
        data = reader(min(len(BLOCK), size))
        if not data:
            raise EOFError("truncated transfer")
        digest.update(data)
        size -= len(data)
    return digest.digest()

class Bulk(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            line = reader.readline()
            if line == b"IDLE\n":
                self.request.sendall(b"A")
                try:
                    reader.read()
                except ConnectionResetError:
                    pass  # The client process exits during idle socket teardown.
                return
            if line == b"PING\n":
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.request.sendall(b"A")
                while data := reader.read(1):
                    self.request.sendall(data)
                return
            if line.startswith(b"UP "):
                self.request.sendall(receive_digest(reader.read, int(line[3:])))
                return
            for block in blocks(int(line)):
                self.request.sendall(block)

def metrics(pid):
    if os.name != "nt":
        status = pathlib.Path(f"/proc/{pid}/status").read_text()
        rss = int(next(line.split()[1] for line in status.splitlines() if line.startswith("VmRSS:"))) * 1024
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text().split()
        cpu = (int(stat[13]) + int(stat[14])) / os.sysconf("SC_CLK_TCK")
        return {"rss_mib": rss / 2**20, "cpu_secs": cpu}
    from ctypes import wintypes as w
    class Counters(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD)] + [(x, ctypes.c_size_t) for x in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage", "PrivateUsage")]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    p = ctypes.WinDLL("psapi", use_last_error=True)
    k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k.OpenProcess.restype = w.HANDLE
    k.CloseHandle.argtypes = [w.HANDLE]
    k.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
    p.GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.POINTER(Counters), w.DWORD]
    handle = k.OpenProcess(0x410, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        count = Counters()
        count.cb = ctypes.sizeof(count)
        if not p.GetProcessMemoryInfo(handle, ctypes.byref(count), count.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        creation, exit_, kernel, user = [w.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_), ctypes.byref(kernel), ctypes.byref(user)):
            raise ctypes.WinError(ctypes.get_last_error())
        cpu = sum((v.dwHighDateTime << 32) | v.dwLowDateTime for v in (kernel, user)) / 1e7
        return {"rss_mib": count.WorkingSetSize / 2**20, "private_mib": count.PrivateUsage / 2**20, "cpu_secs": cpu}
    finally:
        k.CloseHandle(handle)

def transfer(socks, target, size, expected, upload=False):
    with socks_connect(socks, target) as s:
        s.settimeout(60)
        s.sendall((b"UP " if upload else b"") + str(size).encode() + b"\n")
        if upload:
            for block in blocks(size):
                s.sendall(block)
            received = exact(s, len(expected))
        else:
            received = receive_digest(s.recv, size)
        if received != expected:
            raise ValueError("payload hash mismatch")

def latency(socks, target, samples):
    setup, rtt = [], []
    for _ in range(samples):
        start = time.perf_counter_ns()
        with socks_connect(socks, target) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(b"PING\n")
            if exact(s, 1) != b"A":
                raise ValueError("missing first byte")
            setup.append((time.perf_counter_ns() - start) / 1e6)
            start = time.perf_counter_ns()
            s.sendall(b"Z")
            if exact(s, 1) != b"Z":
                raise ValueError("echo mismatch")
            rtt.append((time.perf_counter_ns() - start) / 1e6)
    return {
        name: {"p50": statistics.median(values), "p95": sorted(values)[(95*samples-1)//100]}
        for name, values in (("setup_first_byte_ms", setup), ("echo_rtt_ms", rtt))
    } if samples else {}

def configure_reality(rust, directory, target, root, server, client, mldsa65):
    path = directory / "fixture.json"
    command = [str(rust), "init", "--config", str(path), "--host", "127.0.0.1",
               "--reality", "--vision", "--server-name", "example.com",
               "--target", f"127.0.0.1:{target}"]
    if mldsa65:
        command.append("--mldsa65")
    link = subprocess.check_output(command, text=True, creationflags=CREATE_FLAGS).strip()
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
    reality = json.loads(path.read_bytes())["reality"]
    reality["target_ca_certificates"] = [root]
    server.update(vision=True, reality=reality)
    outbound = client["outbounds"][0]
    outbound["settings"]["flow"] = "xtls-rprx-vision"
    settings = dict(serverName="example.com", fingerprint="chrome", publicKey=params["pbk"][0],
                    shortId=params["sid"][0], spiderX=params["spx"][0])
    if mldsa65:
        settings["mldsa65Verify"] = params["pqv"][0]
    outbound["streamSettings"].update(security="reality", realitySettings=settings)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--rust", type=pathlib.Path,
        default=ROOT / "rust-core/target/release" / ("vless-rust.exe" if os.name == "nt" else "vless-rust"),
    )
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / ".build/benchmark")
    parser.add_argument("--cores", choices=("rust", "xray"), nargs="+", default=["rust", "xray"])
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--idle-connections", type=int, default=64)
    parser.add_argument("--streams", type=int, default=4)
    parser.add_argument("--mib-per-stream", type=int, default=256)
    parser.add_argument("--upload", action="store_true")
    parser.add_argument("--one-rtt", action="store_true", help="disable client ticket reuse")
    parser.add_argument("--reality-vision", action="store_true", help="Rust server with a local TLS target")
    parser.add_argument("--mldsa65", action="store_true", help="verify the optional REALITY proof")
    parser.add_argument("--latency-samples", type=int, default=0, help="sequential SOCKS + first byte and one-byte echo samples after warmup")
    args = parser.parse_args()
    if args.mldsa65 and not args.reality_vision:
        parser.error("--mldsa65 requires --reality-vision")
    if args.reality_vision and args.cores != ["rust"]:
        parser.error("--reality-vision requires --cores rust")
    if min(args.trials, args.streams, args.mib_per_stream) < 1 or min(args.idle_connections, args.latency_samples) < 0:
        parser.error("trials, streams and MiB must be positive, idle and latency counts non-negative")
    size = args.mib_per_stream * 2**20
    digest = hashlib.sha256()
    for block in blocks(size):
        digest.update(block)
    expected = digest.digest()
    rust = args.rust.resolve()
    xray = ROOT / ".build/reference" / ("xray.exe" if os.name == "nt" else "xray")
    reference = subprocess.check_output([str(xray), "version"], text=True, creationflags=CREATE_FLAGS).splitlines()[0]
    if not reference.startswith("Xray 26.11.9 "):
        parser.error("expected Xray-core v26.11.9")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = []
    with service(Bulk) as target, contextlib.ExitStack() as fixtures:
        if args.reality_vision:
            tls = pathlib.Path(fixtures.enter_context(tempfile.TemporaryDirectory(dir=output)))
            TlsEcho.context = create_tls_certificate(tls)
            tls_target = fixtures.enter_context(service(TlsEcho))
            der = ssl.PEM_cert_to_DER_cert((tls / "test-ca-cert.pem").read_text())
            root = base64.urlsafe_b64encode(der).decode().rstrip("=")
        for core in args.cores:
            for trial in range(args.trials):
                with tempfile.TemporaryDirectory(dir=output) as directory:
                    d = pathlib.Path(directory)
                    keys = json.loads(subprocess.check_output([str(rust), "keygen"], text=True, creationflags=CREATE_FLAGS))
                    if args.one_rtt:
                        keys["encryption"] = keys["encryption"].replace(".0rtt.", ".1rtt.")
                    uid, node, socks = str(uuid.uuid4()), port(), port()
                    server = {"listen": f"127.0.0.1:{node}", "users": [uid], "decryption": keys["decryption"]} if core == "rust" else {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": node, "protocol": "vless", "settings": {"users": [{"id": uid}], "decryption": keys["decryption"]}, "streamSettings": {"method": "raw", "security": "none"}}], "outbounds": [{"protocol": "freedom", "settings": {}}]}
                    client = {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": socks, "protocol": "socks"}], "outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": node, "id": uid, "encryption": keys["encryption"]}, "streamSettings": {"method": "raw", "security": "none"}}]}
                    if core == "xray":
                        # v26.11.9 blocks private destinations on VLESS by default.
                        # Allow only our loopback benchmark target explicitly.
                        server["outbounds"][0]["settings"] = {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}
                    else:
                        server["limits"] = {"allow_private_destinations": True}
                        if args.reality_vision:
                            configure_reality(rust, d, tls_target, root, server, client, args.mldsa65)
                    (d / "server.json").write_text(json.dumps(server))
                    (d / "client.json").write_text(json.dumps(client))
                    env = os.environ.copy()
                    env["GOMAXPROCS"] = "4"
                    with process(rust if core == "rust" else xray, d / "server.json", output / f"{core}-{trial}-server.log", env) as server_process:
                        wait_port(node, server_process)
                        with process(xray, d / "client.json", output / f"{core}-{trial}-client.log", env) as client_process:
                            wait_port(socks, client_process)
                            cold = latency(socks, target, 1) if args.latency_samples else None
                            transfer(socks, target, len(BLOCK), hashlib.sha256(BLOCK).digest(), args.upload)
                            idle = []
                            try:
                                for _ in range(args.idle_connections):
                                    s = socks_connect(socks, target)
                                    s.sendall(b"IDLE\n")
                                    assert s.recv(1) == b"A"
                                    idle.append(s)
                                time.sleep(0.3)
                                before = metrics(server_process.pid)
                                start = time.perf_counter()
                                with concurrent.futures.ThreadPoolExecutor(max_workers=args.streams) as pool:
                                    list(pool.map(lambda _: transfer(socks, target, size, expected, args.upload), range(args.streams)))
                                elapsed = time.perf_counter() - start
                                after = metrics(server_process.pid)
                                result = {"core": core, "trial": trial + 1, "idle_memory": before, "post_transfer_memory": after, "elapsed_secs": elapsed, "throughput_mib_s": args.streams * args.mib_per_stream / elapsed, "server_cpu_secs": after["cpu_secs"] - before["cpu_secs"]}
                                result.update(latency(socks, target, args.latency_samples))
                                if cold:
                                    result["cold_first_byte_ms"] = cold["setup_first_byte_ms"]["p50"]
                                results.append(result)
                                print(json.dumps(result), flush=True)
                            finally:
                                for s in idle:
                                    s.close()
    version = subprocess.check_output([str(rust), "version"], text=True, creationflags=CREATE_FLAGS).strip()
    report = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "reference": "Xray-core v26.11.9",
        "client_version": reference,
        "rust": {
            "path": str(rust),
            "version": version,
            "sha256": hashlib.sha256(rust.read_bytes()).hexdigest(),
        },
        "load": {
            key: str(value) if isinstance(value, pathlib.Path) else value
            for key, value in vars(args).items()
        },
        "notes": "Local loopback, same official client, payload hashes checked. RSS includes runtime and warmed pages; no claim about Linux or WAN speed.",
        "results": results,
    }
    (output / "results.json").write_text(json.dumps(report, indent=2) + "\n")

if __name__ == "__main__":
    main()
