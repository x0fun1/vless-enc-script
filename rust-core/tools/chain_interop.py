"""Loopback first-hop matrix for VLESS Encryption -> vless-rust."""
import argparse
import base64
import concurrent.futures
import contextlib
import functools
import hashlib
import json
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

from interop import (CREATE_FLAGS, Echo, TlsEcho, UdpEcho, create_tls_certificate, exact,
                     port, process, service, socks_connect, tcp_case, tls_case, udp_case, wait_port)
from regression import RUST, XRAY

HOST = "127.0.0.1"
NATIVE = ("ss", "trojan", "trojan-ws", "vmess", "vmess-ws", "vless-tls", "hy2")
BRIDGED = ("anytls", "hysteria", "hysteria2", "tuic")
QUIC = ("hy2", "hysteria", "hysteria2", "tuic")


def native(name, listen, certs):
    password = uuid.uuid4().hex
    protocol = {"ss": "shadowsocks", "hy2": "hysteria"}.get(name, name.split("-")[0])
    server = {"listen": HOST, "port": listen, "protocol": protocol}
    client = {"tag": "relay", "protocol": protocol, "settings": {"address": HOST, "port": listen}}
    if name == "ss":
        server["settings"] = {"method": "aes-128-gcm", "password": password}
        client["settings"].update(server["settings"])
    elif name == "hy2":
        server["settings"] = {"version": 2, "clients": [{"auth": password}]}
        client["settings"]["version"] = 2
    else:
        user = {"password": password} if protocol == "trojan" else {"id": str(uuid.uuid4())}
        server["settings"] = {"clients": [user]}
        client["settings"].update(user)
        if protocol == "vless":
            server["settings"]["decryption"] = "none"
            client["settings"]["encryption"] = "none"
    if name not in ("ss", "vmess"):
        transport = {}
        if name.endswith("-ws"):
            transport = {"network": "ws", "wsSettings": {"path": "/test"}}
        if name == "hy2":
            transport = {"network": "hysteria", "hysteriaSettings": {"version": 2, "auth": password}}
        alpn = ["h3"] if name == "hy2" else ["http/1.1"]
        server["streamSettings"] = {**transport, "security": "tls", "tlsSettings": {
            "alpn": alpn, "certificates": [{"certificateFile": str(certs / "tls-cert.pem"),
                                           "keyFile": str(certs / "tls-key.pem")}]}}
        client["streamSettings"] = {**transport, "security": "tls", "tlsSettings": {
            "serverName": "localhost", "alpn": alpn, "disableSystemRoot": True,
            "certificates": [{"usage": "verify", "certificateFile": str(certs / "test-ca-cert.pem")}]}}
    relay = {"log": {"loglevel": "info"}, "inbounds": [server],
             "outbounds": [{"protocol": "freedom", "settings": {
                 "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]}
    return relay, client


def bridged(name, listen, bridge, certs):
    user = {"password": uuid.uuid4().hex}
    common = {"type": name}
    if name == "tuic":
        user["uuid"] = str(uuid.uuid4())
    if name == "hysteria":
        user = {"auth_str": uuid.uuid4().hex}
        common.update(up_mbps=100, down_mbps=100)
    tls = {"enabled": True}
    if name in QUIC:
        tls["alpn"] = ["h3"]
    server = {**common, "listen": HOST, "listen_port": listen, "users": [user],
              "tls": {**tls, "certificate_path": str(certs / "tls-cert.pem"),
                      "key_path": str(certs / "tls-key.pem")}}
    client = {**common, "server": HOST, "server_port": listen, **user, "tls": {
        **tls, "server_name": "localhost", "certificate_path": str(certs / "test-ca-cert.pem")}}
    relay = {"inbounds": [server], "outbounds": [{"type": "direct"}]}
    adapter = {"inbounds": [{"type": "socks", "listen": HOST, "listen_port": bridge}],
               "outbounds": [client]}
    outbound = {"tag": "relay", "protocol": "socks", "settings": {"address": HOST, "port": bridge}}
    return relay, adapter, outbound


def mihomo_client(inbound, certs, socks, node, uid, encryption):
    name = inbound["type"]
    user = inbound["users"][0]
    if name == "hysteria":
        user = {"auth-str": user["auth_str"], "up": "100 Mbps", "down": "100 Mbps"}
    der = ssl.PEM_cert_to_DER_cert((certs / "tls-cert.pem").read_text())
    relay = {"name": "relay", "type": name, "server": HOST, "port": inbound["listen_port"],
             "sni": "localhost", "fingerprint": hashlib.sha256(der).hexdigest(), **user}
    if name in QUIC:
        relay["alpn"] = ["h3"]
    exit_proxy = {"name": "exit", "type": "vless", "server": HOST, "port": node, "uuid": uid,
                  "network": "tcp", "udp": True, "encryption": encryption, "dialer-proxy": "relay"}
    return {"socks-port": socks, "bind-address": HOST, "allow-lan": False, "mode": "rule",
            "proxies": [relay, exit_proxy], "rules": ["MATCH,exit"]}


@contextlib.contextmanager
def helper_process(command, log):
    with log.open("wb") as output:
        with subprocess.Popen(command, stdout=output,
                              stderr=output, creationflags=CREATE_FLAGS) as child:
            try:
                yield child
            finally:
                child.terminate()
                try:
                    child.wait(4)
                except subprocess.TimeoutExpired:
                    child.kill()


def udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def exchange(stream, index):
    data = index.to_bytes(4, "big") * 128
    stream.sendall(data)
    assert exact(stream, len(data)) == data


@contextlib.contextmanager
def hold_streams(socks, target, count, parallel):
    streams = [None] * count

    def connect(i):
        stream = socks_connect(socks, target, domain=i == 0)
        streams[i] = stream
        exchange(stream, i)

    try:
        if parallel == 1:
            for index in range(count):
                connect(index)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(parallel, count)) as pool:
                list(pool.map(connect, range(count)))
                # Verify every stream again while all others are still active.
                list(pool.map(lambda i: exchange(streams[i], i + count), range(count)))
        yield streams
    finally:
        for stream in streams:
            if stream is not None:
                stream.close()


def universal_outbound(uri, mux, legacy):
    # Generic links carry credentials and transport. Enable Mux in the
    # simulated client with only the setting supported by this Xray version.
    parsed = urllib.parse.urlsplit(uri)
    q = dict(urllib.parse.parse_qsl(parsed.query, strict_parsing=True))
    settings = {"address": parsed.hostname, "port": parsed.port, "id": parsed.username,
                "encryption": q["encryption"]}
    stream = {"network": q["type"], "security": q["security"]}
    if "flow" in q:
        settings["flow"] = q["flow"]
    if q["security"] == "reality":
        stream["realitySettings"] = {"serverName": q["sni"], "fingerprint": q["fp"],
                                    "publicKey": q["pbk"], "shortId": q["sid"], "spiderX": q["spx"]}
        if "pqv" in q:
            stream["realitySettings"]["mldsa65Verify"] = q["pqv"]
    outbound = {"protocol": "vless", "settings": settings, "streamSettings": stream}
    if mux:
        if legacy:
            outbound["mux"] = {"enabled": True, "concurrency": 128}
        else:
            settings["multiplex"] = {"maxInnerConns": 128}
    return outbound


def stalled_upload(socks, target, survivor, log):
    # Make a real destination stop reading. It must not block dispatch of
    # subsequent frames forever or force Xray to rebuild the parent tunnel.
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind((HOST, 0))
        listener.listen(1)
        listener.settimeout(8)
        with socks_connect(socks, listener.getsockname()[1]) as blocked:
            blocked.sendall(b"start")
            with listener.accept()[0]:
                def flood():
                    with contextlib.suppress(OSError):
                        data = bytes(65536)
                        for _ in range(512):
                            blocked.sendall(data)
                sender = threading.Thread(target=flood, daemon=True)
                sender.start()
                try:
                    deadline = time.monotonic() + 9
                    # Also queue unrelated work while the destination is still blocked.
                    time.sleep(0.25)
                    exchange(survivor, 10000)
                    assert time.monotonic() < deadline, "sibling upload was blocked"
                    while "reason=upload_stalled" not in log.read_text(errors="replace"):
                        if time.monotonic() >= deadline:
                            raise AssertionError("blocked upload was not isolated within 9 seconds")
                        time.sleep(0.05)
                    exchange(survivor, 10001)
                    with socks_connect(socks, target) as fresh:
                        exchange(fresh, 10002)
                finally:
                    with contextlib.suppress(OSError):
                        blocked.shutdown(socket.SHUT_RDWR)
                    sender.join(3)
                    assert not sender.is_alive()


def launch_service(stack, directory, label, config, listen, binary, sing=False, quic=False):
    path, log = directory / (label + ".json"), directory / (label + ".log")
    path.write_text(json.dumps(config))
    if sing:
        runner = helper_process([binary, "run", "-c", path, "--disable-color"], log)
    elif label == "mihomo":
        runner = helper_process([binary, "-d", directory, "-f", path], log)
    else:
        runner = process(binary, path, log)
    child = stack.enter_context(runner)
    if not quic:
        wait_port(listen, child)
        return
    deadline = time.monotonic() + 10
    marker = "udp server started" if sing else " started"
    while child.poll() is None and time.monotonic() < deadline:
        if marker in log.read_text(errors="replace"):
            return
        time.sleep(0.05)
    raise RuntimeError("QUIC listener not ready")


def exercise(args, name, mux, certs, target, tls, udp):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        directory = pathlib.Path(tmp)
        launch = functools.partial(launch_service, stack, directory)
        keys = json.loads(subprocess.check_output([args.rust, "keygen"], creationflags=CREATE_FLAGS))
        node, socks, relay = port(), port(), udp_port() if name in QUIC else port()
        uid = str(uuid.uuid4())
        server = {"listen": f"{HOST}:{node}", "users": [uid], "decryption": keys["decryption"],
                  "limits": {"allow_private_destinations": True}, "log_connections": True}
        if args.reality:
            path = directory / "reality.json"
            subprocess.run([args.rust, "init", "--config", path, "--host", HOST, "--reality", "--vision",
                            "--mldsa65", "--server-name", "example.com", "--target", f"{HOST}:{tls}"],
                           check=True, stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)
            server["reality"] = json.loads(path.read_bytes())["reality"]
            der = ssl.PEM_cert_to_DER_cert((certs / "test-ca-cert.pem").read_text())
            server["reality"]["target_ca_certificates"] = [base64.urlsafe_b64encode(der).decode().rstrip("=")]
            server["vision"] = True
            server["fingerprint"] = args.fingerprint
        try:
            launch("server", server, node, args.rust)
            if name in BRIDGED:
                bridge = port()
                inbound, adapter, outbound = bridged(name, relay, bridge, certs)
                launch("relay", inbound, relay, args.sing_box, True, name in QUIC)
                if not args.mihomo:
                    launch("adapter", adapter, bridge, args.sing_box, True)
            else:
                inbound, outbound = native(name, relay, certs)
                if name == "hy2" and args.hy2_keepalive:
                    outbound["streamSettings"]["finalmask"] = {"quicParams": {"keepAlivePeriod": 10}}
                launch("relay", inbound, relay, args.xray, quic=name in QUIC)
            if args.mihomo:
                config = mihomo_client(inbound["inbounds"][0], certs, socks, node, uid, keys["encryption"])
                launch("mihomo", config, socks, args.mihomo)
            else:
                cli = ["--config", directory / "server.json", "--host", HOST]
                if args.universal:
                    uri = subprocess.check_output([args.rust, "link", *cli], creationflags=CREATE_FLAGS)
                    vless = universal_outbound(uri.decode().strip(), mux, args.legacy)
                else:
                    # Exercise the embedded outbound before v2rayN assigns the chain's dialer.
                    uri = subprocess.check_output([args.rust, "v2rayn-link", *cli],
                                                  creationflags=CREATE_FLAGS).strip()
                    assert uri.startswith(b"v2rayn://outbound/")
                    payload = uri.split(b"/")[-1]
                    profile = json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
                    vless = profile["CustomOutboundObj"]
                    if not mux:
                        vless.pop("mux", None)
                        vless["settings"].pop("multiplex")
                vless["streamSettings"]["sockopt"] = {"dialerProxy": "relay"}
                client = {"log": {"loglevel": "info"}, "inbounds": [{"listen": HOST, "port": socks,
                          "protocol": "socks", "settings": {"udp": True}}], "outbounds": [vless, outbound]}
                launch("client", client, socks, args.xray)
            count = args.streams if mux else 8
            with hold_streams(socks, target, count, args.parallel) as streams:
                exchange(streams[0], count)
                if mux and (args.idle or args.stall):
                    for stream in streams[1:]:
                        stream.close()
                if mux and args.stall:
                    stalled_upload(socks, target, streams[0], directory / "server.log")
                if mux and args.idle:
                    time.sleep(args.idle)
                    exchange(streams[0], count + 1)
                    with socks_connect(socks, target) as fresh:
                        exchange(fresh, count + 2)
                # Count before UDP, which may use its own XUDP tunnel.
                expected = 1 if mux else count
                rust_log = (directory / "server.log").read_text(errors="replace")
                received = rust_log.count("request_ready_us=")
                assert received == expected, f"ENC observed {received}, expected {expected}"
                relay_log = (directory / "relay.log").read_text(errors="replace")
                marker = "outbound connection to " if name in BRIDGED else "accepted tcp:"
                seen = relay_log.count(f"{marker}{HOST}:{node}")
                assert seen == expected, f"relay observed {seen}, expected {expected}"
            tcp_case(socks, target, size=262144)
            tls_case(socks, tls)
            udp_case(socks, udp)
        except Exception:
            if args.verbose:
                for path in sorted(directory.glob("*.log")):
                    print(path.name, path.read_text(errors="replace")[-1200:])
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=pathlib.Path, default=XRAY)
    parser.add_argument("--rust", type=pathlib.Path, default=RUST)
    parser.add_argument("--sing-box", type=pathlib.Path)
    parser.add_argument("--mihomo", type=pathlib.Path, help="test Mihomo directly against sing-box relays, no Mux")
    parser.add_argument("--reality", action="store_true", help="test REALITY + Vision + ML-DSA-65")
    parser.add_argument("--fingerprint", choices=("chrome", "firefox", "safari"), default="chrome")
    parser.add_argument("--universal", action="store_true", help="import vless:// with client-side Mux settings")
    parser.add_argument("--stall", action="store_true", help="verify a blocked destination does not stall siblings")
    parser.add_argument("--protocol", choices=NATIVE + BRIDGED, action="append")
    parser.add_argument("--streams", type=int, default=128)
    parser.add_argument("--parallel", type=int, default=1, help="number of simultaneous client dials")
    parser.add_argument("--idle", type=int, default=0, help="idle seconds before testing old and new Mux streams")
    parser.add_argument("--hy2-keepalive", action="store_true", help="use 10 s QUIC keepalive on Xray HY2")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    args.legacy = args.universal and subprocess.check_output(
        [args.xray, "version"], creationflags=CREATE_FLAGS).startswith(b"Xray 26.11.9 ")
    names = args.protocol or NATIVE + (BRIDGED if args.sing_box else ())
    if args.mihomo:
        names = args.protocol or BRIDGED
        if set(names).difference(BRIDGED) or args.reality or args.idle or args.stall or args.universal:
            parser.error("Mihomo mode covers sing-box relays without Xray Multiplex or idle tests")
    if not args.sing_box and set(names).intersection(BRIDGED):
        parser.error("bridged protocols require --sing-box")
    if not 1 <= args.streams <= 128 or not 1 <= args.parallel <= 128 or args.idle < 0 or not __debug__:
        parser.error("use 1..128 streams/workers, nonnegative idle seconds and run Python without -O")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp, service(Echo) as target, service(TlsEcho) as tls, \
            service(UdpEcho, udp=True) as udp:
        certs = pathlib.Path(tmp)
        TlsEcho.context = create_tls_certificate(certs)
        for name in names:
            mode = "mihomo" if args.mihomo else "bridge" if name in BRIDGED else "native"
            for mux in ((False,) if args.mihomo else (False, True)):
                label = f"{name} {mode} mux={mux}"
                try:
                    exercise(args, name, mux, certs, target, tls, udp)
                    print("PASS", label, flush=True)
                except Exception as exc:
                    print("FAIL", label, type(exc).__name__, str(exc), flush=True)
                    failures += 1
    if failures:
        raise SystemExit(f"{failures} cases failed")


if __name__ == "__main__":
    main()
