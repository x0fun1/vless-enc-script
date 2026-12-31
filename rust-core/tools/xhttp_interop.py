"""Loopback Xray -> optional relay -> TLS/ECH/H2 test edge -> HTTP/1.1 -> Rust ENC."""
import argparse
import base64
import contextlib
import functools
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import urllib.parse

from chain_interop import (BRIDGED, HOST, NATIVE, QUIC, bridged, exchange, hold_streams,
                           launch_service, native, udp_port)
from fetch_reference import LATEST
from interop import (CREATE_FLAGS, Echo, TlsEcho, UdpEcho, create_tls_certificate, port,
                     service, tcp_case, tls_case, udp_case, wait_port)
from regression import RUST, XRAY

# The initial SETTINGS values *and order* vary by Xray v26.12.31 browser.
PROFILES = {"chrome": ("[1=65536 2=0 4=6291456 6=262144]", "Chrome/"),
            "firefox": ("[1=65536 2=0 4=131072 5=16384]", "Firefox/"),
            "safari": ("[2=0 3=100 4=2097152 9=1]", "Macintosh; ")}
CURRENT = XRAY.parent / LATEST / XRAY.name


def prepare_edge(directory, xray):
    lines = subprocess.check_output([xray, "tls", "ech", "--serverName", "public.example.com"],
                                    text=True, creationflags=CREATE_FLAGS).splitlines()
    config, private = lines[1], base64.b64decode(lines[3])
    length = int.from_bytes(private[:2], "big")
    (directory / "ech-key.bin").write_bytes(private[2:2 + length])
    (directory / "ech-config.bin").write_bytes(base64.b64decode(config)[2:])


def from_uri(uri):
    link = urllib.parse.urlsplit(uri)
    query = dict(urllib.parse.parse_qsl(link.query, strict_parsing=True))
    return {
        "protocol": "vless",
        "settings": {"address": link.hostname, "port": link.port, "id": link.username,
                     "encryption": query["encryption"]},
        "streamSettings": {
            "network": query["type"], "security": query["security"],
            "tlsSettings": {"serverName": query["sni"], "alpn": query["alpn"].split(","),
                            "fingerprint": query["fp"],
                            **({"echConfigList": query["ech"]} if "ech" in query else {})},
            "xhttpSettings": {"path": query["path"], "host": query["host"], "mode": query["mode"],
                              "extra": json.loads(query["extra"])},
        },
    }


def exercise(args, edge, fingerprint, chain, target, tls, udp):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        d = pathlib.Path(tmp)
        TlsEcho.context = create_tls_certificate(d)
        origin, public, socks, resolver = port(), port(), port(), port()
        server = d / "server.json"

        def core(cmd, *options):
            return subprocess.check_output([args.rust, cmd, "--config", server, *options],
                                           creationflags=CREATE_FLAGS).decode().strip()

        launch = functools.partial(launch_service, stack, d)
        ech = fingerprint != "safari"
        core("init", "--xhttp", "--port", str(origin), "--host", "example.com", "--fingerprint", fingerprint,
             *([] if ech else ["--no-ech"]))
        config = json.loads(server.read_bytes())
        config["limits"]["allow_private_destinations"] = True
        config["log_connections"] = True
        export = ("--host", HOST, "--server-name", "example.com", "--edge-port", str(public))
        standard = from_uri(core("link", *export))
        payload = core("v2rayn-link", *export).split("/")[-1]
        profile = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        assert standard == profile["CustomOutboundObj"] == json.loads(core("xray-outbound", *export))
        outbound = standard if chain == "direct" else profile["CustomOutboundObj"]
        stream = outbound["streamSettings"]
        assert stream["tlsSettings"].get("echConfigList") == ("https://1.1.1.1/dns-query" if ech else None)
        assert stream["xhttpSettings"]["extra"]["xmux"]["maxConnections"] == 1
        assert stream["xhttpSettings"]["extra"]["xmux"]["hKeepAlivePeriod"] == 15
        assert "multiplex" not in outbound["settings"] and "mux" not in outbound
        if args.rotate:
            stream["xhttpSettings"]["extra"]["xmux"]["hMaxRequestTimes"] = args.rotate
        # Exercise the real HTTPS record lookup without contacting a public DNS resolver.
        prepare_edge(d, args.xray)
        if ech:
            stream["tlsSettings"]["echConfigList"] = f"h2c://{HOST}:{resolver}/dns-query"
        stream["tlsSettings"].update(disableSystemRoot=True,
                                     certificates=[{"usage": "verify", "certificateFile": str(d / "test-ca-cert.pem")}])
        try:
            launch("server", config, origin, args.rust)
            log = stack.enter_context((d / "edge.log").open("wb"))
            command = [edge, str(public), str(origin), str(resolver)]
            if args.reorder:
                command.append("--reorder")
            fixture = stack.enter_context(subprocess.Popen(command, cwd=d,
                                                          stdout=log, stderr=log, creationflags=CREATE_FLAGS))
            stack.callback(fixture.terminate)
            wait_port(public, fixture)
            outbounds = [outbound]
            if chain != "direct":
                relay = udp_port() if chain in QUIC else port()
                if chain in BRIDGED:
                    bridge = port()
                    server_config, adapter, first_hop = bridged(chain, relay, bridge, d)
                    launch("relay", server_config, relay, args.sing_box, True, chain in QUIC)
                    launch("adapter", adapter, bridge, args.sing_box, True)
                else:
                    server_config, first_hop = native(chain, relay, d)
                    launch("relay", server_config, relay, args.xray, quic=chain in QUIC)
                outbounds.append(first_hop)
                stream["sockopt"] = {"dialerProxy": "relay"}
            client = {"log": {"loglevel": "info"}, "inbounds": [
                {"listen": HOST, "port": socks, "protocol": "socks", "settings": {"udp": True}}
            ], "outbounds": outbounds}
            launch("client", client, socks, args.xray)
            with hold_streams(socks, target, args.streams, args.parallel) as connections:
                for s in connections[1:]:
                    s.close()
                if args.idle:
                    time.sleep(args.idle)
                exchange(connections[0], len(connections))
                tcp_case(socks, target, size=2_100_000)
                tls_case(socks, tls)
                udp_case(socks, udp)
                exchange(connections[0], len(connections) + 1)
            output = (d / "edge.log").read_text(errors="replace")
            settings, agent = PROFILES[fingerprint]
            # Earlier clients can carry the same packet-up protocol but have
            # different HTTP/2 settings and use Chrome headers for every fp.
            if args.version == "26.11.9":
                settings, agent = "[2=0 4=4194304 5=1048576 6=10485760]", "Chrome/"
            elif args.version == "26.12.22":
                settings, agent = PROFILES["chrome"]
            requests = [line for line in output.splitlines() if "client=" in line]
            assert any("GET client=" in line for line in requests)
            assert any("POST client=" in line for line in requests)
            if args.reorder:
                assert "retry first POST" in output and "reordered large POST" in output, "no actual POST reorder"
            assert ("HTTPS query example.com" in output) == ech
            assert all(f"ech={str(ech).lower()} settings={settings} " in line and agent in line
                       for line in requests)
            remote = set(re.findall(r"client=(\S+)", output))
            if args.rotate:
                assert len(remote) > 1, "XMUX did not rotate, use a smaller --rotate"
            else:
                assert len(remote) == 1, f"unexpected XMUX connection count {len(remote)}"
            if chain != "direct":
                relay_log = (d / "relay.log").read_text(errors="replace")
                marker = "outbound connection to " if chain in BRIDGED else "accepted tcp:"
                assert relay_log.count(f"{marker}{HOST}:{public}") == len(remote)
            print(f"PASS {fingerprint} chain={chain} ECH={ech} H2 {settings} requests={len(requests)} "
                  f"connections={len(remote)}", flush=True)
        except Exception:
            for path in sorted(d.glob("*.log")):
                print(path.name, path.read_text(errors="replace")[-1800:])
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=pathlib.Path, default=RUST)
    parser.add_argument("--xray", type=pathlib.Path, default=CURRENT)
    parser.add_argument("--fingerprint", choices=PROFILES, action="append")
    parser.add_argument("--route", choices=("direct", *NATIVE, *BRIDGED), action="append")
    parser.add_argument("--sing-box", type=pathlib.Path, help="first-hop bridge for AnyTLS, Hysteria and TUIC")
    parser.add_argument("--rotate", type=int, default=0, help="shorten XMUX request lifetime for rotation tests")
    parser.add_argument("--reorder", action="store_true", help="retry and reorder real packet-up uploads at the edge")
    parser.add_argument("--streams", type=int, default=8)
    parser.add_argument("--parallel", type=int, default=1, help="number of simultaneous client dials")
    parser.add_argument("--idle", type=int, default=0)
    parser.add_argument("--edge", type=pathlib.Path, help="pre-built xhttp_edge.go test binary")
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.streams <= 128 or not 1 <= args.parallel <= 128 or min(args.idle, args.rotate) < 0:
        parser.error("use 1..128 streams/workers, nonnegative idle/rotation settings, and Python without -O")
    if not args.sing_box and set(args.route or ()).intersection(BRIDGED):
        parser.error("bridged protocols require --sing-box")
    version = subprocess.check_output([args.xray, "version"], creationflags=CREATE_FLAGS).decode().splitlines()[0]
    args.version = version.split()[1]
    print(version)
    with tempfile.TemporaryDirectory() as tmp, service(Echo) as target, service(TlsEcho) as tls, \
            service(UdpEcho, udp=True) as udp:
        edge = args.edge
        if edge is None:
            edge = pathlib.Path(tmp) / ("edge.exe" if os.name == "nt" else "edge")
            subprocess.run(["go", "build", "-o", edge, pathlib.Path(__file__).with_name("xhttp_edge.go")],
                           check=True, creationflags=CREATE_FLAGS)
        for fingerprint in args.fingerprint or PROFILES:
            for chain in args.route or ("direct", "ss"):
                exercise(args, edge.resolve(), fingerprint, chain, target, tls, udp)


if __name__ == "__main__":
    main()
