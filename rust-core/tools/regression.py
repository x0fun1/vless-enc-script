"""CLI, migration and real socket resource/authorization regressions."""
import base64
import contextlib
import concurrent.futures
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
import urllib.parse
from import_xray import convert
from interop import ROOT, CREATE_FLAGS, Echo, exact, port, process, service, socks_connect, wait_port

RUST = ROOT / "rust-core/target/release" / ("vless-rust.exe" if os.name == "nt" else "vless-rust")
XRAY = ROOT / ".build/reference" / ("xray.exe" if os.name == "nt" else "xray")

class Regression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = json.loads(subprocess.check_output([str(RUST), "keygen"], text=True, creationflags=CREATE_FLAGS))

    def config(self, node, **limits):
        return {"listen": f"127.0.0.1:{node}", "users": [str(uuid.uuid4())], "decryption": self.keys["decryption"], "limits": limits}

    def test_invalid_configuration_is_rejected(self):
        for change in ({"limits": {"max_connections": 0}}, {"limits": {"keepalive_idle_secs": 0}}, {"decryption": "none"}, {"reality": {}}, {"users": []}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "config.json"
                value = self.config(443)
                value.update(change)
                path.write_text(json.dumps(value))
                result = subprocess.run([str(RUST), "check", "--config", str(path)], capture_output=True, text=True, creationflags=CREATE_FLAGS)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(self.keys["decryption"], result.stderr)

    def test_vision_opt_in_and_toggle_preserve_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            link = subprocess.check_output([str(RUST), "init", "--config", str(path), "--host", "example.com", "--vision"], text=True, creationflags=CREATE_FLAGS).strip()
            created = json.loads(path.read_text())
            self.assertTrue(created["vision"])
            self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["flow"], ["xtls-rprx-vision"])
            credentials = (created["users"], created["decryption"])
            plain_link = subprocess.check_output([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--no-vision"], text=True, creationflags=CREATE_FLAGS).strip()
            plain = json.loads(path.read_text())
            self.assertFalse(plain["vision"])
            self.assertNotIn("flow", urllib.parse.parse_qs(urllib.parse.urlsplit(plain_link).query))
            self.assertEqual((plain["users"], plain["decryption"]), credentials)
            vision_link = subprocess.check_output([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--vision"], text=True, creationflags=CREATE_FLAGS).strip()
            self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(vision_link).query)["flow"], ["xtls-rprx-vision"])
            self.assertEqual((json.loads(path.read_text())["users"], json.loads(path.read_text())["decryption"]), credentials)

    def test_init_does_not_overwrite_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            path.write_text("original")
            result = subprocess.run([str(RUST), "init", "--config", str(path), "--host", "127.0.0.1"], capture_output=True, creationflags=CREATE_FLAGS)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_text(), "original")

    def test_concurrent_init_has_one_winner_and_a_complete_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "node with spaces.json"
            def initialize(index):
                return subprocess.run(
                    [str(RUST), "init", "--config", str(path), "--host", "example.com", "--port", str(18443 + index)],
                    capture_output=True, creationflags=CREATE_FLAGS,
                ).returncode
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as workers:
                statuses = list(workers.map(initialize, range(8)))
            self.assertEqual(statuses.count(0), 1)
            config = json.loads(path.read_text())
            self.assertIn(int(config["listen"].rsplit(":", 1)[1]), range(18443, 18451))
            subprocess.check_call([str(RUST), "check", "--config", str(path)], stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)

    def test_atomic_reconfiguration_preserves_credentials_for_concurrent_readers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "node with spaces.json"
            value = self.config(18443)
            path.write_text(json.dumps(value))
            failures = []
            stopped = threading.Event()
            reads = []
            def read_config():
                while not stopped.is_set():
                    try:
                        config = json.loads(path.read_text())
                        self.assertEqual(config["users"], value["users"])
                        self.assertEqual(config["decryption"], value["decryption"])
                        self.assertIn(int(config["listen"].rsplit(":", 1)[1]), range(18443, 18459))
                        reads.append(1)
                    except BaseException as error:
                        failures.append(error)
                        return
                    stopped.wait(0.001)
            reader = threading.Thread(target=read_config)
            reader.start()
            try:
                for index in range(16):
                    subprocess.check_call(
                        [str(RUST), "configure", "--config", str(path), "--host", "example.com", "--port", str(18443 + index),
                         "--vision" if index % 2 else "--no-vision"],
                        stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS,
                    )
            finally:
                stopped.set()
                reader.join(timeout=5)
            self.assertTrue(reads)
            self.assertFalse(failures, failures)
            self.assertFalse(list(path.parent.glob("*.tmp")))

    def test_link_reconstructs_existing_credentials(self):
        for appearance in ("native", "xorpub", "random"):
            with self.subTest(mode=appearance), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "config.json"
                keys = json.loads(subprocess.check_output([str(RUST), "keygen", "--mode", appearance], text=True, creationflags=CREATE_FLAGS))
                secret = keys["decryption"].split(".")[3]
                public = keys["encryption"].split(".")[3]
                self.assertEqual(len(base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))), 64)
                self.assertEqual(len(base64.urlsafe_b64decode(public + "=" * (-len(public) % 4))), 1184)
                value = self.config(18443)
                value["decryption"] = keys["decryption"]
                path.write_text(json.dumps(value))
                before = path.read_bytes()
                link = subprocess.check_output([str(RUST), "link", "--config", str(path), "--host", "2001:db8::1"], text=True, creationflags=CREATE_FLAGS).strip()
                self.assertIn(f"encryption={keys['encryption']}", link)
                self.assertIn("@[2001:db8::1]:18443?", link)
                self.assertEqual(before, path.read_bytes())

    @unittest.skipIf(os.name == "nt", "Unix configuration ownership and permissions")
    def test_configure_preserves_service_group_read_access(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            value = self.config(18443)
            path.write_text(json.dumps(value))
            # A supplementary group exercises replacement-file chown on CI
            # without requiring root; root may use any different numeric GID.
            alternate_gid = next((gid for gid in os.getgroups() if gid != path.stat().st_gid), None)
            if alternate_gid is None and os.geteuid() == 0:
                alternate_gid = 1 if path.stat().st_gid != 1 else 0
            if alternate_gid is not None:
                os.chown(path, -1, alternate_gid)
            for mode in (0o600, 0o640, 0o644, 0o666):
                with self.subTest(mode=oct(mode)):
                    path.chmod(mode)
                    before = path.stat()
                    subprocess.check_call(
                        [str(RUST), "configure", "--config", path.name, "--host", "example.com"],
                        cwd=directory, stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS,
                    )
                    after = path.stat()
                    self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))
                    self.assertEqual(after.st_mode & 0o777, mode & 0o640)
                    self.assertEqual(json.loads(path.read_text())["decryption"], value["decryption"])

    def test_init_accepts_requested_uuid_and_link_roundtrips(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            uid = str(uuid.uuid4())
            created = subprocess.check_output([str(RUST), "init", "--config", str(path), "--host", "example.com", "--uuid", uid], text=True, creationflags=CREATE_FLAGS).strip()
            rebuilt = subprocess.check_output([str(RUST), "link", "--config", str(path), "--host", "example.com"], text=True, creationflags=CREATE_FLAGS).strip()
            self.assertEqual(created, rebuilt)
            self.assertTrue(created.startswith(f"vless://{uid}@"))
            self.assertEqual(json.loads(path.read_bytes())["limits"]["max_mux_streams"], 128)

    def test_xray_outbound_preserves_credentials_and_mux_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"

            def run(command, host, *extra):
                return subprocess.check_output([RUST, command, "--config", path, "--host", host, *extra],
                                               creationflags=CREATE_FLAGS)

            def check_v2rayn(host, expected):
                uri = run("v2rayn-link", host).decode("ascii").strip()
                self.assertRegex(uri, r"^v2rayn://outbound/[A-Za-z0-9_-]+$")
                payload = uri.split("/")[-1]
                profile = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                self.assertEqual(profile, {
                    "ConfigVersion": 4, "ConfigType": 13, "CoreType": 2,
                    "Remarks": f"VLESS-ENC Mux · {expected['settings']['port']}",
                    "CustomOutboundObj": expected,
                })

            for options in ([], ["--reality", "--vision", "--mldsa65"]):
                path.unlink(missing_ok=True)
                link = run("init", "example.com", *options)
                parsed = urllib.parse.urlsplit(link.decode().strip())
                query = urllib.parse.parse_qs(parsed.query)
                original = path.read_bytes()
                outbound = json.loads(run("xray-outbound", "example.com"))
                self.assertEqual(set(outbound), {"settings", "streamSettings", "mux", "protocol"})
                self.assertEqual(outbound["protocol"], "vless")
                self.assertEqual(outbound["mux"], {"enabled": True, "concurrency": 128})
                settings = {"address": parsed.hostname, "port": parsed.port, "id": parsed.username,
                            "encryption": query["encryption"][0], "multiplex": {"maxInnerConns": 128}}
                stream = {"network": "tcp", "security": query["security"][0]}
                if options:
                    settings["flow"] = query["flow"][0]
                    stream["realitySettings"] = {
                        "serverName": query["sni"][0], "fingerprint": query["fp"][0],
                        "publicKey": query["pbk"][0], "shortId": query["sid"][0],
                        "spiderX": query["spx"][0], "mldsa65Verify": query["pqv"][0]}
                self.assertEqual(outbound["settings"], settings)
                self.assertEqual(outbound["streamSettings"], stream)
                check_v2rayn("example.com", outbound)
                for host in ("::1", "[::1]"):
                    ipv6 = json.loads(run("xray-outbound", host))
                    self.assertEqual(ipv6["settings"]["address"], "::1")
                    check_v2rayn(host, ipv6)
                self.assertEqual(run("link", "example.com"), link)
                self.assertEqual(path.read_bytes(), original)
                for limit in (64, 256):
                    value = json.loads(original)
                    value["limits"]["max_mux_streams"] = limit
                    path.write_text(json.dumps(value))
                    result = json.loads(run("xray-outbound", "example.com"))
                    self.assertEqual(result["settings"]["multiplex"]["maxInnerConns"], min(limit, 128))
                    self.assertEqual("mux" in result, limit >= 128)
                    check_v2rayn("example.com", result)

    def test_mux_default_migration_preserves_links_and_custom_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            def run(command, *args):
                return subprocess.check_output([RUST, command, "--config", path, *args],
                                               creationflags=CREATE_FLAGS)

            host = ("--host", "example.com")
            link = run("init", *host, "--reality", "--vision", "--mldsa65")
            original = json.loads(path.read_bytes())
            for previous in [None, {}, {"max_mux_streams": 32, "max_connections": 512},
                             {"max_mux_streams": 64}, {"max_mux_streams": 128}, {"max_mux_streams": 256}]:
                with self.subTest(previous=previous):
                    value = original.copy()
                    if previous is None:
                        del value["limits"]
                    else:
                        value["limits"] = previous.copy()
                    before = json.dumps(value).encode()
                    path.write_bytes(before)
                    run("check")
                    self.assertEqual(run("link", *host), link)
                    self.assertEqual(path.read_bytes(), before)
                    run("migrate-mux")
                    if (previous or {}).get("max_mux_streams", 32) == 32:
                        value.setdefault("limits", {})["max_mux_streams"] = 128
                    else:
                        self.assertEqual(path.read_bytes(), before)
                    self.assertEqual(json.loads(path.read_bytes()), value)
                    self.assertEqual(run("link", *host), link)
                    after = path.read_bytes()
                    run("migrate-mux")
                    self.assertEqual(path.read_bytes(), after)
            original["limits"]["max_mux_streams"] = 0
            invalid = json.dumps(original).encode()
            path.write_bytes(invalid)
            result = subprocess.run([RUST, "migrate-mux", "--config", path], capture_output=True,
                                    creationflags=CREATE_FLAGS)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_bytes(), invalid)

    def test_reality_link_roundtrips_and_reconfiguration_preserves_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            created = subprocess.check_output([str(RUST), "init", "--config", str(path), "--host", "2001:db8::1", "--port", "18443", "--reality", "--server-name", "example.com", "--target", "origin.example.net:8443"], text=True, creationflags=CREATE_FLAGS).strip()
            config = json.loads(path.read_text())
            self.assertEqual(config["reality"]["target"], "origin.example.net:8443")
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(created).query)
            self.assertEqual(query["security"], ["reality"])
            self.assertEqual(query["sni"], ["example.com"])
            self.assertEqual(query["sid"], [config["reality"]["short_id"]])
            self.assertEqual(query["spx"], [config["reality"]["spider_x"]])
            self.assertTrue(config["reality"]["spider_x"].startswith("/"))
            self.assertNotIn("pqv", query)
            rebuilt = subprocess.check_output([str(RUST), "link", "--config", str(path), "--host", "2001:db8::1"], text=True, creationflags=CREATE_FLAGS).strip()
            self.assertEqual(created, rebuilt)
            subprocess.check_call([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--port", "18444"], stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)
            updated = json.loads(path.read_text())
            self.assertEqual(updated["reality"], config["reality"])
            self.assertEqual(updated["decryption"], config["decryption"])

    def test_reality_unauthenticated_bytes_are_relayed_to_target(self):
        with service(Echo) as target, tempfile.TemporaryDirectory() as directory:
            d = pathlib.Path(directory)
            node = port()
            subprocess.check_call([str(RUST), "init", "--config", str(d / "server.json"), "--host", "127.0.0.1", "--listen-host", "127.0.0.1", "--port", str(node), "--reality", "--server-name", "example.com", "--target", f"127.0.0.1:{target}"], stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)
            config = json.loads((d / "server.json").read_text())
            config["limits"]["allow_private_destinations"] = True
            (d / "server.json").write_text(json.dumps(config))
            with process(RUST, d / "server.json", d / "server.log") as server:
                wait_port(node, server)
                for payload in (b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\x16\x03\x03\x00\x05\x01\x00\x00\x01\x00"):
                    with socket.create_connection(("127.0.0.1", node), timeout=5) as s:
                        s.settimeout(5)
                        s.sendall(payload[:3])
                        s.sendall(payload[3:])
                        self.assertEqual(exact(s, len(payload)), payload)
                        s.sendall(b"follow-up")
                        self.assertEqual(exact(s, 9), b"follow-up")

    def test_reality_fallback_cannot_connect_to_private_target_by_default(self):
        with socket.socket() as target, tempfile.TemporaryDirectory() as directory:
            target.bind(("127.0.0.1", 0))
            target.listen()
            target.settimeout(0.3)
            d = pathlib.Path(directory)
            node = port()
            subprocess.check_call(
                [str(RUST), "init", "--config", str(d / "server.json"),
                 "--host", "127.0.0.1", "--listen-host", "127.0.0.1",
                 "--port", str(node), "--reality", "--server-name", "example.com",
                 "--target", f"127.0.0.1:{target.getsockname()[1]}"],
                stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS,
            )
            with process(RUST, d / "server.json", d / "server.log") as server:
                wait_port(node, server)
                with socket.create_connection(("127.0.0.1", node), timeout=3) as client:
                    client.settimeout(3)
                    client.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                    with contextlib.suppress(ConnectionResetError):
                        self.assertEqual(client.recv(1), b"")
                with self.assertRaises(socket.timeout):
                    target.accept()
            self.assertIn("REALITY target resolved to a private or special-use address",
                          (d / "server.log").read_text())

    def test_oversized_configuration_and_import_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            d = pathlib.Path(directory)
            source = d / "oversized.json"
            source.write_bytes(b" " * (1024 * 1024 + 1))
            for args in (["check", "--config", str(source)],
                         ["import-xray", "--input", str(source), "--output", str(d / "rust.json")]):
                with self.subTest(command=args[0]):
                    result = subprocess.run([str(RUST), *args], capture_output=True, text=True,
                                            creationflags=CREATE_FLAGS)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("configuration exceeds 1 MiB", result.stderr)
            self.assertFalse((d / "rust.json").exists())

    def test_reality_mldsa65_is_opt_in_and_reconfiguration_preserves_reality_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            link = subprocess.check_output([str(RUST), "init", "--config", str(path), "--host", "example.com", "--reality", "--server-name", "example.com"], text=True, creationflags=CREATE_FLAGS).strip()
            original = json.loads(path.read_text())
            original_reality = original["reality"]
            self.assertNotIn("pqv", urllib.parse.parse_qs(urllib.parse.urlsplit(link).query))
            link = subprocess.check_output([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--mldsa65"], text=True, creationflags=CREATE_FLAGS).strip()
            enabled = json.loads(path.read_text())
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
            self.assertEqual(len(query["pqv"][0]), 2603)  # 1952 bytes as unpadded base64url.
            self.assertEqual(enabled["reality"]["private_key"], original_reality["private_key"])
            self.assertEqual(enabled["reality"]["short_id"], original_reality["short_id"])
            self.assertIn("mldsa65_seed", enabled["reality"])
            subprocess.check_call([str(RUST), "check", "--config", str(path)], stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)
            link = subprocess.check_output([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--no-mldsa65"], text=True, creationflags=CREATE_FLAGS).strip()
            disabled = json.loads(path.read_text())
            self.assertNotIn("mldsa65_seed", disabled["reality"])
            self.assertNotIn("pqv", urllib.parse.parse_qs(urllib.parse.urlsplit(link).query))
            self.assertEqual(disabled["reality"]["private_key"], original_reality["private_key"])

    def test_reality_vision_uses_mlkem_authentication_by_default_and_explicitly(self):
        spider_paths = []
        for auth_options in ([], ["--auth", "mlkem768"]):
            with self.subTest(auth_options=auth_options), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "config.json"
                link = subprocess.check_output(
                    [str(RUST), "init", "--config", str(path), "--host", "example.com", "--reality", "--vision", *auth_options],
                    text=True,
                    creationflags=CREATE_FLAGS,
                ).strip()
                config = json.loads(path.read_text())
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
                spider_paths.append(config["reality"]["spider_x"])
                self.assertTrue(config["vision"])
                self.assertEqual(config["reality"]["server_name"], "www.nvidia.com")
                self.assertEqual(config["reality"]["target"], "www.nvidia.com:443")
                self.assertFalse(config["reality"].get("mldsa65_seed"))
                self.assertEqual(query["flow"], ["xtls-rprx-vision"])
                self.assertEqual(query["sni"], ["www.nvidia.com"])
                self.assertNotIn("pqv", query)
                encoded_secret = config["decryption"].split(".")[3]
                decoded_secret = base64.urlsafe_b64decode(encoded_secret + "=" * (-len(encoded_secret) % 4))
                self.assertEqual(len(decoded_secret), 64)
                subprocess.check_call([str(RUST), "check", "--config", str(path)], stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS)
        self.assertEqual(len(set(spider_paths)), 2)

    def test_configure_preserves_keys_until_explicit_rekey(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "config.json"
            keys = json.loads(subprocess.check_output([str(RUST), "keygen", "--auth", "mlkem768", "--mode", "xorpub"], text=True, creationflags=CREATE_FLAGS))
            value = self.config(443)
            value["decryption"] = keys["decryption"]
            path.write_text(json.dumps(value))
            result = subprocess.run([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--mode", "random"], capture_output=True, text=True, creationflags=CREATE_FLAGS)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(json.loads(path.read_text())["decryption"], keys["decryption"])
            link = subprocess.check_output([str(RUST), "configure", "--config", str(path), "--host", "example.com", "--listen-host", "127.0.0.1", "--port", "18443", "--uuid", str(uuid.uuid4()), "--auth", "mlkem768", "--mode", "random", "--rekey"], text=True, creationflags=CREATE_FLAGS)
            updated = json.loads(path.read_text())
            self.assertEqual(updated["listen"], "127.0.0.1:18443")
            self.assertNotEqual(updated["decryption"], keys["decryption"])
            self.assertIn("mlkem768x25519plus.random.0rtt.", link)

    def test_x25519_authentication_options_are_rejected_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "node.json"
            path.write_text(json.dumps(self.config(18443)))
            before = path.read_bytes()
            for args in (
                ["keygen"],
                ["init", "--config", str(path), "--host", "example.com"],
                ["configure", "--config", str(path), "--host", "example.com", "--rekey"],
            ):
                with self.subTest(command=args[0]):
                    result = subprocess.run([str(RUST), *args, "--auth", "x25519"], capture_output=True, text=True, creationflags=CREATE_FLAGS)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("only ML-KEM-768 authentication", result.stderr)
                    self.assertEqual(path.read_bytes(), before)

    def test_legacy_x25519_nodes_require_explicit_rekey_to_mlkem(self):
        for appearance in ("native", "xorpub", "random"):
            with self.subTest(mode=appearance), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "node.json"
                subprocess.check_call(
                    [str(RUST), "init", "--config", str(path), "--host", "example.com", "--mode", appearance, "--reality", "--vision", "--mldsa65"],
                    stdout=subprocess.DEVNULL, creationflags=CREATE_FLAGS,
                )
                original = json.loads(path.read_text())
                legacy_key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
                original["decryption"] = f"mlkem768x25519plus.{appearance}.600s.{legacy_key}"
                path.write_text(json.dumps(original))
                before = path.read_bytes()
                for args in (
                    ["check"], ["run"], ["link", "--host", "example.com"],
                    ["configure", "--host", "example.com", "--auth", "mlkem768"],
                ):
                    result = subprocess.run([str(RUST), *args, "--config", str(path)], capture_output=True, text=True, creationflags=CREATE_FLAGS, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("X25519-only authentication is no longer supported", result.stderr)
                    self.assertNotIn(legacy_key, result.stderr)
                    self.assertEqual(path.read_bytes(), before)
                invalid = subprocess.run(
                    [str(RUST), "configure", "--config", str(path), "--host", "example.com", "--rekey", "--port", "0"],
                    capture_output=True, text=True, creationflags=CREATE_FLAGS,
                )
                self.assertNotEqual(invalid.returncode, 0)
                self.assertEqual(path.read_bytes(), before)
                link = subprocess.check_output(
                    [str(RUST), "configure", "--config", str(path), "--host", "example.com", "--rekey"],
                    text=True, creationflags=CREATE_FLAGS,
                ).strip()
                updated = json.loads(path.read_text())
                new_key = updated.pop("decryption")
                self.assertEqual(updated, {k: v for k, v in original.items() if k != "decryption"})
                self.assertTrue(new_key.startswith(f"mlkem768x25519plus.{appearance}.600s."))
                secret = new_key.split(".")[3]
                self.assertEqual(len(base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))), 64)
                rebuilt = subprocess.check_output([str(RUST), "link", "--config", str(path), "--host", "example.com"], text=True, creationflags=CREATE_FLAGS).strip()
                self.assertEqual(link, rebuilt)

    def test_mixed_authentication_relays_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "node.json"
            mlkem_key = self.keys["decryption"].split(".")[3]
            legacy_key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
            for relay_keys in ((legacy_key, mlkem_key), (mlkem_key, legacy_key)):
                with self.subTest(legacy_first=relay_keys[0] == legacy_key):
                    config = self.config(18443)
                    config["decryption"] = "mlkem768x25519plus.native.600s." + ".".join(relay_keys)
                    path.write_text(json.dumps(config))
                    result = subprocess.run([str(RUST), "check", "--config", str(path)], capture_output=True, text=True, creationflags=CREATE_FLAGS)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("X25519-only authentication is no longer supported", result.stderr)

    def test_migration_preserves_credentials_and_rejects_extensions(self):
        uid = str(uuid.uuid4())
        value = {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "::", "port": 443, "protocol": "vless", "settings": {"users": [{"id": uid}], "decryption": self.keys["decryption"]}, "streamSettings": {"method": "raw", "security": "none"}}], "outbounds": [{"protocol": "freedom", "settings": {}, "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4v6"}}}]}
        migrated = convert(value)
        self.assertEqual(migrated["users"], [uid])
        self.assertEqual(migrated["decryption"], self.keys["decryption"])
        self.assertEqual(migrated["listen"], "[::]:443")
        vision_value = json.loads(json.dumps(value))
        vision_value["inbounds"][0]["settings"]["users"][0]["flow"] = "xtls-rprx-vision"
        migrated_vision = convert(vision_value)
        self.assertTrue(migrated_vision["vision"])
        for mutation in ("reality", "unsupported-flow", "routing", "x25519"):
            altered = json.loads(json.dumps(value))
            if mutation == "reality":
                altered["inbounds"][0]["streamSettings"]["security"] = "reality"
            elif mutation == "unsupported-flow":
                altered["inbounds"][0]["settings"]["users"][0]["flow"] = "unsupported-flow"
            elif mutation == "x25519":
                key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
                altered["inbounds"][0]["settings"]["decryption"] = f"mlkem768x25519plus.native.600s.{key}"
            else:
                altered["routing"] = {"rules": []}
            with self.assertRaises(ValueError):
                convert(altered)
            with tempfile.TemporaryDirectory() as directory:
                source = pathlib.Path(directory) / "xray.json"
                target = pathlib.Path(directory) / "rust.json"
                source.write_text(json.dumps(altered))
                result = subprocess.run([str(RUST), "import-xray", "--input", str(source), "--output", str(target)], capture_output=True, text=True, creationflags=CREATE_FLAGS)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(target.exists())

    def test_handshake_timeout_and_connection_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            d = pathlib.Path(directory)
            node = port()
            config = self.config(node, max_connections=2, max_handshakes=1, handshake_timeout_secs=1)
            (d / "server.json").write_text(json.dumps(config))
            with process(RUST, d / "server.json", d / "server.log") as server:
                wait_port(node, server)
                time.sleep(0.1)
                sockets = [socket.create_connection(("127.0.0.1", node), timeout=3) for _ in range(3)]
                try:
                    for s in sockets:
                        s.settimeout(3)
                    self.assertEqual(sockets[2].recv(1), b"")
                    self.assertEqual(sockets[0].recv(1), b"")
                    self.assertEqual(sockets[1].recv(1), b"")
                finally:
                    for s in sockets:
                        s.close()
            self.assertIn("handshake timeout", (d / "server.log").read_text())

    def test_ss_to_vless_new_streams_while_first_is_active(self):
        # Hold streams open. Sequential downloads alone never exercise the Mux limit.
        host = "127.0.0.1"
        for mux, limit, logging in [(False, 32, True), (True, 32, True), (True, None, True),
                                    (False, 32, False)]:
            with self.subTest(mux=mux, limit=limit, logging=logging), service(Echo) as target, \
                    tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                d = pathlib.Path(directory)
                node, ss, socks = port(), port(), port()
                config = self.config(node, allow_private_destinations=True)
                if limit is not None:
                    config["limits"]["max_mux_streams"] = limit
                config["log_connections"] = logging
                auth = {"method": "aes-128-gcm", "password": uuid.uuid4().hex}
                relay = {
                    "log": {"loglevel": "info"},
                    "inbounds": [{"listen": host, "port": ss, "protocol": "shadowsocks", "settings": auth}],
                    "outbounds": [{"protocol": "freedom", "settings": {
                        "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
                }
                client = {
                    "inbounds": [{"listen": host, "port": socks, "protocol": "socks"}],
                    "outbounds": [{
                        "protocol": "vless",
                        "settings": {"address": host, "port": node, "id": config["users"][0],
                                     "encryption": self.keys["encryption"]},
                        "streamSettings": {"sockopt": {"dialerProxy": "relay"}},
                        # Keep the 129th request on the same Mux to test the server boundary.
                        "mux": {"enabled": mux, "concurrency": 256 if mux else -1},
                    }, {"tag": "relay", "protocol": "shadowsocks",
                        "settings": {"address": host, "port": ss, **auth}}],
                }
                for name, binary, value, listen in [("server", RUST, config, node),
                                                    ("relay", XRAY, relay, ss),
                                                    ("client", XRAY, client, socks)]:
                    path = d / (name + ".json")
                    path.write_text(json.dumps(value))
                    proc = stack.enter_context(process(binary, path, d / (name + ".log")))
                    wait_port(listen, proc)

                count = (limit or 128) if mux else 40
                live = []
                for i in range(count):
                    stream = stack.enter_context(socks_connect(socks, target, domain=i == 0))
                    live.append(stream)
                    data = i.to_bytes(4, "big") * 128
                    stream.sendall(data)
                    self.assertEqual(exact(stream, len(data)), data)
                if mux:
                    with socks_connect(socks, target) as extra:
                        extra.settimeout(3)
                        extra.sendall(b"over limit")
                        with contextlib.suppress(ConnectionResetError):
                            self.assertEqual(extra.recv(1), b"")
                live[0].sendall(b"still active")
                self.assertEqual(exact(live[0], 12), b"still active")
                log = (d / "server.log").read_text(encoding="utf-8")
                self.assertEqual(log.count("request_ready_us="), (1 if mux else count) if logging else 0)
                for field in ("dns_ms=", "tcp_dials=", "connect_ms=", "connected=true", "first_downlink_ms="):
                    self.assertEqual(log.count(field), count if logging else 0, field)
                self.assertEqual(log.count("event=mux_rejected reason=max_mux_streams"), int(mux))
                relay_log = (d / "relay.log").read_text(errors="replace")
                self.assertEqual(relay_log.count(f"accepted tcp:{host}:{node}"), 1 if mux else count)

    def exercise_xray_ticket(self, count, *, rotate=False, **limits):
        with service(Echo) as target, tempfile.TemporaryDirectory() as directory:
            d = pathlib.Path(directory)
            node, socks = port(), port()
            config = self.config(node, allow_private_destinations=True, **limits)
            config["log_connections"] = True
            client = {
                "inbounds": [{"listen": "127.0.0.1", "port": socks, "protocol": "socks"}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"address": "127.0.0.1", "port": node,
                                 "id": config["users"][0], "encryption": self.keys["encryption"]},
                    "mux": {"enabled": False, "concurrency": -1, "xudpConcurrency": -1},
                }],
            }
            (d / "server.json").write_text(json.dumps(config))
            (d / "client.json").write_text(json.dumps(client))
            def exchange(stream, data):
                stream.sendall(data)
                self.assertEqual(exact(stream, len(data)), data)
            with process(RUST, d / "server.json", d / "server.log") as server:
                wait_port(node, server)
                with process(XRAY, d / "client.json", d / "client.log") as reference:
                    wait_port(socks, reference)
                    with socks_connect(socks, target) as live:
                        exchange(live, b"before")
                        for number in range(1, count + 1):
                            if rotate and number == 2:
                                # With 16 replay slots the announced lifetime is 2s.
                                time.sleep(2.2)
                            with socks_connect(socks, target) as resumed:
                                exchange(resumed, number.to_bytes(4, "big"))
                            if number % 128 == 0:
                                exchange(live, b"still active")
                        exchange(live, b"after")
            log = (d / "server.log").read_text(encoding="utf-8")
            self.assertNotIn("event=0rtt_retry", log)
            return log

    def test_xray_rotates_ticket_without_interrupting_the_live_stream(self):
        log = self.exercise_xray_ticket(2, rotate=True, max_resumes_per_session=16)
        self.assertEqual(log.count("handshake=1rtt"), 2)
        self.assertEqual(log.count("handshake=0rtt"), 1)

    def test_xray_default_ticket_burst_crosses_1024_without_retry(self):
        log = self.exercise_xray_ticket(1030)
        self.assertEqual(log.count("handshake=1rtt"), 1)
        self.assertEqual(log.count("handshake=0rtt"), 1030)

    def denial(self, wrong_user):
        with service(Echo) as target, tempfile.TemporaryDirectory() as directory:
            d = pathlib.Path(directory)
            node, socks = port(), port()
            config = self.config(node, allow_private_destinations=wrong_user)
            (d / "server.json").write_text(json.dumps(config))
            uid = str(uuid.uuid4()) if wrong_user else config["users"][0]
            client = {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": socks, "protocol": "socks"}], "outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": node, "id": uid, "encryption": self.keys["encryption"]}, "streamSettings": {"method": "raw", "security": "none"}}]}
            (d / "client.json").write_text(json.dumps(client))
            with process(RUST, d / "server.json", d / "server.log") as server:
                wait_port(node, server)
                with process(XRAY, d / "client.json", d / "client.log") as reference:
                    wait_port(socks, reference)
                    with socks_connect(socks, target) as s:
                        s.settimeout(5)
                        s.sendall(b"forbidden")
                        with contextlib.suppress(ConnectionResetError):
                            self.assertEqual(s.recv(9), b"")
            self.assertIn("invalid VLESS user" if wrong_user else "private destination blocked", (d / "server.log").read_text())

    def test_unknown_user_is_denied(self):
        self.denial(True)

    def test_private_destination_is_denied_by_default(self):
        self.denial(False)

if __name__ == "__main__":
    unittest.main(verbosity=2)
