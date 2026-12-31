"""Fetch a pinned official interoperability client and verify before extraction."""
import argparse
import hashlib
import io
import pathlib
import platform
import sys
import urllib.request
import zipfile

LEGACY = "v26.11.9"
LATEST = "v26.12.31"
ASSETS = {
    LEGACY: {
        "win32": ("Xray-windows-64.zip", "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d", "xray.exe"),
        "linux": ("Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "xray"),
        "win32-arm64": ("Xray-windows-arm64-v8a.zip", "9fdd48ff890e54ffdc37f92df9037c940fe4d4f914755b70cc644b97e9678a83", "xray.exe"),
        "linux-arm64": ("Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "xray"),
    },
    LATEST: {
        "win32": ("Xray-windows-64.zip", "541f954e95784443e84a0fe5fd09d636d139e155273b095cd810adc008bcd4b3", "xray.exe"),
        "linux": ("Xray-linux-64.zip", "0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd", "xray"),
        "win32-arm64": ("Xray-windows-arm64-v8a.zip", "79d7a4c270e22d763a8107d1e69b8d1ead834158650285d83c852f936ae5897d", "xray.exe"),
        "linux-arm64": ("Xray-linux-arm64-v8a.zip", "4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03", "xray"),
    },
}

def fetch(version):
    machine = platform.machine().lower()
    if sys.platform not in ("linux", "win32") or machine not in ("amd64", "x86_64", "arm64", "aarch64"):
        raise SystemExit(f"No pinned reference for {sys.platform} {machine}")
    suffix = "-arm64" if machine in ("arm64", "aarch64") else ""
    name, digest, executable = ASSETS[version][sys.platform + suffix]
    output = pathlib.Path(__file__).resolve().parents[2] / ".build" / "reference"
    if version != LEGACY:
        output /= version
    output.mkdir(parents=True, exist_ok=True)
    archive = output / name
    if archive.exists():
        data = archive.read_bytes()
    else:
        url = f"https://github.com/XTLS/Xray-core/releases/download/{version}/{name}"
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(100 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != digest:
        raise RuntimeError("Official reference archive SHA-256 mismatch")
    archive.write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        binary = z.read(executable)
    destination = output / executable
    destination.write_bytes(binary)
    if sys.platform == "linux":
        destination.chmod(0o755)
    print(f"Verified {version}: {destination}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=[*ASSETS, "all"], default=LEGACY)
    version = parser.parse_args().version
    for ref in ASSETS if version == "all" else [version]:
        fetch(ref)

if __name__ == "__main__":
    main()
