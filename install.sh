#!/usr/bin/env bash
# Compatibility bootstrap for the existing one-line command and 0.4.x menu.
set -euo pipefail
CORE_VERSION="0.5.0"
case "$(uname -m)" in
    x86_64) name=venc-linux-amd64 ;;
    aarch64|arm64) name=venc-linux-arm64 ;;
    *) echo '仅支持 Linux amd64 / arm64' >&2; exit 1 ;;
esac
[[ "$(uname -s)" == Linux && $EUID == 0 ]] || { echo '请在 Linux 上使用 root 运行' >&2; exit 1; }
dir=$(mktemp -d)
trap 'rm -f -- "$dir/venc" "$dir/sha256"; rmdir -- "$dir"' EXIT
url="https://github.com/x0fun1/vless-enc-script/releases/download/venc-v$CORE_VERSION/$name"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-all-errors "$url" -o "$dir/venc"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-all-errors "$url.sha256" -o "$dir/sha256"
expected=$(cat "$dir/sha256")
[[ "$expected" =~ ^[a-f0-9]{64}$ ]] && [[ "$(sha256sum "$dir/venc" | cut -d' ' -f1)" == "$expected" ]] || { echo 'SHA-256 校验失败' >&2; exit 1; }
chmod 700 "$dir/venc"
"$dir/venc" install "$@"
