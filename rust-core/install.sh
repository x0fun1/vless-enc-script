#!/usr/bin/env bash
# Install the core/manager/template without creating nodes. Existing nodes stay.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG='' BINARY='' SNAPSHOT='' COMMITTED=false
RETENTION_TOUCHED=false TIMER_WAS_ENABLED=false TIMER_WAS_ACTIVE=false
CORE=/usr/local/bin/vless-rust
IPV4_HELPER=/usr/local/bin/prefer-ipv4
TCP_HELPER=/usr/local/bin/venc-tcp
TCP_UNIT=/etc/systemd/system/venc-tcp.service
TCP_TIMER=/etc/systemd/system/venc-tcp.timer
TCP_TIMER_NEW=false
CONF=/usr/local/etc/vless-rust/config.json
MANAGER=/usr/local/bin/venc
UNIT=/etc/systemd/system/vless-rust.service
TEMPLATE=/etc/systemd/system/vless-rust@.service
JOURNAL_CONF=/etc/systemd/journald@vless-rust.conf
RETENTION_SERVICE=/etc/systemd/system/vless-rust-journal-retention.service
RETENTION_TIMER=/etc/systemd/system/vless-rust-journal-retention.timer
ACTIVE=()
STAGED=()
usage() { printf 'Usage: sudo bash rust-core/install.sh [--binary FILE] [--config FILE]\nNo node is created by default. --config explicitly imports a legacy single node.\n'; }
while (($#)); do
    case "$1" in
        --config|--binary)
            (($# >= 2)) && [[ -n "$2" ]] || { usage >&2; exit 2; }
            if [[ "$1" == --config ]]; then CONFIG=$2; else BINARY=$2; fi
            shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[[ "$(uname -s)" == Linux ]] || { printf 'Linux with systemd is required.\n' >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || { printf 'Run with sudo or root.\n' >&2; exit 1; }
command -v systemctl >/dev/null
command -v journalctl >/dev/null || { printf 'journalctl is required for managed node log retention.\n' >&2; exit 1; }
systemd_version=$(systemctl --version | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')
[[ "$systemd_version" =~ ^[0-9]+$ ]] && ((systemd_version >= 245)) || { printf 'systemd 245 or newer is required for isolated node logs.\n' >&2; exit 1; }
for path in /usr/local/bin /usr/local/etc /usr/local/etc/vless-rust /usr/local/etc/vless-rust/nodes /etc/systemd /etc/systemd/system; do
    [[ ! -L "$path" && ( ! -e "$path" || -d "$path" ) ]] || { printf 'Invalid install directory: %s\n' "$path" >&2; exit 1; }
done
for path in "$CORE" "$IPV4_HELPER" "$TCP_HELPER" "$TCP_UNIT" "$TCP_TIMER" "$CONF" "$UNIT" "$TEMPLATE" "$MANAGER" "$JOURNAL_CONF" "$RETENTION_SERVICE" "$RETENTION_TIMER"; do
    [[ ! -L "$path" && ( ! -e "$path" || -f "$path" ) ]] || { printf 'Invalid install target: %s\n' "$path" >&2; exit 1; }
done
if [[ -f "$TCP_HELPER" ]] && ! grep -Fqx '# Managed by the vless-rust installer.' "$TCP_HELPER"; then
    printf 'Refusing to replace unmanaged file: %s\n' "$TCP_HELPER" >&2; exit 1
fi
for path in "$TCP_UNIT" "$TCP_TIMER" "$JOURNAL_CONF" "$RETENTION_SERVICE" "$RETENTION_TIMER"; do
    if [[ -f "$path" ]] && ! grep -Fq '# Managed by the vless-rust installer.' "$path"; then
        printf 'Refusing to replace an unmanaged file: %s\n' "$path" >&2
        exit 1
    fi
done
if [[ -z "$BINARY" ]]; then
    command -v cargo >/dev/null || { printf 'Rust/Cargo are required for local builds.\n' >&2; exit 1; }
    cargo build --manifest-path "$ROOT/Cargo.toml" --locked --release
    BINARY="$ROOT/target/release/vless-rust"
fi
[[ -x "$BINARY" ]] && core_version=$("$BINARY" version) && [[ "$core_version" == 'vless-rust 0.4.1 reference Xray-core v26.12.31' ]] || { printf 'Expected vless-rust 0.4.1, reference Xray-core v26.12.31.\n' >&2; exit 1; }
if ! getent group vless-rust >/dev/null; then groupadd --system vless-rust; fi
if ! id vless-rust >/dev/null 2>&1; then useradd --system --gid vless-rust --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin vless-rust; fi
install -d -m 0750 -o root -g vless-rust /usr/local/etc/vless-rust /usr/local/etc/vless-rust/nodes
# Lock before inspecting configurations/service state or taking snapshots.
exec 9>/usr/local/etc/vless-rust/.manager.lock
flock -n 9 || { printf 'Another installer/venc session is running.\n' >&2; exit 1; }
if [[ -n "$CONFIG" ]]; then
    [[ -f "$CONFIG" ]] || { printf 'Configuration not found.\n' >&2; exit 1; }
    "$BINARY" check --config "$CONFIG"
    # Even explicit imports must not silently replace a previous node.
    [[ ! -f "$CONF" ]] || cmp -s "$CONFIG" "$CONF" || { printf 'Existing legacy node differs; create a separate node using venc.\n' >&2; exit 1; }
fi
NODE_CONFIGS=()
for config in "$CONF" /usr/local/etc/vless-rust/nodes/node-*/config.json; do
    [[ -f "$config" ]] || continue
    if [[ -L "$config" || -L "${config%/*}" ]]; then
        printf 'Refusing to migrate a symlinked node: %s\n' "$config" >&2
        exit 1
    fi
    if ! "$BINARY" check --config "$config"; then
        printf 'Existing node is incompatible with the new core: %s\n' "$config" >&2
        printf 'For retired X25519 authentication, convert with the installed core before updating:\n' >&2
        printf '  %q configure --config %q --host YOUR_SERVER_IP --auth mlkem768 --rekey\n' "$CORE" "$config" >&2
        printf 'Save the new link for clients, restart that node, then retry the update.\n' >&2
        exit 1
    fi
    # The legacy path is already included in PATHS, even on fresh imports.
    if [[ "$config" != "$CONF" ]]; then NODE_CONFIGS+=("$config"); fi
done
for unit in venc-tcp.service venc-tcp.timer vless-rust.service vless-rust@.service vless-rust-journal-retention.service vless-rust-journal-retention.timer; do
    path=/etc/systemd/system/$unit
    if [[ ! -f "$path" ]]; then
        for vendor in "/usr/lib/systemd/system/$unit" "/lib/systemd/system/$unit" "/etc/systemd/system/$unit.d"; do
            [[ ! -e "$vendor" && ! -L "$vendor" ]] || { printf 'Existing service definition: %s\n' "$vendor" >&2; exit 1; }
        done
    fi
done
systemctl is-enabled --quiet vless-rust-journal-retention.timer && TIMER_WAS_ENABLED=true || true
systemctl is-active --quiet vless-rust-journal-retention.timer && TIMER_WAS_ACTIVE=true || true
# Record running nodes; do not start stopped nodes or enable unused templates.
units=$(systemctl list-units --all --plain --no-legend 'vless-rust.service' 'vless-rust@*.service')
while read -r unit _; do
    [[ "$unit" == vless-rust.service || "$unit" =~ ^vless-rust@node-[0-9a-f]{32}\.service$ ]] || continue
    state=$(systemctl show --property=ActiveState --value "$unit")
    case "$state" in
        active) ACTIVE+=("$unit") ;;
        inactive|failed) ;;
        *) printf 'Service %s is changing state; retry later.\n' "$unit" >&2; exit 1 ;;
    esac
done <<< "$units"
start_node() {
    local unit=$1
    # systemd may unload a stopped template instance before the journal
    # restart completes. Only a failed instance needs reset-failed.
    if systemctl is-failed --quiet "$unit"; then
        systemctl reset-failed "$unit" || return 1
    fi
    systemctl start "$unit"
}
SNAPSHOT=$(mktemp -d /tmp/vless-rust-rollback.XXXXXX)
PATHS=("$CORE" "$IPV4_HELPER" "$TCP_HELPER" "$TCP_UNIT" "$TCP_TIMER" "$CONF" "$UNIT" "$TEMPLATE" "$MANAGER" "$JOURNAL_CONF" "$RETENTION_SERVICE" "$RETENTION_TIMER" "${NODE_CONFIGS[@]}")
cleanup() {
    local rc=$? i temporary failed=false
    trap - EXIT
    if ((rc != 0)) && [[ "$COMMITTED" == true ]]; then
        printf 'Install failed; restoring previous files and running nodes.\n' >&2
        if [[ "$TCP_TIMER_NEW" == true ]]; then systemctl disable --now venc-tcp.timer || failed=true; fi
        if [[ "$RETENTION_TOUCHED" == true ]]; then
            [[ "$TIMER_WAS_ACTIVE" == true ]] || systemctl stop vless-rust-journal-retention.timer || true
            [[ "$TIMER_WAS_ENABLED" == true ]] || systemctl disable vless-rust-journal-retention.timer || true
        fi
        for unit in "${ACTIVE[@]}"; do systemctl stop "$unit" || failed=true; done
        if [[ "$failed" == true ]]; then printf 'Could not stop nodes. Recovery snapshot: %s\n' "$SNAPSHOT" >&2; exit "$rc"; fi
        for i in "${!PATHS[@]}"; do
            path=${PATHS[i]}
            if [[ -f "$SNAPSHOT/$i" ]]; then
                temporary=$(mktemp "${path}.restore.XXXXXX") || { failed=true; continue; }
                cp -p -- "$SNAPSHOT/$i" "$temporary" && mv -Tf -- "$temporary" "$path" || failed=true
            else rm -f -- "$path" || failed=true; fi
        done
        systemctl daemon-reload || failed=true
        systemctl try-restart systemd-journald@vless-rust.service || failed=true
        for unit in "${ACTIVE[@]}"; do start_node "$unit" || failed=true; done
        if [[ "$failed" == true ]]; then printf 'Recovery incomplete. Snapshot: %s\n' "$SNAPSHOT" >&2; exit "$rc"; fi
    fi
    for temporary in "${STAGED[@]}"; do rm -f -- "$temporary"; done
    [[ -z "$SNAPSHOT" ]] || rm -rf -- "$SNAPSHOT"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for i in "${!PATHS[@]}"; do [[ ! -f "${PATHS[i]}" ]] || cp -p -- "${PATHS[i]}" "$SNAPSHOT/$i"; done
stage_file() {
    local source=$1 destination=$2 mode=$3 group=$4 temporary
    temporary=$(mktemp "${destination}.tmp.XXXXXX")
    STAGED+=("$temporary")
    install -m "$mode" -o root -g "$group" "$source" "$temporary"
    COMMITTED=true
    mv -Tf -- "$temporary" "$destination"
}
stage_file "$BINARY" "$CORE" 0755 root
stage_file "$ROOT/prefer-ipv4.sh" "$IPV4_HELPER" 0755 root
stage_file "$ROOT/venc-tcp.py" "$TCP_HELPER" 0755 root
stage_file "$ROOT/systemd/venc-tcp.service" "$TCP_UNIT" 0644 root
stage_file "$ROOT/systemd/venc-tcp.timer" "$TCP_TIMER" 0644 root
stage_file "$ROOT/venc" "$MANAGER" 0755 root
stage_file "$ROOT/systemd/vless-rust.service" "$UNIT" 0644 root
stage_file "$ROOT/systemd/vless-rust@.service" "$TEMPLATE" 0644 root
RETENTION_TOUCHED=true
stage_file "$ROOT/systemd/journald-vless-rust.conf" "$JOURNAL_CONF" 0644 root
stage_file "$ROOT/systemd/vless-rust-journal-retention.service" "$RETENTION_SERVICE" 0644 root
stage_file "$ROOT/systemd/vless-rust-journal-retention.timer" "$RETENTION_TIMER" 0644 root
if [[ -n "$CONFIG" && ! -f "$CONF" ]]; then stage_file "$CONFIG" "$CONF" 0640 vless-rust; fi
# Include stopped nodes. Only the services recorded in ACTIVE restart below.
for config in "$CONF" "${NODE_CONFIGS[@]}"; do
    [[ -f "$config" ]] || continue
    "$CORE" migrate-mux --config "$config"
done
systemctl daemon-reload
for unit in "${ACTIVE[@]}"; do systemctl stop "$unit"; done
systemctl try-restart systemd-journald@vless-rust.service
systemctl start vless-rust-journal-retention.service
systemctl enable --now vless-rust-journal-retention.timer
for unit in "${ACTIVE[@]}"; do
    start_node "$unit"
    pid=$(systemctl show --property=MainPID --value "$unit")
    sleep 3
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] && systemctl is-active --quiet "$unit" && [[ "$pid" == "$(systemctl show --property=MainPID --value "$unit")" ]] || { printf 'Node %s did not stay running.\n' "$unit" >&2; exit 1; }
done
# Carry forward an existing opt-in, including v0.3.12 installations.
if [[ -f /var/lib/venc-tcp/settings.json ]] && systemctl is-enabled --quiet venc-tcp.service; then
    if ! systemctl is-enabled --quiet venc-tcp.timer; then TCP_TIMER_NEW=true; fi
    systemctl enable --now venc-tcp.timer
    systemctl start --no-block venc-tcp.service
fi
printf 'Installed %s, venc and prefer-ipv4. Node journals are isolated and automatically retained for about 24 hours.\nRun sudo venc to create or manage nodes.\n' "$core_version"
