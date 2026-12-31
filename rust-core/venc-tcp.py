#!/usr/bin/python3 -I
# Managed by the vless-rust installer.
"""On-demand Linux TCP sizing and optional egress shaping for venc."""
import base64
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

CONF = Path('/etc/sysctl.d/99-zz-venc.conf')
STATE = Path('/var/lib/venc-tcp/settings.json')
NET = Path('/sys/class/net')
UNIT = 'venc-tcp.service'
TIMER = 'venc-tcp.timer'
PROC = Path('/proc/sys')
HANDLE = '85ce:'
MIB = 1 << 20
RTT = 100
DEFAULT_INPUT_TIMEOUT = 90
KEYS = ('net.ipv4.tcp_rmem', 'net.ipv4.tcp_wmem', 'net.core.rmem_max',
        'net.core.wmem_max', 'net.ipv4.tcp_window_scaling', 'net.ipv4.tcp_moderate_rcvbuf',
        'net.ipv4.tcp_sack')


def run(*args, timeout=15):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       errors='replace', timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{args[0]} 执行失败' + ('' if 'speedtest' in args[0] else ' ' + p.stderr.strip()[:300]))
    return p.stdout.strip()


def read(prompt):
    print(prompt, end='', flush=True)
    try:
        wait = int(os.environ.get('VENC_INPUT_TIMEOUT_SECONDS', DEFAULT_INPUT_TIMEOUT))
    except ValueError:
        wait = DEFAULT_INPUT_TIMEOUT
    deadline = time.monotonic() + (wait if 0 < wait <= 86400 else DEFAULT_INPUT_TIMEOUT)
    # Avoid reading ahead into the parent Bash menu on piped input.
    data = bytearray()
    while len(data) < 64:
        if not select.select([sys.stdin], [], [], max(0, deadline - time.monotonic()))[0]:
            raise EOFError
        char = os.read(0, 1)
        if not char:
            raise EOFError
        if char == b'\n':
            return data.decode().strip()
        data.extend(char)
    raise ValueError('输入过长')


def rate(value):
    if type(value) not in (int, float) or not 1_000_000 <= value <= 400_000_000_000:
        raise ValueError('速率须在 1–400000 Mbps 之间')
    return int(value)


def install_speedtest():
    if not shutil.which('apt-get'):
        raise RuntimeError('自动安装需要 Debian 或 Ubuntu 的 apt-get')
    print('正在通过系统软件源安装 speedtest-cli……', flush=True)
    apt = ('env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', '-o', 'DPkg::Lock::Timeout=60')
    previous = os.umask(0o022)
    try:
        run(*apt, 'update', timeout=300)
        run(*apt, '-y', '--no-install-recommends', '--no-remove', 'install', 'speedtest-cli', timeout=600)
    finally:
        os.umask(previous)


def measure():
    name = shutil.which('speedtest') or shutil.which('speedtest-cli')
    if not name:
        install_speedtest()
        name = shutil.which('speedtest-cli') or shutil.which('speedtest')
        if not name:
            raise RuntimeError('软件包安装后没有找到测速命令')
    # Ookla JSON rates are bytes/s. The Python speedtest-cli uses bits/s.
    official = 'ookla' in run(name, '--version').lower()
    args = ['--format=json', '--progress=no'] if official else ['--secure', '--no-pre-allocate', '--json']
    raw = json.loads(run(name, *args, timeout=150))
    return [rate(rate_bytes(raw[k]) if official else raw[k]) for k in ('download', 'upload')]


def rate_bytes(part):
    speed = part['bandwidth']
    if type(speed) not in (float, int):
        raise ValueError('无效测速数据')
    return speed * 8


def memory():
    total = int(Path('/proc/meminfo').read_text().split('MemTotal:')[1].split()[0]) * 1024
    for path in ('/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory/memory.limit_in_bytes'):
        limit = Path(path)
        if limit.is_file():
            value = limit.read_text().strip()
            if value.isdigit() and int(value) > 0:
                total = min(total, int(value))
    return total


def current():
    return {k: ' '.join((PROC / k.replace('.', '/')).read_text().split()) for k in KEYS}


def calculate(speeds, ram, original):
    # Work in bits/s, quantized to whole kbit/s for tc.
    targets = [rate(bps) * 85 // 100000 for bps in speeds]
    cap = min(64 * MIB, ram // 32) // 4096 * 4096
    values = dict.fromkeys(KEYS, '1')
    for i, target in enumerate(targets):
        low, default, high = map(int, original[KEYS[i]].split())
        bdp = math.ceil(target * RTT / 8)
        ceiling = min(cap, math.ceil(2 * bdp / 4096) * 4096)
        values[KEYS[i]] = f'{low} {default} {max(high, ceiling)}'
        values[KEYS[i+2]] = str(max(int(original[KEYS[i+2]]), ceiling))
        print(f'{("下载", "上传")[i]} {speeds[i]/1e6:g} Mbps → {target/1000:g} Mbps，BDP {bdp:,} 字节')
        if bdp > cap:
            print('提示：BDP 超过内存预算，单流可能无法跑满目标速率。')
    print(f'固定 RTT {RTT} ms，单方向新增上限按 2 倍 BDP 估算，最高 {cap/MIB:.2f} MiB，保留已有更高值。')
    return dict(original=original, values=values, speeds=speeds, kbit=targets[1], dev='',
                limit=min(8*MIB, ram//128))


def interface():
    routes = json.loads(run('ip', '-j', 'route', 'show', 'default'))
    routes += json.loads(run('ip', '-j', '-6', 'route', 'show', 'default'))
    devices = {r.get('dev') for r in routes}
    if len(devices) != 1 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', next(iter(devices)) or ''):
        raise RuntimeError('无法确认唯一默认出口，未修改队列。')
    return devices.pop()


def root_queue(s):
    entries = json.loads(run('tc', '-j', 'qdisc', 'show', 'dev', s['dev']))
    roots = [q for q in entries if q.get('root')]
    if len(roots) != 1:
        raise RuntimeError('无法识别根队列')
    return roots[0]


def managed(root):
    return root.get('kind') == 'cake' and root.get('handle') == HANDLE


def matches(s, options):
    return (options.get('bandwidth') == s['kbit'] * 125
            and options.get('rtt') == RTT * 1000
            and options.get('memlimit') == s['limit']
            and options.get('diffserv', 'besteffort') == 'besteffort'
            and options.get('flowmode', 'flows') == 'flows')


def config(s):
    return '# Managed by venc-tcp\n' + ''.join(f'{k} = {s["values"][k]}\n' for k in KEYS)


def save(path, text, mode=0o600):
    path.parent.mkdir(exist_ok=True, mode=0o700)
    f = tempfile.NamedTemporaryFile('wb', dir=path.parent, delete=False)
    try:
        with f:
            f.write(text.encode() if isinstance(text, str) else text)
            if mode != 0o600:
                os.chmod(f.name, mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def load():
    if CONF.is_symlink() or STATE.is_symlink() or STATE.parent.is_symlink():
        raise RuntimeError('拒绝操作符号链接')
    if not STATE.exists():
        return None
    s = json.loads(STATE.read_text())
    if set(s['values']) != set(KEYS) or set(s['original']) != set(KEYS):
        raise ValueError('TCP 调优状态不完整')
    return s


def write_values(values):
    # A concurrent sysctl reload may race with the first write.
    now = current()
    for delay in (0, 0.1, 0.2):
        if now == values:
            return
        if delay:
            time.sleep(delay)
        for key in KEYS:
            if now[key] != values[key]:
                run('sysctl', '-q', '-w', key + '=' + values[key])
        now = current()
    if now != values:
        raise RuntimeError('内核未保留目标值')


def enable():
    run('systemctl', 'enable', UNIT, timeout=45)
    run('systemctl', 'enable', '--now', TIMER, timeout=45)


def disable():
    run('systemctl', 'disable', '--now', TIMER, timeout=45)
    run('systemctl', 'disable', UNIT, timeout=45)


def ensure_queue(s, fresh):
    dev = s['dev']
    if not dev:
        return
    if dev != interface():
        raise RuntimeError('默认出口与保存的接口不同，未变更其他网卡')
    root = root_queue(s)
    if managed(root) and matches(s, root['options']):
        return
    if root.get('handle', '0:') != '0:' and not managed(root) and not s.get('takeover'):
        # Existing installations predate consent to replace custom queues.
        raise RuntimeError('旧版自定义队列可通过选项 4 授权接管')
    op = 'change' if managed(root) else 'replace'
    run('tc', 'qdisc', op, 'dev', dev, 'root', 'handle', HANDLE, 'cake',
        'bandwidth', f'{s["kbit"]}kbit', 'besteffort', 'flows', 'rtt', f'{RTT}ms',
        'memlimit', str(s['limit']))
    try:
        root = root_queue(s)
        if not managed(root) or not matches(s, root['options']):
            raise RuntimeError('CAKE 参数回读失败')
    except BaseException:
        if fresh and op == 'replace':
            run('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', HANDLE)
        raise


def restore_files(s):
    if 'previous_conf' in s:
        save(CONF, base64.b64decode(s['previous_conf'], validate=True), s['previous_mode'])
    else:
        CONF.unlink(missing_ok=True)
    STATE.unlink()


def apply(s, fresh=False):
    if fresh:
        if CONF.exists():
            s['previous_conf'] = base64.b64encode(CONF.read_bytes()).decode()
            s['previous_mode'] = CONF.stat().st_mode & 0o777
        save(STATE, json.dumps(s))
    enabled = False
    try:
        text = config(s)
        if not CONF.exists() or CONF.read_bytes() != text.encode():
            save(CONF, text)
        write_values(s['values'])
        if fresh:
            enabled = True
            enable()
        ensure_queue(s, fresh)
    except BaseException:
        if fresh:
            try:
                if enabled:
                    disable()
            finally:
                write_values(s['original'])
                restore_files(s)
        raise


def restore(s):
    dev = s['dev']
    try:
        disable()
        if dev and (NET / dev).exists() and managed(root_queue(s)):
            run('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', HANDLE)
        write_values(s['original'])
        restore_files(s)
    except BaseException:
        enable()
        raise
    print('已停用自动维护并恢复原设置。')


def confirm(prompt):
    return read(prompt + ' [回车继续，N 取消]：').lower() in ('', '1', 'y', 'yes')


def preview(choice):
    if choice == '1':
        if not confirm('测速会消耗流量，缺少测速工具时自动安装 speedtest-cli。'):
            return
        print('正在准备测速，仅提取下载和上传速率……', flush=True)
        speeds = measure()
    else:
        down = read('下载 Mbps（N 取消）：')
        if down.lower() in ('0', 'n'):
            return
        up = read('上传 Mbps（回车同下载，N 取消）：') or down
        if up.lower() in ('0', 'n'):
            return
        speeds = [rate(float(v)*1e6) for v in (down, up)]
    s = calculate(speeds, memory(), current())
    for key in KEYS:
        print(key, s['original'][key], '→', s['values'][key])
    print('将写入整机 TCP 参数并自动维护。')
    action = read('回车直接应用，2 另加 CAKE 出口限速，N 取消：')
    if action == '2':
        s['dev'] = interface()
        print(f'限制 {s["dev"]} 全部出口（含 SSH）至 {s["kbit"]/1000:g} Mbps。切换可能瞬时丢包，单核满载时可能降速。')
        root = root_queue(s)
        print(f'CAKE 将接管当前 {root["kind"]} 根队列。关闭整形时使用系统默认队列，自定义队列需由原工具恢复。')
        if not confirm('应用 TCP 参数并启用 CAKE？'):
            return
        s['takeover'] = True
    elif action == '1':
        # Keep the v0.3.12 numeric sequence, including its final cancellation.
        if not confirm('应用 TCP 参数？'):
            return
    elif action.lower() not in ('', 'y', 'yes'):
        return
    if load() is not None:
        raise RuntimeError('配置已变化')
    apply(s, True)
    print('已应用并启用自动维护。')


def main(action):
    s = load()
    if action == 'boot':
        if s:
            apply(s)
        return
    if action == 'restore':
        if s:
            restore(s)
        return
    if action != 'menu':
        raise ValueError('请通过 sudo venc 操作')
    print('\nTCP 调优 · 固定 RTT 100 ms · 使用 85% 带宽\n1. Speedtest 测速计算\n2. 手动输入带宽\n3. 查看托管状态\n4. 重新应用\n5. 恢复原设置\n0. 返回主菜单')
    choice = read('请选择：')
    if choice in ('1', '2'):
        if s:
            print('请先选 5 恢复原设置，避免把限速结果当作原始带宽。')
        else:
            preview(choice)
    elif choice == '3':
        if s:
            apply(s)
            print('托管配置', CONF)
            print('原速率（下载、上传 Mbps）', *(r/1e6 for r in s['speeds']))
            print('自动维护', run('systemctl', 'is-active', TIMER))
            if s['dev']:
                print('CAKE 出口', s['dev'], s['kbit']/1000, 'Mbps')
            else:
                print('未启用限速')
        else:
            print('未启用 TCP 调优。')
        for k, v in current().items():
            print(k, v)
    elif choice in ('4', '5'):
        if not s:
            print('未启用 TCP 调优。')
        elif choice == '5':
            if confirm('恢复原设置？'):
                restore(s)
        else:
            legacy = s['dev'] and not s.get('takeover')
            if legacy:
                print('将接管出口根队列，关闭时使用系统默认队列。自定义队列需由原工具恢复。')
            if confirm('确认重新应用？'):
                enable()
                if legacy:
                    s['takeover'] = True
                    save(STATE, json.dumps(s))
                apply(s)
                print('已重新应用。')


if __name__ == '__main__':
    import fcntl
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin'
    try:
        with open('/run/venc-tcp.lock', 'a') as lock:
            # A scheduled check may overlap with an interactive operation.
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if sys.argv[1:] == ['boot']:
                    sys.exit(0)
                raise RuntimeError('TCP 调优正在运行，请稍后重试')
            signal.signal(signal.SIGTERM, signal.default_int_handler)
            signal.signal(signal.SIGHUP, signal.default_int_handler)
            main(sys.argv[1] if len(sys.argv) == 2 else 'menu')
    except EOFError:
        print('未完成输入，已退出。')
        sys.exit(124)
    except (KeyboardInterrupt, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print('TCP 调优未完成', error, file=sys.stderr)
        sys.exit(1)
