#!/usr/bin/python3 -I
# Managed by the vless-rust installer.
"""On-demand Linux TCP sizing and optional egress shaping for venc."""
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
HANDLE = '85ce:'
MIB = 1 << 20
RTT = 100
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
        wait = int(os.environ.get('VENC_INPUT_TIMEOUT_SECONDS', '20'))
    except ValueError:
        wait = 20
    deadline = time.monotonic() + (wait if 0 < wait <= 86400 else 20)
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


def measure():
    # Ookla JSON rates are bytes/s. The Python speedtest-cli uses bits/s.
    for name in ('speedtest', 'speedtest-cli'):
        if shutil.which(name):
            official = 'ookla' in run(name, '--version').lower()
            args = ['--format=json', '--progress=no'] if official else ['--json']
            raw = json.loads(run(name, *args, timeout=150))
            return [rate(rate_bytes(raw[k]) if official else raw[k]) for k in ('download', 'upload')]
    raise RuntimeError('未安装 Speedtest CLI。可先安装并完成首次授权，或选 2 手动输入带宽。')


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
    return {k: ' '.join(run('sysctl', '-n', k).split()) for k in KEYS}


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


def conflicts(root=Path('/')):
    seen = set()
    for directory in ('etc', 'run', 'usr/local/lib', 'usr/lib', 'lib'):
        files = sorted((root / directory / 'sysctl.d').glob('*.conf'))
        if directory == 'etc':
            files.append(root / 'etc/sysctl.conf')
        for path in files:
            if path == CONF or not path.is_file() or path.resolve() in seen:
                continue
            seen.add(path.resolve())
            for i, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
                key = line.partition('=')[0].strip().lstrip('-').replace('/', '.')
                if key in KEYS:
                    print(f'发现同项设置 {path}:{i}  {key}，请注意加载顺序。')


def interface():
    routes = json.loads(run('ip', '-j', 'route', 'show', 'default'))
    routes += json.loads(run('ip', '-j', '-6', 'route', 'show', 'default'))
    devices = {r.get('dev') for r in routes}
    if len(devices) != 1 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', next(iter(devices)) or ''):
        raise RuntimeError('无法确认唯一默认出口，未修改队列。')
    return devices.pop()


def queue(s):
    entries = json.loads(run('tc', '-j', 'qdisc', 'show', 'dev', s['dev']))
    roots = [q for q in entries if q.get('root')]
    if len(roots) != 1:
        raise RuntimeError('无法识别根队列')
    root = roots[0]
    if root.get('kind') == 'cake' and root.get('handle') == HANDLE:
        return root['options']
    if root.get('kind') not in ('noqueue', 'pfifo_fast', 'fq_codel', 'fq', 'mq') or any(
            q.get('handle') != '0:' and q.get('kind') not in ('ingress', 'clsact') for q in entries):
        raise RuntimeError('已有自定义队列，保留原设置。可只调 TCP 窗口。')
    return None


def check_queue(s, options):
    if not options or options.get('bandwidth') != s['kbit'] * 125 or options.get('rtt') != RTT * 1000:
        raise RuntimeError('CAKE 速率或 RTT 与预期不符')
    if options.get('memlimit') != s['limit']:
        raise RuntimeError('CAKE 内存上限回读不一致')
    if 'options' in s and s['options'] != options:
        raise RuntimeError('队列参数被其他程序修改，停止操作')


def config(s):
    return '# Managed by venc-tcp\n' + ''.join(f'{k} = {s["values"][k]}\n' for k in KEYS)


def save(path, text):
    path.parent.mkdir(exist_ok=True, mode=0o700)
    f = tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False)
    try:
        with f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def load():
    if CONF.is_symlink() or STATE.is_symlink() or STATE.parent.is_symlink():
        raise RuntimeError('拒绝操作符号链接')
    if not STATE.exists():
        if CONF.exists():
            raise RuntimeError(f'{CONF} 已存在且不属于本工具')
        return None
    s = json.loads(STATE.read_text())
    if CONF.exists() and CONF.read_text() != config(s):
        raise RuntimeError(f'{CONF} 已被外部修改，请先核对')
    return s


def write_values(values):
    now = current()
    for key in KEYS:
        if now[key] != values[key]:
            run('sysctl', '-q', '-w', key + '=' + values[key])
    if current() != values:
        raise RuntimeError('内核参数回读不一致')


def apply(s, fresh=False):
    dev = s['dev']
    options = queue(s) if dev else None
    if dev and dev != interface():
        raise RuntimeError('默认出口已变更，请先恢复原设置')
    if options is not None:
        if fresh:
            raise RuntimeError('已存在同编号队列')
        check_queue(s, options)
    before = current()
    if fresh and before != s['original']:
        raise RuntimeError('预览期间内核配置发生变化，请重新计算')
    created = enabled = False
    if fresh:
        save(STATE, json.dumps(s))
    try:
        if fresh:
            save(CONF, config(s))
            enabled = True
            run('systemctl', 'enable', UNIT, timeout=45)
        if not CONF.exists():
            raise RuntimeError('缺少托管配置，请先恢复再设置')
        write_values(s['values'])
        if dev and options is None:
            run('tc', 'qdisc', 'add', 'dev', dev, 'root', 'handle', HANDLE, 'cake',
                'bandwidth', f'{s["kbit"]}kbit', 'besteffort', 'flows', 'rtt', f'{RTT}ms',
                'memlimit', str(s['limit']))
            created = True
            options = queue(s)
            check_queue(s, options)
            s['options'] = options
            save(STATE, json.dumps(s))
        if current() != s['values']:
            raise RuntimeError('检测到其他程序覆盖 TCP 参数')
    except BaseException:
        try:
            if created:
                run('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', HANDLE)
        finally:
            write_values(before)
        if fresh:
            if enabled:
                run('systemctl', 'disable', UNIT, timeout=45)
            CONF.unlink(missing_ok=True)
            STATE.unlink()
        raise
    print('已即时应用并回读验证。' + (f'已限制 {dev} 整机出口。' if dev else '未启用限速。'))


def restore(s):
    dev = s['dev']
    options = queue(s) if dev and (NET / dev).exists() else None
    if options is not None:
        check_queue(s, options)
    now = current()
    expected = dict(now)
    for key in KEYS:
        if now[key] == s['values'][key]:
            expected[key] = s['original'][key]
        elif now[key] != s['original'][key]:
            print('保留外部修改', key)
    if options is not None:
        run('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', HANDLE)
    write_values(expected)
    run('systemctl', 'disable', UNIT, timeout=45)
    CONF.unlink(missing_ok=True)
    STATE.unlink()
    print('已恢复托管参数，移除开机应用设置。')


def preview(choice):
    if choice == '1':
        if read('测速会消耗流量并短时占用带宽。1 开始，0 取消：') != '1':
            return
        print('正在测速，仅提取下载和上传速率……', flush=True)
        speeds = measure()
    else:
        down = read('下载 Mbps（0 返回）：')
        if down == '0':
            return
        up = read('上传 Mbps（回车同下载）：') or down
        speeds = [rate(float(v)*1e6) for v in (down, up)]
    s = calculate(speeds, memory(), current())
    conflicts()
    for key in KEYS:
        print(key, s['original'][key], '→', s['values'][key])
    print('1. 应用 TCP 参数\n2. 应用 TCP 参数并以 CAKE 限制默认网卡全部出口（包括 SSH）\n0. 取消')
    action = read('请选择：')
    if action not in ('1', '2'):
        return
    if action == '2':
        s['dev'] = interface()
        print(f'出口 {s["dev"]}，上限 {s["kbit"]/1000:g} Mbps。队列切换可能瞬时丢包，单核满载时可能降速。')
    if read('写入整机配置并开机应用？1 确认，0 或回车取消：') == '1':
        if load() is not None:
            raise RuntimeError('配置已变化')
        apply(s, True)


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
    print('\nTCP 调优 · 固定 RTT 100 ms · 使用 85% 带宽\n1. Speedtest 测速计算\n2. 手动输入带宽\n3. 检查状态和冲突\n4. 重新应用\n5. 恢复原设置\n0. 返回主菜单')
    choice = read('请选择：')
    if choice in ('1', '2'):
        if s:
            print('请先选 5 恢复原设置，避免把限速结果当作原始带宽。')
        else:
            preview(choice)
    elif choice == '3':
        conflicts()
        print('配置文件', CONF if CONF.exists() else '未写入')
        for k, v in current().items():
            print(k, v, '已被覆盖' if s and s['values'][k] != v else '')
        if s:
            print('原速率（下载、上传 Mbps）', *(r/1e6 for r in s['speeds']))
            try:
                print('开机应用', run('systemctl', 'is-enabled', UNIT))
            except RuntimeError:
                print('开机应用未启用或无法查询')
            if s['dev']:
                if interface() != s['dev']:
                    print('默认出口已改变')
                check_queue(s, queue(s))
                print('CAKE 出口', s['dev'], s['kbit']/1000, 'Mbps')
            else:
                print('未启用限速')
    elif choice in ('4', '5'):
        if not s:
            print('未启用 TCP 调优。')
        elif read('确认重新应用？1 确认，0 取消：' if choice == '4' else '恢复原设置？1 确认，0 取消：') == '1':
            if choice == '4':
                run('systemctl', 'enable', UNIT, timeout=45)
                apply(s)
            else:
                restore(s)


if __name__ == '__main__':
    import fcntl
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin'
    try:
        with open('/run/venc-tcp.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            signal.signal(signal.SIGTERM, signal.default_int_handler)
            signal.signal(signal.SIGHUP, signal.default_int_handler)
            main(sys.argv[1] if len(sys.argv) == 2 else 'menu')
    except EOFError:
        print('未完成输入，已退出。')
        sys.exit(124)
    except (KeyboardInterrupt, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print('TCP 调优未完成', error, file=sys.stderr)
        sys.exit(1)
