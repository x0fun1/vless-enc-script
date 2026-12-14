"""Run only under sudo unshare --net on a disposable Linux runner."""
import os
from pathlib import Path
import tempfile
from tcp_tuning import t

if __name__ == '__main__':
    if os.stat('/proc/self/ns/net') == os.stat('/proc/1/ns/net'):
        raise SystemExit('Require a separate network namespace')
    # net.core.*mem_max may be shared with or hidden by the host. Only
    # exercise the per-namespace TCP sysctls. No host files or units touched.
    real = t.run
    def isolated_current():
        return {key: ' '.join((t.PROC / key.replace('.', '/')).read_text().split())
                if not key.startswith('net.core.') else '212992' for key in t.KEYS}
    t.current = isolated_current
    def sandbox(*args, **kw):
        if args[0] == 'systemctl':
            return ''
        if args[0] == 'sysctl' and args[-1].startswith('net.core.'):
            return '212992'
        return real(*args, **kw)

    t.run = sandbox
    t.run('ip', 'link', 'set', 'lo', 'up')
    t.run('ip', 'route', 'add', 'default', 'dev', 'lo')
    with tempfile.TemporaryDirectory() as temp:
        t.STATE = Path(temp)/'state.json'
        t.CONF = Path(temp)/'99-zz-venc.conf'
        original = t.current()
        for cake in (False, True):
            s = t.calculate([10**9]*2, 512*t.MIB, original)
            for k in t.KEYS[2:4]:
                s['values'][k] = original[k]
            if cake:
                s['dev'] = t.interface()
                assert s['dev'] == 'lo'
            try:
                t.apply(s, True)
            except RuntimeError as error:
                if cake and ('unknown qdisc' in str(error).lower() or 'not supported' in str(error).lower() or 'specified qdisc kind is unknown' in str(error).lower()):
                    assert t.load() is None and t.current() == original
                    print('::warning::CAKE unavailable on runner, rollback verified', error)
                    break
                raise
            t.run('sysctl', '-q', '-w', 'net.ipv4.tcp_sack=0')
            if cake:
                t.run('tc', 'qdisc', 'change', 'dev', 'lo', 'root', 'handle', t.HANDLE, 'cake', 'bandwidth', '8mbit')
            t.CONF.write_text('changed')
            t.main('boot')
            assert t.CONF.read_text() == t.config(s)
            assert t.current() == s['values']
            if cake:
                assert t.matches(s, t.root_queue(s)['options'])
            t.main('restore')
            assert t.load() is None and t.current() == original
            if cake:
                assert not t.managed(t.root_queue(s))
                print('CAKE add, verification and removal passed')
        print('Isolated Linux TCP sysctls passed')
