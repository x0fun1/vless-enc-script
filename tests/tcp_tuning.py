"""TCP helper tests. All privileged operations use a temporary tree and fakes."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('tuning', Path(__file__).resolve().parents[1] / 'rust-core/venc-tcp.py')
t = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(t)
BASE = dict(zip(t.KEYS, ['4096 131072 6291456', '4096 16384 4194304', '212992', '212992', '1', '0', '1']))


class Tuning(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'eth0').mkdir()
        self.values = BASE.copy()
        self.q = None
        self.enabled = False
        self.fail = ''
        self.calls = []
        self.output = io.StringIO()
        for manager in (contextlib.redirect_stdout(self.output), patch.multiple(
                t, CONF=self.root/'etc.conf', STATE=self.root/'data/state.json', NET=self.root,
                run=self.command, memory=lambda: 512*t.MIB)):
            manager.__enter__()
            self.addCleanup(manager.__exit__, None, None, None)

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if args[0] == 'sysctl':
            if args[1] == '-n':
                return self.values[args[2]]
            key, value = args[-1].split('=')
            if self.fail == key:
                raise RuntimeError('write failed')
            self.values[key] = value
        elif args[0] == 'systemctl':
            if args[1] == 'is-enabled':
                return 'enabled' if self.enabled else 'disabled'
            self.enabled = args[1] == 'enable'
            if self.enabled and self.fail == 'enable':
                raise RuntimeError('enable failed')
        elif args[0] == 'ip':
            return '[{"dev":"eth0"}]'
        elif args[0:2] == ('tc', '-j'):
            return json.dumps([self.q or dict(root=True, handle='0:', kind='fq_codel')])
        elif args[:3] == ('tc', 'qdisc', 'add'):
            if self.fail == 'cake':
                raise RuntimeError('unsupported')
            self.assertIsNone(self.q)
            self.assertIn('850000kbit', args)
            self.assertIn('100ms', args)
            self.q = dict(root=True, handle=t.HANDLE, kind='cake', options={
                'bandwidth': 1 if self.fail == 'verify' else 106250000,
                'rtt': 100000, 'memlimit': 4194304})
        elif args[:3] == ('tc', 'qdisc', 'del'):
            self.assertEqual(args[-1], t.HANDLE)
            self.q = None
        else:
            self.fail_unknown(args)

    def fail_unknown(self, args):
        raise AssertionError(args)

    def menu(self, *answers):
        with patch.object(t, 'read', side_effect=answers), patch.object(t, 'conflicts'):
            t.main('menu')

    def test_bdp_and_cap(self):
        s = t.calculate([10**9]*2, 512*t.MIB, BASE)
        self.assertIn('10,625,000', self.output.getvalue())
        self.assertEqual(s['kbit'], 850000)
        self.assertEqual(s['values'][t.KEYS[0]], '4096 131072 16777216')
        self.assertEqual(s['values'][t.KEYS[1]], '4096 16384 16777216')
        self.assertEqual(s['limit'], 4*t.MIB)
        s = t.calculate([10**9, 100_000_000], 4*1024*t.MIB, BASE)
        self.assertEqual(s['kbit'], 85000)
        self.assertEqual(s['values'][t.KEYS[1]], BASE[t.KEYS[1]])
        self.assertLessEqual(abs(int(s['values'][t.KEYS[2]]) - 21250000), 4095)
        self.assertLessEqual(abs(int(s['values'][t.KEYS[3]]) - 2125000), 4095)

    def test_speedtest_json_variants(self):
        for version, response in [('Speedtest by Ookla', {'download': {'bandwidth': 125000000}, 'upload': {'bandwidth': 12500000}}),
                                  ('speedtest-cli 2', {'download': 1e9, 'upload': 1e8})]:
            with patch.object(t.shutil, 'which', return_value='speedtest'), patch.object(t, 'run', side_effect=[version, json.dumps(dict(response, ping=854.3, ip='private'))]):
                speeds = t.measure()
            self.assertEqual(speeds, [10**9, 10**8])
            with patch.object(t, 'measure', return_value=speeds):
                self.menu('1', '1', '1', '1')
            self.assertNotIn('854.3', t.STATE.read_text())
            self.assertNotIn('private', t.STATE.read_text())
            t.main('restore')

    def test_reject_bad_rates(self):
        for speed in (0, -1, float('nan'), float('inf'), True, 1e17, '100'):
            with self.assertRaises(ValueError):
                t.rate(speed)
        with patch.object(t.shutil, 'which', return_value=None), self.assertRaises(RuntimeError):
            t.measure()
        self.assertIsNone(t.load())

    def test_confirm_required(self):
        self.menu('1', '0')
        self.assertFalse(self.calls)
        self.menu('2', '1000', '', '1', '0')
        self.assertIsNone(t.load())
        self.assertEqual(self.values, BASE)
        self.assertFalse(self.enabled)

    def test_boot_and_restore(self):
        self.menu('2', '1000', '', '2', '1')
        self.assertTrue(self.enabled)
        self.assertIsNotNone(self.q)
        self.assertEqual(self.values, t.load()['values'])
        self.assertEqual(t.CONF.read_text(), t.config(t.load()))
        self.q = None
        self.values = BASE.copy()
        t.main('boot')
        self.assertIsNotNone(self.q)
        t.main('boot')
        self.assertEqual(self.values, t.load()['values'])
        self.menu('3')
        self.assertIn('850.0 Mbps', self.output.getvalue())
        self.menu('5', '1')
        self.assertEqual(self.values, BASE)
        self.assertIsNone(self.q)
        self.assertFalse(self.enabled)
        self.assertIsNone(t.load())

    def test_external_override_and_reapply(self):
        self.menu('2', '1000', '', '1', '1')
        self.values[t.KEYS[3]] = '1234567'
        self.menu('3')
        self.assertIn('已被覆盖', self.output.getvalue())
        self.menu('4', '1')
        self.assertEqual(self.values, t.load()['values'])
        self.values[t.KEYS[3]] = '1234567'
        t.main('restore')
        self.assertEqual(self.values, BASE | {t.KEYS[3]: '1234567'})
        self.assertFalse(any(call[0] == 'tc' for call in self.calls))

    def test_rollback(self):
        for self.fail in ('cake', 'enable', 'verify', t.KEYS[2]):
            with self.subTest(failure=self.fail), self.assertRaises(RuntimeError):
                self.menu('2', '1000', '', '2', '1')
            self.assertEqual(self.values, BASE)
            self.assertIsNone(self.q)
            self.assertFalse(self.enabled)
            self.assertIsNone(t.load())

    def test_keep_foreign_files_and_queue(self):
        t.CONF.write_text('external')
        with self.assertRaises(RuntimeError):
            t.load()
        self.assertEqual(t.CONF.read_text(), 'external')
        t.CONF.unlink()
        self.q = dict(root=True, handle='1:', kind='htb')
        with self.assertRaises(RuntimeError):
            self.menu('2', '1000', '', '2', '1')
        self.assertEqual(self.q['kind'], 'htb')
        self.assertEqual(self.values, BASE)
        self.assertIsNone(t.load())

    def test_conflicts(self):
        folder = self.root/'etc/sysctl.d'
        folder.mkdir(parents=True)
        (folder/'99-other.conf').write_text('# net.ipv4.tcp_rmem = 1\n-net/ipv4/tcp_wmem = 2\n')
        (self.root/'etc/sysctl.conf').write_text('net.core.rmem_max = 1024\n')
        t.conflicts(self.root)
        self.assertIn('99-other.conf:2', self.output.getvalue())
        self.assertIn('sysctl.conf:1', self.output.getvalue())
        self.assertNotIn('tcp_rmem', self.output.getvalue())


if __name__ == '__main__':
    unittest.main(verbosity=2)
