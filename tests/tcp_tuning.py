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
                run=self.command, current=lambda: self.values.copy(), memory=lambda: 512*t.MIB)):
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
            if args[1] == 'is-active':
                return 'active' if self.enabled else 'inactive'
            if args[1] == 'is-enabled':
                return 'enabled' if self.enabled else 'disabled'
            self.enabled = args[1] == 'enable'
            if self.enabled and self.fail == 'enable':
                raise RuntimeError('enable failed')
        elif args[0] == 'ip':
            return '[{"dev":"eth0"}]'
        elif args[0:2] == ('tc', '-j'):
            return json.dumps([self.q or dict(root=True, handle='0:', kind='fq_codel')])
        elif args[:2] == ('tc', 'qdisc') and args[2] in ('replace', 'change'):
            if self.fail == 'cake':
                raise RuntimeError('unsupported')
            self.assertEqual(bool(self.q and t.managed(self.q)), args[2] == 'change')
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
        with patch.object(t, 'read', side_effect=answers):
            t.main('menu')

    def test_read_timeout_default_invalid_and_override(self):
        for value, expected in ((None, 90), ('', 90), ('0', 90), ('bad', 90), ('86401', 90), ('12', 12)):
            env = {} if value is None else {'VENC_INPUT_TIMEOUT_SECONDS': value}
            with self.subTest(value=value), patch.dict(t.os.environ, env, clear=True), \
                    patch.object(t.time, 'monotonic', return_value=123), \
                    patch.object(t.select, 'select', return_value=([], [], [])) as wait:
                with self.assertRaises(EOFError):
                    t.read('test')
                wait.assert_called_once_with([t.sys.stdin], [], [], expected)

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
        self.assertEqual(self.values, t.load()['values'])
        self.menu('4', '1')
        self.assertEqual(self.values, t.load()['values'])
        self.values[t.KEYS[3]] = '1234567'
        t.main('restore')
        self.assertEqual(self.values, BASE)
        self.assertFalse(any(call[0] == 'tc' for call in self.calls))

    def test_rollback(self):
        for self.fail in ('cake', 'enable', 'verify', t.KEYS[2]):
            with self.subTest(failure=self.fail), self.assertRaises(RuntimeError):
                self.menu('2', '1000', '', '2', '1')
            self.assertEqual(self.values, BASE)
            self.assertIsNone(self.q)
            self.assertFalse(self.enabled)
            self.assertIsNone(t.load())

    def test_takeover_and_restore(self):
        original = b'# external\nnet.ipv4.tcp_sack = 0\n'
        t.CONF.write_bytes(original)
        self.q = dict(root=True, handle='1:', kind='htb')
        self.menu('2', '1000', '', '2', 'N')
        self.assertEqual(t.CONF.read_bytes(), original)
        self.assertEqual(self.q['kind'], 'htb')
        self.menu('2', '1000', '', '2', '')
        self.assertTrue(t.managed(self.q))
        self.q = dict(root=True, handle='2:', kind='fq')
        t.main('boot')
        self.assertTrue(t.managed(self.q))
        self.assertEqual(t.CONF.read_text(), t.config(t.load()))
        self.menu('5', '')
        self.assertEqual(t.CONF.read_bytes(), original)
        self.assertEqual(self.values, BASE)
        self.assertIsNone(t.load())

    def test_upgrade_legacy_cake(self):
        s = t.calculate([10**9]*2, 512*t.MIB, BASE)
        s.update(dev='eth0', options={'bandwidth': 106250000, 'rtt': 100000, 'memlimit': 4194304})
        t.save(t.STATE, json.dumps(s))
        t.main('boot')
        self.assertEqual(self.values, s['values'])
        self.assertTrue(t.managed(self.q))
        self.q = dict(root=True, handle='1:', kind='htb')
        t.main('restore')
        self.assertEqual(self.q['kind'], 'htb')
        self.assertEqual(self.values, BASE)

    def test_auto_install_and_immediate_measurement(self):
        names = [None, None, '/usr/bin/apt-get', '/usr/bin/speedtest-cli']
        raw = json.dumps({'download': 1e9, 'upload': 2e8, 'ping': 91.23})
        with patch.object(t.shutil, 'which', side_effect=names), patch.object(t, 'run', side_effect=['', '', 'speedtest-cli 2.1.3', raw]) as run:
            self.assertEqual(t.measure(), [10**9, 200_000_000])
        update, install, version, test = [call.args for call in run.call_args_list]
        self.assertEqual(update[-1], 'update')
        self.assertIn('DEBIAN_FRONTEND=noninteractive', install)
        self.assertIn('--no-remove', install)
        self.assertEqual(install[-2:], ('install', 'speedtest-cli'))
        self.assertEqual(version, ('/usr/bin/speedtest-cli', '--version'))
        self.assertEqual(test, ('/usr/bin/speedtest-cli', '--secure', '--no-pre-allocate', '--json'))

    def test_failed_install_never_applies_settings(self):
        for failure in ([RuntimeError('apt')], ['', RuntimeError('install')], ['', '']):
            with self.subTest(failure=failure), patch.object(t.shutil, 'which', side_effect=[None, None, 'apt-get', None, None]), patch.object(t, 'run', side_effect=failure):
                with self.assertRaises(RuntimeError):
                    self.menu('1', '')
                self.assertIsNone(t.load())
                self.assertEqual(self.values, BASE)

    def test_enter_default_and_cancel(self):
        with patch.object(t, 'measure', return_value=[10**9]*2) as measure:
            for no in ('n', 'N', '0', 'bogus'):
                self.menu('1', no)
                self.assertFalse(measure.called)
                self.menu('2', '1000', '', no)
                self.menu('2', '1000', '', '2', no)
                self.assertIsNone(t.load())
            self.menu('1', '', 'N')
            self.assertIsNone(t.load())
            self.menu('1', '', '')
        self.assertEqual(t.load()['dev'], '')
        self.assertIsNone(self.q)
        self.assertIn(('systemctl', 'enable', '--now', t.TIMER), self.calls)
        self.menu('5', 'n')
        self.assertTrue(self.enabled)
        self.menu('4', '')
        self.menu('5', '')
        self.assertIn(('systemctl', 'disable', '--now', t.TIMER), self.calls)
        self.assertIsNone(t.load())
        self.menu('2', '1000', '', '2', '')
        self.assertIsNotNone(self.q)

    def test_incomplete_input_never_means_yes(self):
        for answers in [('1', EOFError), ('2', '1000', '', EOFError), ('2', '1000', '', '2', EOFError)]:
            with self.assertRaises(EOFError):
                self.menu(*answers)
            self.assertIsNone(t.load())
            self.assertEqual(self.values, BASE)

    def test_steady_state_and_repair(self):
        self.menu('2', '1000', '', '')
        self.calls.clear()
        with patch.object(t, 'save') as save:
            t.main('boot')
            self.assertFalse(self.calls)
            save.assert_not_called()
        saved = t.STATE.read_bytes()
        t.CONF.write_bytes(b'external')
        self.values[t.KEYS[0]] = BASE[t.KEYS[0]]
        t.main('boot')
        self.assertEqual(self.values, t.load()['values'])
        self.assertEqual(t.CONF.read_text(), t.config(t.load()))
        self.assertEqual(len(self.calls), 1)
        t.CONF.unlink()
        t.main('boot')
        self.assertEqual(t.CONF.read_text(), t.config(t.load()))
        self.assertEqual(t.STATE.read_bytes(), saved)
        t.main('restore')
        t.main('boot')
        self.assertEqual(self.values, BASE)
        self.assertFalse(t.CONF.exists())

    def test_repair_cake_once(self):
        self.menu('2', '1000', '', '2', '')
        self.calls.clear()
        self.q['options']['bandwidth'] = 42
        t.main('boot')
        t.main('boot')
        self.assertEqual(self.q['options']['bandwidth'], 106250000)
        self.assertEqual([c[2] for c in self.calls if c[:2] == ('tc', 'qdisc')], ['change'])

    def test_racing_writer(self):
        self.menu('2', '1000', '', '')
        self.calls.clear()
        with patch.object(t, 'current', side_effect=[BASE, BASE, self.values]), patch.object(t.time, 'sleep'):
            t.main('boot')
        writes = [c for c in self.calls if c[-1].startswith(t.KEYS[0]+'=')]
        self.assertEqual(len(writes), 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
