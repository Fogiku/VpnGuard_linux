import importlib.util
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('guard', Path(__file__).with_name('guarded_update.py'))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class GuardTests(unittest.TestCase):
    def test_snapshot_with_disabled_modules_preserves_active_extra_vpn(self):
        legacy = guard.route_registry.legacy_resources()
        extra = dict(owner='vpn2', mark=0x20, mask=0xffffffff, table='103', priority=1103)
        config = {'awg.enabled': 'false', 'zapret.enabled': 'false'}
        visible = [r for r in legacy if r['owner'] in ('meduza', 'direct', 'block')]
        for prefix in (visible, legacy):
            with self.subTest(prefix=prefix), patch.object(guard, 'run', return_value=''), patch.object(
                    guard, 'gateway_state', return_value={'routeResources': prefix + [extra]}):
                self.assertEqual(guard.snapshot(config)['resources'], legacy + [extra])

    def test_snapshot_rejects_unexpected_omissions_changes_and_agent_errors(self):
        legacy = guard.route_registry.legacy_resources()
        visible = [r for r in legacy if r['owner'] != 'awg']
        for state in ({'routeResources': visible[1:]},
                      {'routeResources': [dict(visible[0], table='102'), *visible[1:]]},
                      {'routeResources': legacy, 'routeResourceError': 'invalid saved assignment'}):
            with self.subTest(state=state), patch.object(guard, 'run') as command, patch.object(
                    guard, 'gateway_state', return_value=state):
                with self.assertRaises(RuntimeError):
                    guard.snapshot({'awg.enabled': 'false'})
                command.assert_not_called()

    def test_dns_settings_are_validated_and_rolled_back_without_wg_restart(self):
        settings = {'dns.serveWG': 'true', 'dns.lanAddress': '192.168.1.66',
                    'dns.allowLAN': '192.168.1.0/24', 'wg.dns': '192.168.15.1'}
        directory, job = self.prepare(settings)
        self.assertEqual(json.loads((self.data / 'config.json').read_text()), settings)
        self.assertTrue(any('--check-network-settings' in command for command in self.calls))
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertEqual(json.loads((self.data / 'config.json').read_text()), {})
        self.assertFalse(any('wg-quick@wg_server' in command for command in self.calls))

    def test_recovery_resources(self):
        full = guard.route_registry.legacy_resources() + [
            dict(owner='vpn2', mark=0x20, mask=0xffffffff, table='103', priority=1103)]
        for mask in range(8):
            off = {k for i, k in enumerate(('meduza', 'awg', 'zapret')) if mask & (1 << i)}
            (self.data / 'config.json').write_text(json.dumps({k + '.enabled': 'false' for k in off}))
            visible = [r for r in full if r['owner'].split('.')[0] not in off]
            self.assertEqual(guard.recovery_resources(dict(routeResources=visible)), full)
            self.assertEqual(guard.recovery_resources(dict(routeRegistry=dict(version=1, resources=full))), full)
            for bad in ([dict(visible[0], priority=float(visible[0]['priority']))] + visible[1:], visible[1:], [dict(visible[0], mark=123)] + visible[1:], visible + visible[-1:]):
                with self.assertRaises(RuntimeError):
                    guard.recovery_resources(dict(routeResources=bad))
        both = dict(routeRegistry=dict(version=1, resources=full), routeResources=full)
        self.assertEqual(guard.recovery_resources(both), full)
        for other in (full[:-1], [dict(full[0], priority=float(full[0]['priority']))] + full[1:]):
            with self.assertRaises(RuntimeError):
                guard.recovery_resources(dict(both, routeResources=other))
        for bad in (dict(routeResourceError='conflict'), dict(routeRegistry=dict(version=2, resources=full)),
                    dict(routeRegistry=dict(version=1, resources=visible))):
            with self.assertRaises(RuntimeError):
                guard.recovery_resources(bad)

    def test_transition_from_filtered_agent_to_registry(self):
        full = guard.route_registry.legacy_resources()
        old = dict(routeResources=[r for r in full if r['owner'] in ('direct', 'block')])
        new = dict(version='1.0', routingReady=True, routeRegistry=dict(version=1, resources=full))
        config = {k + '.enabled': 'false' for k in ('awg', 'meduza', 'zapret')}
        (self.data / 'config.json').write_text(json.dumps(config))
        with patch.object(guard, 'run', self.command), patch.object(guard, 'identity', return_value=dict(units=[], interfaces=[])), patch.object(guard, 'gateway_state', return_value=old) as state:
            guard.prepare(str(self.candidate), '1.0', guard.hashlib.sha256(self.candidate.read_bytes()).hexdigest())
            path = next(guard.BASE.glob('*/job.json'))
            job = json.loads(path.read_text())
            self.assertEqual(job['network']['resources'], full)
            state.return_value = new
            previous = os.umask(0o077)
            self.addCleanup(os.umask, previous)
            with patch.object(guard.os, 'geteuid', return_value=0), patch.object(guard.sys, 'argv', ['guard.py', 'confirm', str(path.parent)]):
                guard.main()
            self.assertEqual(json.loads(path.read_text())['status'], 'confirmed')
            self.assertFalse((self.data / 'release-pending.json').exists())
            self.assertEqual(guard.snapshot()['resources'], full)

    def test_registry_restore_preserves_foreign_rules(self):
        resources = guard.route_registry.legacy_resources() + [dict(owner='vpn2', mark=0x20, mask=0xffffffff, table='103', priority=1103)]
        self.assertIsNotNone(guard.owned_rule('1103: from all fwmark 0x20 lookup 103', resources))
        self.assertIsNone(guard.owned_rule('1104: from all fwmark 0x21 lookup 104', resources))
        with patch.object(guard, 'run') as command:
            with self.assertRaises(RuntimeError):
                guard.restore_network({'resources': [], 'defaults': {}})
            command.assert_not_called()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / 'data'
        self.data.mkdir()
        units = self.root / 'units'
        units.mkdir()
        self.binary = self.root / 'vpnguard'
        self.binary.write_text('previous')
        self.candidate = self.root / 'candidate'
        self.candidate.write_text('candidate')
        for name in ['config.json', 'routes.json']:
            (self.data / name).write_text('{}')
        for attr, value in [('BASE', self.root / 'updates'), ('DATA', self.data), ('BINARY', self.binary), ('UNIT_DIR', units), ('WG_DIR', self.root / 'wg')]:
            p = patch.object(guard, attr, value)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if args[-1] == '--version':
            self.assertEqual(Path(args[0]).parent.parent, self.binary.parent)
            self.assertNotEqual(Path(args[0]), self.candidate)
            return '1.0\n'
        if args[0] == 'systemd-run':
            # Timer must be armed while the original executable is still installed.
            self.assertEqual(self.binary.read_text(), 'previous')
        return ''

    def prepare(self, settings=None, command=None):
        with patch.object(guard, 'run', command or self.command), patch.object(guard, 'snapshot', return_value={}), patch.object(guard, 'identity', return_value={'tunnel': {'state': 'connected'}}):
            guard.prepare(str(self.candidate), '1.0', guard.hashlib.sha256(self.candidate.read_bytes()).hexdigest(), settings)
        directory = next(guard.BASE.glob('*/job.json')).parent
        return directory, json.loads((directory / 'job.json').read_text())

    def test_preflight_sees_saved_routes_and_accepts_defaults(self):
        def command(*args, **kwargs):
            if '--check-network-settings' in args:
                self.assertEqual((Path(args[-1]) / 'routes.json').read_text(), 'custom')
            return self.command(*args, **kwargs)
        (self.data / 'routes.json').write_text('custom')
        directory, job = self.prepare(command=command)
        self.assertIn('recover ' + str(directory), (guard.UNIT_DIR / guard.boot_unit(directory)).read_text())
        self.assertTrue((self.data / 'release-pending.json').exists())
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertFalse((self.data / 'release-pending.json').exists())
        (self.data / 'routes.json').unlink()
        with patch.object(guard, 'run', self.command), patch.object(guard, 'identity', return_value={}), patch.object(guard, 'snapshot', return_value={}):
            guard.prepare(str(self.candidate), '1.0', guard.hashlib.sha256(self.candidate.read_bytes()).hexdigest())
        latest = sorted(guard.BASE.glob('*/job.json'))[-1]
        self.assertFalse((latest.parent / 'validation' / 'routes.json').exists())
        (self.data / 'routes.json').write_text('candidate routes')
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(latest.parent, json.loads(latest.read_text()))
        self.assertFalse((self.data / 'routes.json').exists())

    def test_release_restores_wg_generation_and_rejects_pending_wg(self):
        pending = self.data / 'wg-pending.json'
        pending.write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'unfinished operation'):
            self.prepare()
        pending.unlink()
        (self.data / 'wg.json').write_text('previous peers')
        guard.WG_DIR.mkdir()
        (guard.WG_DIR / 'wg_server.conf').write_text('previous conf')
        directory, job = self.prepare()
        (self.data / 'wg.json').write_text('new peers')
        (guard.WG_DIR / 'wg_server.conf').write_text('new conf')
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertEqual((self.data / 'wg.json').read_text(), 'previous peers')
        self.assertEqual((guard.WG_DIR / 'wg_server.conf').read_text(), 'previous conf')

    def test_identity_skips_disabled_services(self):
        (self.data / 'config.json').write_text(json.dumps({
            'modules.wg': 'false', 'meduza.enabled': 'false', 'awg.enabled': 'false', 'zapret.enabled': 'false'}))
        with patch.object(guard, 'run', return_value='active') as command:
            identity = guard.identity()
        self.assertEqual(identity['units'], ['ssh'])
        command.assert_called_once_with('systemctl', 'is-active', 'ssh', check=False)

    def test_identity_uses_configured_gateway_topology(self):
        (self.data / 'config.json').write_text(json.dumps({'wg.iface': 'wg-lab', 'awg.active': 'lab'}))
        status = {'connected': True, 'interface': 'mdz0'}
        def run(*args, **kwargs):
            if args[:2] == ('systemctl', 'is-active'):
                return 'active' if args[2] in ('wg-quick@wg-lab', 'awg-quick@lab', 'meduzavpnd') else 'inactive'
            if args[:3] == ('wg', 'show', 'wg-lab'):
                return 'example-peer'
            if args[:2] == ('meduzavpn', 'status'):
                return json.dumps(status)
            self.fail(f'unexpected dependency {args[0]}')
        with patch.object(guard, 'run', run):
            before = guard.identity()
            self.assertEqual(before['interfaces'], ['mdz0', 'lab'])
            self.assertIn('wg-quick@wg-lab', before['units'])
            self.assertIn('peers', before)
            status.update(connected=False, state='connected')
            self.assertEqual(guard.identity()['interfaces'], ['lab'])

    def test_prepare_from_noexec_volume(self):
        volume = Path(os.environ.get('VPNGUARD_NOEXEC_DIR', '/dev/shm'))
        if not volume.is_dir() or not os.access(volume, os.W_OK) or not (
                os.statvfs(volume).f_flag & getattr(os, 'ST_NOEXEC', 0)):
            self.skipTest('requires writable noexec volume')
        real_run = guard.run
        with tempfile.TemporaryDirectory(dir=volume) as stage:
            self.candidate = Path(stage) / 'vpnguard'
            self.candidate.write_text('#!/bin/sh\ncase "$1" in --version) echo 1.0;; --check-network-settings) exit 0;; *) exit 1;; esac\n')
            self.candidate.chmod(0o700)
            with self.assertRaises(PermissionError):
                subprocess.run([str(self.candidate), '--version'], check=True)
            def dispatch(*args, **kwargs):
                if '--version' in args or '--check-network-settings' in args:
                    return real_run(*args, **kwargs)
                return self.command(*args, **kwargs)

            with patch.object(guard, 'BASE', Path(stage) / 'backups'):
                _, job = self.prepare({'net.pinFlows': 'false'}, dispatch)
                self.assertEqual(job['status'], 'installed')

    def test_timer_armed_before_install_and_rollback_restores_files(self):
        directory, job = self.prepare()
        self.assertEqual(self.binary.read_text(), 'candidate')
        (self.data / 'routes.json').write_text('changed')
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network') as restore:
            guard.rollback(directory, job)
            restore.assert_called_once_with({})
        self.assertEqual(self.binary.read_text(), 'previous')
        self.assertEqual((self.data / 'routes.json').read_text(), '{}')
        self.assertEqual(json.loads((directory / 'job.json').read_text())['status'], 'rolled_back')
        self.assertFalse(any('meduzavpnd' in c or 'wg-quick@wg_server' in c for c in self.calls))

    def test_confirmed_job_is_not_rolled_back_by_late_timer(self):
        directory, job = self.prepare()
        job['status'] = 'confirmed'
        with patch.object(guard, 'run') as command:
            guard.rollback(directory, job)
            command.assert_not_called()
        self.assertEqual(self.binary.read_text(), 'candidate')

    def test_sha_mismatch_leaves_current_binary_intact(self):
        with self.assertRaisesRegex(RuntimeError, 'SHA256'):
            guard.prepare(str(self.candidate), '1.0', 'wrong')
        self.assertEqual(self.binary.read_text(), 'previous')

    def test_foreign_rules_are_not_selected(self):
        self.assertIsNone(guard.owned_rule('28814: from all fwmark 0x4d555052 lookup 52807'))
        self.assertIsNone(guard.owned_rule('1101: from 192.168.1.0/24 fwmark 0x11 lookup 101'))
        self.assertIsNotNone(guard.owned_rule('1101: from all fwmark 0x11 lookup 101'))

    def test_network_settings_are_validated_before_install_and_restored(self):
        directory, job = self.prepare({'net.localNetworks': '192.168.1.0/24'})
        self.assertTrue(any('--check-network-settings' in c for c in self.calls))
        self.assertEqual(json.loads((self.data / 'config.json').read_text())['net.localNetworks'], '192.168.1.0/24')
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertEqual(json.loads((self.data / 'config.json').read_text()), {})

    def test_settings_outside_allowlist_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'declared network settings'):
            self.prepare({'web.token': 'must-not-change'})
        self.assertEqual(self.binary.read_text(), 'previous')

    def test_release_rollback_cancels_candidate_route_journal(self):
        directory, job = self.prepare()
        pending = self.data / 'routes-pending.json'
        pending.write_text(json.dumps({'id': '77', 'timer': 'vpnguard-routes-77'}))
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertFalse(pending.exists())
        self.assertTrue((directory / 'route-pending-before-version-rollback.json').exists())
        self.assertIn(('systemctl', 'stop', 'vpnguard-routes-77.timer'), self.calls)

    def test_release_rollback_handles_corrupt_candidate_journal(self):
        directory, job = self.prepare()
        pending = self.data / 'routes-pending.json'
        pending.write_text('{broken')
        with patch.object(guard, 'run', self.command), patch.object(guard, 'restore_network'):
            guard.rollback(directory, job)
        self.assertFalse(pending.exists())
        self.assertEqual(self.binary.read_text(), 'previous')
        self.assertEqual((directory / 'route-pending-before-version-rollback.json').read_text(), '{broken')


if __name__ == '__main__':
    unittest.main()
