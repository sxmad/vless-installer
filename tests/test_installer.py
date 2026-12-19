"""Offline lifecycle tests with real loopback Xray processes and a stand-in for PID 1."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from urllib.parse import urlparse, parse_qs
import uuid

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'install.sh').read_text().split("<<'PYTHON'\n")[1].split("\nPYTHON\n")[0]


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.app = dict(__name__='test', SOURCE=SOURCE)
        exec(compile(SOURCE, 'vless', 'exec'), self.app)
        for path in ('DIR', 'CORE', 'UNIT', 'COMMAND', 'CONFIG', 'SERVER'):
            self.app[path] = self.tmp / self.app[path].relative_to('/')
            if path in ('UNIT', 'CORE', 'COMMAND'):
                self.app[path].parent.mkdir(exist_ok=True, parents=True)
        self.app.update(system=self.system)
        self.enabled = False
        self.proc = None
        self.addCleanup(self.stop)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=5)
            self.proc = None

    def system(self, action, *args, **kw):
        if action == 'is-active':
            return self.proc and self.proc.poll() is None
        if action == 'is-enabled':
            return self.enabled
        if action == 'enable':
            self.enabled = True
        if action in ['disable', 'stop', 'restart']:
            self.stop()
        if action == 'disable':
            self.enabled = False
        if action in ['restart', 'start']:
            config = json.loads(self.app['SERVER'].read_text())
            config['inbounds'][0]['listen'] = '127.0.0.1'
            self.proc = subprocess.Popen([self.app['CORE'], 'run', '-c', 'stdin:'],
                                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            self.proc.stdin.write(json.dumps(config).encode())
            self.proc.stdin.close()
        return True

    def call(self, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            self.app['install'](self.app['parse'](list(args)), self.app['installed']())
        return self.app['read_config'](self.app['CONFIG'])

    def test_reject_invalid_parameters(self):
        for args in [['uninstall'], ['reinstall'], ['--port', '0'], ['--port', '65536'],
                     ['--add-uuid', '123456'], ['remove-user'], ['--add-uuid', str(uuid.uuid4()) + ','],
                     ['-bad.example.com'], ['a/b.example.com'], ['256.0.0.1'], ['links', '--port', '443']]:
            with self.assertRaises((ValueError, SystemExit)), contextlib.redirect_stderr(io.StringIO()):
                self.app['parse'](args)
        self.assertEqual(self.app['sni']({'host': '192.0.2.2'}), 'node.invalid')

    def test_port_defaults_and_preview(self):
        self.assertEqual(self.app['DEFAULT_PORT'], 443)
        def preview(*args):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.app['main'](['node.example.com', '--dry-run', *args])
            return output.getvalue().strip()
        self.assertTrue(preview().endswith('TCP 443'))
        self.assertTrue(preview('--port', '8443').endswith('TCP 8443'))
        self.assertTrue(preview('--restore', 'config.json').endswith('TCP (saved)'))
        self.app['DIR'].mkdir(parents=True)
        self.assertTrue(preview().endswith('TCP (saved)'))
        self.assertTrue(preview('--port', '443').endswith('TCP 443'))

    def test_corrupt_download_and_foreign_files(self):
        bad = self.tmp / 'invalid.zip'
        bad.write_bytes(b'wrong')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.call('node.example.com', '--core-zip', str(bad), '--port', str(self.app['free_port']()))
        self.assertFalse(self.app['UNIT'].exists())
        self.app['UNIT'].write_text('Different unit')
        with self.assertRaisesRegex(ValueError, 'Unmanaged'):
            self.app['installed']()

    def test_link_labels_use_only_the_configured_host(self):
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        for host in ("hk0.mofatizi.com", "192.0.2.10", longest):
            cfg = dict(host=host, port=65535, public_key="a" * 43, short_id="b" * 16)
            uri = self.app["node_link"](cfg, str(uuid.uuid4()))
            self.assertEqual(urlparse(uri).fragment, host)
            self.assertTrue(self.app["qr_matrix"](uri))

    def test_qr_versions(self):
        for size, width in [(271, 65), (272, 73), (368, 85), (521, 105), (859, 113)]:
            grid = self.app['qr_matrix']('x' * size)
            self.assertEqual(len(grid), width)
            self.assertNotIn(None, [x for line in grid for x in line])
            self.assertTrue(self.app['png'](grid).startswith(b'\x89PNG'))

    @unittest.skipUnless(os.environ.get('XRAY_ZIP'), 'Set XRAY_ZIP to run live Xray checks')
    def test_real_lifecycle(self):
        app = self.app
        user = str(uuid.uuid4())
        p = str(app['free_port']())
        original = self.call('node.example.com', '--core-zip', os.environ['XRAY_ZIP'],
                             '--port', p, '--add-uuid', user + ',' + user)
        self.assertEqual(len(original['users']), 2)
        first_pid = self.proc.pid
        self.assertEqual(self.call('node.example.com'), original)
        self.assertEqual(self.proc.pid, first_pid)
        links = (app['DIR'] / 'links.txt').read_text().splitlines()
        self.assertEqual([urlparse(uri).fragment for uri in links], [original['host']] * 2)
        link = links[1]
        self.assertEqual(urlparse(link).username, user)
        self.assertEqual(int(p), urlparse(link).port)
        params = parse_qs(urlparse(link).query)
        for key, expected in [('flow', 'xtls-rprx-vision'), ('fp', 'chrome'), ('security', 'reality'),
                              ('sni', original['host']), ('sid', original['short_id']), ('pbk', original['public_key'])]:
            self.assertEqual(params[key], [expected])
        self.assertNotIn(original['private_key'], link)
        for path in app['DIR'].iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(app['COMMAND'].read_text(), SOURCE)
        subprocess.run([app['COMMAND'], '--help'], check=True, stdout=subprocess.DEVNULL)
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', 0))
            busy.listen()
            with self.assertRaisesRegex(ValueError, 'Cannot bind TCP'):
                self.call('--port', str(busy.getsockname()[1]))
        self.assertEqual(self.proc.pid, first_pid)
        # Failed post-start validation must restore the last working node.
        check = app['check_running']
        app['check_running'] = lambda cfg: self.fail('simulated failure')
        with self.assertRaisesRegex(AssertionError, 'simulated failure'):
            self.call('add-user')
        app['check_running'] = check
        self.assertEqual(app['read_config'](app['CONFIG']), original)
        check(original)
        moved = self.call('--port', str(app['free_port']()))
        self.assertEqual(dict(moved, port=int(p)), original)
        self.assertEqual(self.call('reinstall', '--yes'), moved)
        self.assertEqual(len(self.call('add-user')['users']), 3)
        self.assertEqual(len(self.call('remove-user', user)['users']), 2)
        self.assertFalse((app['DIR'] / 'vless-3.png').exists())
        saved = self.tmp / 'saved.json'
        saved.write_text(json.dumps(original))
        app['uninstall']()
        self.assertFalse(app['installed']())
        restored = self.call('192.0.2.3', '--restore', str(saved), '--core-zip', os.environ['XRAY_ZIP'])
        self.assertEqual(restored['users'], original['users'])
        self.assertEqual(restored['private_key'], original['private_key'])
        extra = app['DIR'] / 'keep'
        extra.touch()
        app['uninstall']()
        self.assertTrue(extra.exists())
        self.assertFalse(app['CORE'].exists())
        self.assertFalse(app['COMMAND'].exists())


if __name__ == '__main__':
    unittest.main()
