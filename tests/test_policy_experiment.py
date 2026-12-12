import contextlib
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('policy_experiment', ROOT / 'browser/policy-experiment/experiment.py')
experiment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(experiment)


class PolicyExperimentTests(unittest.TestCase):
    def test_profiles_are_isolated_replaceable_and_removable(self):
        for browser in experiment.BROWSERS:
            profiles = [experiment.make_profile(browser, phase) for phase in experiment.PHASES]
            self.assertEqual(len({p['PayloadIdentifier'] for p in profiles}), 1)
            self.assertEqual(len({p['PayloadUUID'] for p in profiles}), 1)
            self.assertEqual(len({p['PayloadContent'][0]['PayloadUUID'] for p in profiles}), 1)
            for profile in profiles:
                self.assertTrue(profile['PayloadIdentifier'].startswith(experiment.PREFIX + '.'))
                self.assertEqual(profile['PayloadScope'], 'System')
                self.assertFalse(profile['PayloadRemovalDisallowed'])
                self.assertNotEqual(profile['PayloadIdentifier'], 'com.side-forge.orbit.chrome.configuration')
                plistlib.loads(plistlib.dumps(profile))

    def test_chrome_only_sets_url_blocklist(self):
        for phase, expected in experiment.PHASES.items():
            profile = experiment.make_profile('chrome', phase)
            policy = profile['PayloadContent'][0]['PayloadContent']['com.google.Chrome']['Forced'][0]['mcx_preference_settings']
            self.assertEqual(policy, {'URLBlocklist': expected})
            self.assertNotIn('ExtensionSettings', policy)
            self.assertNotIn('IncognitoModeAvailability', policy)

    def test_safari_uses_mac_payload_and_clear_disables_test_filter(self):
        for phase, expected in experiment.PHASES.items():
            payload = experiment.make_profile('safari', phase)['PayloadContent'][0]
            self.assertEqual(payload['PayloadType'], 'com.apple.familycontrols.contentfilter')
            self.assertEqual(payload['filterDenyList'], expected)
            self.assertEqual(payload['restrictWeb'], bool(expected))
            self.assertEqual(payload['useContentFilter'], bool(expected))
            self.assertFalse(payload['allowListEnabled'])
            self.assertNotIn('FilterType', payload)
            self.assertNotIn('DenyListURLs', payload)

    def test_bundle_has_no_results_credentials_or_python_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'files'
            experiment.prepare(output)
            (output / 'results.json').write_text(json.dumps([{'private': 'observation'}]))
            (output / 'credentials.json').write_text('do not distribute')
            path = experiment.package(output)
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                self.assertEqual(len(names), 8)
                self.assertFalse(any('results' in name or 'credentials' in name for name in names))
                launcher = next(name for name in names if name.endswith('.command'))
                self.assertTrue((archive.getinfo(launcher).external_attr >> 16) & 0o100)
                self.assertNotIn('python3', archive.read(launcher).decode())
                self.assertEqual(len([n for n in names if n.endswith('.mobileconfig')]), 6)
            self.assertEqual((output / 'chrome-block.mobileconfig').stat().st_mode & 0o777, 0o600)

    def test_expected_results_change_with_phase(self):
        for phase in ('baseline', 'clear', 'removed'):
            self.assertTrue(all(verdict == 'loaded' for _, verdict in experiment.cases(phase)))
        for phase, domain in [('block', 'example.com'), ('swap', 'example.org')]:
            blocked = [url for url, verdict in experiment.cases(phase) if verdict == 'blocked']
            self.assertEqual(len(blocked), 2)
            self.assertTrue(all(domain in url for url in blocked))

    def test_install_opens_only_selected_profile_after_consent(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(experiment.sys, 'platform', 'darwin'), \
                mock.patch.object(experiment.subprocess, 'check_output', return_value='26.6.2'), \
                mock.patch.object(experiment.subprocess, 'run') as run, \
                mock.patch('builtins.input', return_value='y'), contextlib.redirect_stdout(io.StringIO()):
            output = Path(directory)
            experiment.install(output, 'safari', 'swap')
            self.assertEqual(run.call_args_list[0].args[0], ['/usr/bin/open', str(output / 'safari-swap.mobileconfig')])
            self.assertEqual(len(run.call_args_list), 2)
            self.assertFalse(any('sudo' in str(call) for call in run.call_args_list))

    def test_install_rejects_old_safari_and_cancel_does_not_open_anything(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(experiment.sys, 'platform', 'darwin'), \
                mock.patch.object(experiment.subprocess, 'check_output', return_value='15.1'), \
                mock.patch.object(experiment.subprocess, 'run') as run, contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                experiment.install(Path(directory), 'safari', 'block')
            run.assert_not_called()
            with mock.patch('builtins.input', return_value='n'):
                experiment.install(Path(directory), 'chrome', 'block')
            run.assert_not_called()

    def test_cleanup_targets_only_the_chosen_experiment(self):
        with mock.patch.object(experiment.sys, 'platform', 'darwin'), \
                mock.patch.object(experiment.os, 'geteuid', return_value=501), \
                mock.patch.object(experiment.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as run, \
                mock.patch('builtins.input', return_value='y'), contextlib.redirect_stdout(io.StringIO()):
            experiment.remove('chrome')
            self.assertEqual(run.call_args.args[0], ['/usr/bin/sudo', '/usr/bin/profiles', 'remove',
                '-type', 'configuration', '-identifier', experiment.identifier('chrome')])
            self.assertNotIn('-all', run.call_args.args[0])

    def test_diagnostics_never_print_other_profile_contents(self):
        raw = plistlib.dumps({'_computerlevel': [dict(ProfileIdentifier=experiment.identifier('chrome'), secret='DO-NOT-PRINT')]})
        output = io.StringIO()
        with mock.patch.object(experiment.sys, 'platform', 'darwin'), \
                mock.patch.object(experiment.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0, stdout=raw)), \
                contextlib.redirect_stdout(output):
            experiment.status()
        self.assertIn('TEST profile: present', output.getvalue())
        self.assertNotIn('DO-NOT-PRINT', output.getvalue())
        self.assertIn('not proof', output.getvalue())

    def test_browser_batch_uses_one_combined_result_and_one_browser_launch(self):
        for answer, expected in [('y', ['blocked', 'blocked', 'loaded', 'loaded']),
                                 ('bels', ['blocked', 'inconclusive', 'loaded', 'skipped'])]:
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(experiment.sys, 'platform', 'darwin'), \
                    mock.patch.object(experiment.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as run, \
                    mock.patch.object(experiment.subprocess, 'check_output', return_value='26.6.2'), \
                    mock.patch('builtins.input', side_effect=['', answer, '']) as prompt, \
                    contextlib.redirect_stdout(io.StringIO()):
                experiment.test_browser(Path(directory), 'chrome', 'block')
                self.assertEqual(prompt.call_count, 3)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(len(run.call_args.args[0]), 7)
                records = json.loads((Path(directory) / 'results.json').read_text())
                self.assertEqual([r['observed'] for r in records], expected)

    def test_launchers_have_valid_shell_syntax(self):
        subprocess.run(['bash', '-n', str(ROOT / 'dev/Test Browser Policies.command'),
                        str(ROOT / 'browser/policy-experiment/Run Experiment.command')], check=True)


if __name__ == '__main__':
    unittest.main()
