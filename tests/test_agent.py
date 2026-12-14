import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

@unittest.skipUnless(sys.platform == 'darwin' and shutil.which('swiftc'), 'Requires macOS and Swift')
class AgentValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.binary = str(Path(cls.tmp.name) / 'agent')
        subprocess.run(['swiftc', '-module-cache-path', str(Path(cls.tmp.name) / 'modules'),
                        'agent/main.swift', '-framework', 'Security', '-o', cls.binary], check=True, capture_output=True)

        # Exercise the production enforcement function without installing a daemon.
        harness = Path(cls.tmp.name) / 'main.swift'
        source = Path('agent/main.swift').read_text().split('if CommandLine.arguments.contains("--check-schedule")')[0]
        harness.write_text(source + r'''
let p = try decoder.decode(Policy.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
try p.validate()
if CommandLine.arguments.contains("--fresh-quota") { trustedTime = (Date(), continuousUptime()); lastQuotaSyncUptime = continuousUptime() }
if let index = CommandLine.arguments.firstIndex(of: "--website-mode") {
    let date = ISO8601DateFormatter().date(from: CommandLine.arguments[index + 1])
    print(p.chromePolicy(now: date)["mode"] as? String ?? "")
} else if CommandLine.arguments.contains("--browser-health") {
    let pid: Int32 = 99
    precondition(!blockedByBrowserHealth(pid: pid, shouldBlock: true))
    browserGraceStarted = ProcessInfo.processInfo.systemUptime - 31
    precondition(blockedByBrowserHealth(pid: pid + 1, shouldBlock: true))
    precondition(browserHealth == "chromeBlocked")
    precondition(!blockedByBrowserHealth(pid: pid, shouldBlock: false))
    browserLocked = false
    browserVerified[pid] = ProcessInfo.processInfo.systemUptime
    precondition(!blockedByBrowserHealth(pid: pid, shouldBlock: true) && browserHealth == "protected")
    browserProfilePresent = false
    precondition(blockedByBrowserHealth(pid: pid, shouldBlock: true) && browserHealth == "profileMissing")
    print("ok")
} else if CommandLine.arguments.contains("--identifiers") {
    print(blockedAppIdentifiers(p).sorted().joined(separator: ","))
} else {
    print(enforce(p, dryRun: CommandLine.arguments.contains("--dry-run")))
}
''')
        cls.harness = str(Path(cls.tmp.name) / 'enforce-once')
        subprocess.run(['swiftc', '-module-cache-path', str(Path(cls.tmp.name) / 'modules'),
                        str(harness), '-framework', 'Security', '-o', cls.harness], check=True, capture_output=True)

        # Inject a missing executable to exercise every failed-launch cleanup
        # without needing process inspection permissions or killing any apps.
        resource_harness = Path(cls.tmp.name) / 'resource-check.swift'
        failed_source = source.replace('URL(fileURLWithPath: "/bin/ps")',
                                       'URL(fileURLWithPath: "/nonexistent-orbit-fd-fixture")')
        resource_harness.write_text(failed_source + r'''
func openDescriptors() -> Int {
    (0..<getdtablesize()).reduce(0) { $0 + (fcntl($1, F_GETFD) == -1 ? 0 : 1) }
}
let fixturePolicy = try decoder.decode(Policy.self, from: Data(#"{"schemaVersion":1,"revision":1,"apps":[{"name":"Fixture","bundleId":"org.orbit.fd.fixture","blocked":true}]}"#.utf8))
let baseline = openDescriptors()
for _ in 0..<200 {
    // Deliberately no autorelease pool: pipe cleanup must work independently.
    precondition(enforce(fixturePolicy, development:true, dryRun:true) == "Cannot enumerate processes")
}
print("\(baseline) \(openDescriptors())")
''')
        cls.resources = str(Path(cls.tmp.name) / 'resource-check')
        subprocess.run(['swiftc', '-module-cache-path', str(Path(cls.tmp.name) / 'modules'),
                        str(resource_harness), '-framework', 'Security', '-o', cls.resources], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, mode, payload, valid):
        path = Path(self.tmp.name) / 'input.json'
        path.write_text(json.dumps(payload))
        result = subprocess.run([self.binary, mode, str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)

    def test_failed_process_scans_do_not_leak_file_descriptors(self):
        result = subprocess.run([self.resources], check=True, capture_output=True, text=True, timeout=20)
        before, after = map(int, result.stdout.split())
        self.assertEqual(after, before, 'Failed process scans must close pipes even without an autorelease pool')

    def test_settings_validation_before_install(self):
        for url, valid in [('https://example.com', True), ('https://example.com/', True),
                           ('http://example.com', False), ('https://example.com/path', False),
                           ('https://user:password@example.com', False), ('https://example.com?q=x', False)]:
            self.check('--check-settings', dict(serverURL=url, deviceToken='a' * 40), valid)
        self.check('--check-settings', dict(serverURL='https://example.com', deviceToken='a' * 40 + '\n'), False)

    def test_development_options_are_explicit(self):
        for arguments in [['--enforce'], ['--poll-seconds', '1'], ['--dev', '--poll-seconds', '0'], ['--dev', '--poll-seconds', 'nan']]:
            result = subprocess.run([self.binary, *arguments], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn('Usage:', result.stderr)

    def test_installer_can_compare_json_server_origins_without_exposing_tokens(self):
        path = Path(self.tmp.name) / 'settings.json'
        for url in ['https://orbit.side-forge.com', 'https://ORBIT.side-forge.com:443/']:
            path.write_text(json.dumps(dict(serverURL=url, deviceToken='d' * 40)))
            result = subprocess.run([self.binary, '--print-server-origin', str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), 'https://orbit.side-forge.com')
            self.assertNotIn('d' * 40, result.stdout + result.stderr)

    def test_development_rejects_http_beyond_loopback(self):
        state = Path(self.tmp.name) / 'invalid-server'
        state.mkdir(exist_ok=True)
        (state / 'settings.json').write_text(json.dumps(dict(serverURL='http://example.com', deviceToken='a' * 40)))
        result = subprocess.run([self.binary, '--dev', '--state-dir', str(state)], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn('Invalid or missing Orbit settings', result.stderr)

    def test_policy_validation(self):
        base = dict(schemaVersion=1, revision=1, apps=[])
        self.check('--check-policy', base, True)
        self.check('--check-policy', dict(base, revision=2**53), False)
        for identifier, name, valid in [('com.operasoftware.Opera', 'Opera', True),
                                        ('com.apple.Safari', 'Safari', True),
                                        ('com.apple.Safari.helper', 'Safari helper', False),
                                        ('COM.APPLE.Finder', 'Finder', False),
                                        ('com.side-forge.orbit.agent', 'Orbit', False),
                                        ('com.apple.finder', 'Finder', False),
                                        ('com.example.app', '   ', False)]:
            self.check('--check-policy', dict(base, apps=[dict(name=name, bundleId=identifier, blocked=True)]), valid)

    def test_domain_policy_validation(self):
        base = dict(schemaVersion=1, revision=1, apps=[])
        self.check('--check-policy', dict(base, blockedDomains=['instagram.com', 'xn--bcher-kva.example']), True)
        for domains in [None, ['Instagram.com'], ['example.com\n'], ['127.0.0.1'], ['0x7f.0x1'], ['*.example.com'], ['example.com'] * 2]:
            self.check('--check-policy', dict(base, blockedDomains=domains), False)

    def test_canonical_per_app_schedules_enforce_without_derived_fields(self):
        identifier = 'com.example.fixture'
        app = dict(name='Fixture', bundleId=identifier, blocked=False)
        rule = dict(schedule=dict(enabled=True, start='21:00', end='07:00'), minutes=None)
        policy = dict(schemaVersion=1, revision=1, apps=[app], appRules={identifier: rule})
        path = Path(self.tmp.name) / 'scheduled.json'
        def blocked():
            path.write_text(json.dumps(policy))
            result = subprocess.run([self.harness, str(path), '--identifiers'], capture_output=True, text=True, check=True)
            return result.stdout.strip()
        self.assertEqual(blocked(), identifier, 'Missing trusted time must fail closed for canonical schedules')
        rule['schedule']['enabled'] = False
        policy['schedule'] = dict(enabled=True, start='21:00', end='07:00')
        self.assertEqual(blocked(), '', 'Explicit disabled per-app schedule overrides the global schedule')
        rule['minutes'] = 30
        self.assertEqual(blocked(), identifier, 'Missing quota state must fail closed')
        rule['minutes'] = None
        app['blocked'] = True
        policy['overrides'] = {identifier: '2099-01-01T00:00:00.000Z'}
        self.assertEqual(blocked(), identifier, 'An explicit block must survive a temporary allowance')

    def test_updated_quota_limits_block_and_unblock(self):
        import datetime
        bid = 'com.example.limited'
        day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        path = Path(self.tmp.name) / 'quota-update.json'
        for per_app in [False, True]:
            for minutes, blocked in [(20,True),(45,False),(15,True)]:
                state = dict(enabled=True,bundleId=bid,usedSeconds=1800,
                    limitSeconds=minutes*60,exceeded=1800>=minutes*60,monitoringFresh=True,day=day)
                policy = dict(schemaVersion=1,revision=5,enforcementTimeZone='UTC',
                    apps=[dict(name='Limited',bundleId=bid,blocked=False)])
                if per_app:
                    policy.update(appRules={bid:dict(schedule=dict(enabled=False,start='21:00',end='07:00'),minutes=minutes)},appQuotaStates={bid:state})
                else:
                    policy.update(quota=dict(enabled=True,bundleId=bid,minutes=minutes),quotaState=state)
                path.write_text(json.dumps(policy))
                result = subprocess.check_output([self.harness,str(path),'--identifiers','--fresh-quota'],text=True).strip()
                self.assertEqual(result,bid if blocked else '',(per_app,minutes))

    def test_website_schedule_with_override_and_untrusted_time(self):
        path = Path(self.tmp.name) / 'website-policy.json'
        website = dict(schoolDomains=['school.example'],
                       schedule=dict(enabled=True, start='08:00', end='15:00'),
                       override=dict(mode='afterSchool', until='2030-02-01T18:00:00Z'),
                       blockOnFailure=True)
        path.write_text(json.dumps(dict(schemaVersion=1, revision=1, apps=[],
                                        enforcementTimeZone='America/Los_Angeles', websitePolicy=website)))
        for instant, expected in [('2030-02-01T17:00:00Z', 'afterSchool'),
                                  ('2030-02-01T18:00:00Z', 'school'),
                                  ('2030-02-01T23:00:00Z', 'afterSchool'),
                                  ('untrusted', 'school')]:
            actual = subprocess.check_output([self.harness, str(path), '--website-mode', instant], text=True)
            self.assertEqual(actual.strip(), expected)

    def test_manual_mode_blocks_selected_apps_even_with_app_allowance(self):
        path = Path(self.tmp.name) / 'mode-policy.json'
        bid = 'com.roblox.RobloxPlayer'
        mode = dict(id='school', name='School', allowOnly=True, allowDomains=['school.example'],
                    blockDomains=[], blockApps=[bid], schedule=dict(enabled=False, start='08:00', end='15:00'))
        modes = dict(modes=[mode], manualMode='school', blockOnFailure=True)
        policy = dict(schemaVersion=1, revision=1, apps=[dict(name='Roblox', bundleId=bid, blocked=False)],
                      enforcementTimeZone='UTC', overrides={bid: '2099-01-01T00:00:00.000Z'}, modePolicy=modes)
        path.write_text(json.dumps(policy))
        actual = subprocess.check_output([self.harness, str(path), '--identifiers', '--fresh-quota'], text=True)
        self.assertEqual(actual.strip(), bid)
        modes['manualMode'] = None
        path.write_text(json.dumps(policy))
        actual = subprocess.check_output([self.harness, str(path), '--identifiers', '--fresh-quota'], text=True)
        self.assertEqual(actual.strip(), '')

    def test_custom_mode_schedule_uses_priority_and_manual_override(self):
        path = Path(self.tmp.name) / 'mode-schedule.json'
        schedule = dict(enabled=True, start='08:00', end='15:00')
        school = dict(id='school', name='School', allowOnly=True, allowDomains=['school.example'],
                      blockDomains=[], blockApps=[], schedule=schedule)
        homework = dict(school, id='homework', name='Homework',
                        schedule=dict(enabled=True, start='14:00', end='17:00'))
        fallback = dict(school, id='afterSchool', name='After School',
                        schedule=dict(schedule, enabled=False))
        modes = dict(modes=[school, homework, fallback], manualMode=None, blockOnFailure=False)
        policy = dict(schemaVersion=1, revision=1, apps=[], enforcementTimeZone='UTC', modePolicy=modes)
        for instant, manual, expected in [('2030-02-01T14:30:00Z', None, 'school'),
                                           ('2030-02-01T15:30:00Z', None, 'homework'),
                                           ('2030-02-01T18:00:00Z', None, 'afterSchool'),
                                           ('2030-02-01T14:30:00Z', 'homework', 'homework')]:
            modes['manualMode'] = manual
            path.write_text(json.dumps(policy))
            actual = subprocess.check_output([self.harness, str(path), '--website-mode', instant], text=True)
            self.assertEqual(actual.strip(), expected)

    def test_browser_health_grace_spans_relaunches_and_missing_profile_blocks(self):
        path = Path(self.tmp.name) / 'health-policy.json'
        path.write_text(json.dumps(dict(schemaVersion=1, revision=1, apps=[])))
        actual = subprocess.check_output([self.harness, str(path), '--browser-health'], text=True)
        self.assertEqual(actual.strip(), 'ok')

    def test_schedule_rejects_signed_or_non_ascii_hours(self):
        for start in ['+1:00', '-0:00', '21:00\n', '٢١:00']:
            self.check('--check-policy', dict(schemaVersion=1, revision=1, apps=[],
                schedule=dict(enabled=True, start=start, end='07:00')), False)

    def test_signed_renamed_process_is_killed_only_when_blocked(self):
        identifier = 'org.orbittest.fixture.' + uuid.uuid4().hex
        source = Path(self.tmp.name) / 'fixture.c'
        source.write_text('#include <unistd.h>\nint main(void) { for (;;) sleep(1); }\n')
        fixture = Path(self.tmp.name) / 'renamed-application'
        subprocess.run(['clang', str(source), '-o', str(fixture)], check=True, capture_output=True)
        subprocess.run(['codesign', '--force', '--sign', '-', '--identifier', identifier, str(fixture)], check=True, capture_output=True)
        child = subprocess.Popen([str(fixture)])
        try:
            path = Path(self.tmp.name) / 'enforce.json'
            def scan(blocked):
                path.write_text(json.dumps(dict(schemaVersion=1, revision=1, apps=[dict(name='Fixture', bundleId=identifier, blocked=blocked)])))
                result = subprocess.run([self.harness, str(path)], check=True, capture_output=True, text=True)
                if blocked:
                    self.assertIn('Sent SIGKILL to ' + identifier, result.stdout)
                else:
                    self.assertEqual(result.stdout.strip(), '')
            scan(False)
            self.assertIsNone(child.poll(), 'Allowed process should remain running')
            scan(True)
            self.assertEqual(child.wait(timeout=5), -9, 'Signed matching process should receive SIGKILL')
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()

    def test_process_regex_matches_executable_and_respects_block_switch(self):
        executable_name = 'OrbitRegexFixture-' + uuid.uuid4().hex
        fixture = Path(self.tmp.name) / executable_name
        shutil.copy('/bin/sleep', fixture)
        child = subprocess.Popen([str(fixture), '30'])
        try:
            path = Path(self.tmp.name) / 'regex-policy.json'
            app = dict(name='Regex fixture', bundleId='org.orbit.process-regex.' + uuid.uuid4().hex,
                       processRegex=executable_name + '$', blocked=False)
            for blocked in (False, True):
                app['blocked'] = blocked
                path.write_text(json.dumps(dict(schemaVersion=1, revision=1, apps=[app])))
                output = subprocess.check_output([self.harness, str(path), '--dry-run'], text=True)
                self.assertEqual(f'Would stop Regex fixture (process regex match) (PID {child.pid})' in output, blocked)
            app['processRegex'] = '['
            self.check('--check-policy', dict(schemaVersion=1, revision=1, apps=[app]), False)
        finally:
            child.terminate()
            child.wait()
