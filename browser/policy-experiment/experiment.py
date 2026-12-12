#!/usr/bin/env python3
"""Isolated, interactive browser-policy experiment; no server or credentials."""
import argparse
import datetime
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / '.orbit-dev' / 'policy-experiment'
PREFIX = 'com.side-forge.orbit.experiment.webpolicy'
BROWSERS = {'chrome': 'Google Chrome', 'safari': 'Safari'}
PHASES = {'block': ['example.com'], 'swap': ['example.org'], 'clear': []}
SOURCES = {
    'chrome': 'https://www.chromium.org/administrators/url-blocklist-filter-format/',
    'safari': 'https://developer.apple.com/documentation/devicemanagement/parentalcontrolscontentfilter',
}


def identifier(browser):
    return PREFIX + '.' + browser


def payload(kind, ident, name, **settings):
    return dict(PayloadType=kind, PayloadVersion=1, PayloadIdentifier=ident,
                PayloadUUID=str(uuid.uuid5(uuid.NAMESPACE_URL, ident)).upper(),
                PayloadDisplayName=name, **settings)


def make_profile(browser, phase):
    domains = PHASES[phase]
    ident = identifier(browser)
    if browser == 'chrome':
        content = payload('com.apple.ManagedClient.preferences', ident + '.settings',
                          'Orbit experiment: Chrome URL policy', PayloadContent={
                              'com.google.Chrome': {'Forced': [{'mcx_preference_settings': {
                                  'URLBlocklist': domains,
                              }}]}})
    elif browser == 'safari':
        # This is the macOS parental-controls payload, NOT the iOS BuiltIn
        # com.apple.webcontent-filter payload. Real-browser behavior is unproven.
        content = payload('com.apple.familycontrols.contentfilter', ident + '.settings',
                          'Orbit experiment: Mac parental web filter',
                          restrictWeb=bool(domains), useContentFilter=bool(domains),
                          allowListEnabled=False, filterDenyList=domains)
    else:
        raise ValueError('Unknown browser')
    description = ('Block ' + ', '.join(domains)) if domains else 'Clear this experiment’s block list'
    if browser == 'safari' and domains:
        description += '. Also enables Apple automatic content filtering; may affect other apps'
    return payload('Configuration', ident, 'Orbit TEST — ' + BROWSERS[browser],
                   PayloadScope='System', PayloadOrganization='Orbit experiment',
                   PayloadRemovalDisallowed=False, PayloadDescription=description,
                   PayloadContent=[content])


def write_private(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError('Refusing symlinked output: ' + str(path))
    fd, temp = tempfile.mkstemp(prefix='.orbit-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def prepare(output):
    for browser in BROWSERS:
        for phase in PHASES:
            write_private(output / f'{browser}-{phase}.mobileconfig',
                          plistlib.dumps(make_profile(browser, phase)))
    write_private(output / 'README.txt', instructions().encode())
    launcher = output / 'Run Experiment.command'
    write_private(launcher, (Path(__file__).parent / launcher.name).read_bytes())
    launcher.chmod(0o700)
    return output


def package(output):
    prepare(output)
    path = output.parent / 'Orbit-Browser-Policy-Experiment.zip'
    # Only explicit public test artifacts enter the bundle, never result files.
    names = ['README.txt', 'Run Experiment.command'] + [
        f'{browser}-{phase}.mobileconfig' for browser in BROWSERS for phase in PHASES]
    fd, temp = tempfile.mkstemp(prefix='.orbit-experiment-', dir=path.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(temp, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name in names:
                info = zipfile.ZipInfo('Orbit-Browser-Policy-Experiment/' + name)
                info.create_system = 3
                info.external_attr = (0o100700 if name.endswith('.command') else 0o100600) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, (output / name).read_bytes())
        if path.is_symlink():
            raise ValueError('Refusing symlinked ZIP destination')
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return path


def instructions():
    return '''Orbit browser-policy experiment — Safari and Google Chrome

No MDM, Apple developer account, extension, server, or Orbit token is needed.
Safari's filterDenyList key requires macOS 15.2+. Target: macOS 26.6.2.

Extract the whole ZIP, then double-click Run Experiment.command on the Mac
being tested, inside its logged-in desktop. No Python or Xcode is needed there.
The standalone launcher records observations to results.tsv.
Browser processes are never killed, restarted, or automated through AppleScript.
Normal/private/new-profile checks are observed by YOU, not inferred from files.

1. BASELINE: use the menu to open test sites before installing either profile.
   example.com, www.example.com, example.org and www.example.org must load.
   A network error is inconclusive, not proof of blocking.
2. CHROME BLOCK: install chrome-block.mobileconfig. Approve Orbit TEST — Google
   Chrome in System Settings > General > Device Management. In chrome://policy,
   Reload policies and verify URLBlocklist is mandatory, has status OK, and
   contains example.com. Then test: example.com and www.example.com should block;
   example.org should load. Repeat in an Incognito window and a new profile.
3. CHROME SWAP: install chrome-swap.mobileconfig, replacing the same test profile.
   Keep Chrome running. Observe whether example.com starts loading and example.org
   blocks without restarting or manually reloading policies. Record the delay.
   A manual Reload policies is diagnostic only; record if it was required.
4. CHROME CLEAR: install chrome-clear.mobileconfig. Both sites should load again.
5. REMOVE the Chrome TEST profile, then repeat BLOCK/SWAP/CLEAR for Safari.
   Approve Orbit TEST — Safari. Test normal/private windows and another Safari
   profile. Record if private browsing becomes unavailable. Check whether the
   Safari test profile also affects Chrome. This payload enables Apple's
   automatic content filtering while active; behavior is not limited to our list.
6. REBOOT with a BLOCK profile installed and repeat the browser tests. Keep the
   Mac online: these are public test sites. No Orbit/VPS connection is involved.
7. CLEANUP: remove BOTH Orbit TEST profiles in Device Management, then verify
   both sites load. CLEAR is a test phase, not a substitute for removing profiles.

The Chrome test changes ONLY URLBlocklist. No extension, Guest, Incognito, DNS,
Private Relay, or production Orbit policies are changed. Existing browser/profile
policies and extensions may affect the result. An existing parental-controls
profile may conflict with Safari's test; inspect Device Management first.
Use a disposable account/Mac if necessary. Profiles are system-scoped and can
affect other logged-in accounts. Do not approve the Safari profile if an existing
parental filter must remain untouched. Remove only the two named TEST profiles.

The menu can request removal of ONLY these profile identifiers with sudo profiles:
com.side-forge.orbit.experiment.webpolicy.chrome
com.side-forge.orbit.experiment.webpolicy.safari
If macOS refuses, remove them through Device Management.

Results are local observations, not automated certification. No normal browsing
history, credentials, or page content is collected. See results.tsv (standalone
launcher) or results.json (developer Python tool) for findings.

Documentation:
''' + '\n'.join(SOURCES.values()) + '\n'


def mac_only():
    if sys.platform != 'darwin':
        raise RuntimeError('Opening profiles and browser tests requires macOS.')


def open_settings():
    subprocess.run(['/usr/bin/open', 'x-apple.systempreferences:com.apple.Profiles-Settings.extension'], check=True)


def install(output, browser, phase):
    mac_only()
    version = subprocess.check_output(['/usr/bin/sw_vers', '-productVersion'], text=True).strip()
    if browser == 'safari' and tuple(int(x) for x in version.split('.')[:2]) < (15, 2):
        raise RuntimeError('This Safari experiment requires macOS 15.2 or later.')
    prepare(output)
    print('\nInstalling test profile:', BROWSERS[browser], phase)
    print(make_profile(browser, phase)['PayloadDescription'])
    print('Inspect existing profiles first. This is SYSTEM scope, including other accounts.')
    if input('Open the profile for administrator approval? [y/N] ').strip().lower() != 'y':
        return
    subprocess.run(['/usr/bin/open', str(output / f'{browser}-{phase}.mobileconfig')], check=True)
    open_settings()
    print('Approve the named Orbit TEST profile in Device Management.')
    print('Opening it did NOT install it. Reinstalling another phase should replace the same TEST profile.')
    if browser == 'chrome':
        print('Check chrome://policy for the effective URLBlocklist. Test automatic refresh separately.')


def collect_identifiers(value):
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ('PayloadIdentifier', 'ProfileIdentifier', 'profileIdentifier') and isinstance(item, str):
                found.add(item)
            found.update(collect_identifiers(item))
    elif isinstance(value, list):
        for item in value:
            found.update(collect_identifiers(item))
    return found


def status(system=False):
    mac_only()
    command = ['/usr/bin/profiles', 'show', '-type', 'configuration', '-output', 'stdout']
    if system and os.geteuid() != 0:
        command.insert(0, '/usr/bin/sudo')
    # Never print/export profile bodies: other installed profiles may hold tokens.
    result = subprocess.run(command, stdout=subprocess.PIPE, timeout=60)
    try:
        ids = collect_identifiers(plistlib.loads(result.stdout)) if result.returncode == 0 else None
    except (plistlib.InvalidFileException, ValueError):
        ids = None
    print('Profile inventory:', 'system' if system or os.geteuid() == 0 else 'current user only; use status --system for system profiles')
    for browser in BROWSERS:
        value = 'unknown' if ids is None else ('present' if identifier(browser) in ids else 'not listed in this inventory')
        print(BROWSERS[browser] + ' TEST profile: ' + value)
    print('Installed profiles are not proof of blocking. Verify in the actual browser.')


def remove(browser):
    mac_only()
    print('Remove ONLY:', 'Orbit TEST — ' + BROWSERS[browser])
    if input('Remove this experiment profile? [y/N] ').strip().lower() != 'y':
        return
    command = ['/usr/bin/profiles', 'remove', '-type', 'configuration', '-identifier', identifier(browser)]
    if os.geteuid() != 0:
        command.insert(0, '/usr/bin/sudo')
    result = subprocess.run(command)
    if result.returncode:
        print('Removal could not be confirmed. Remove the named TEST profile in Device Management.')
        open_settings()
    else:
        print('Removal command completed. Verify profile absence and run the browser tests again.')


def cases(phase):
    domains = PHASES.get(phase, [])
    return [(f'{scheme}://{host}', 'blocked' if host.removeprefix('www.') in domains else 'loaded')
            for host in ('example.com', 'www.example.com', 'example.org', 'www.example.org')
            for scheme in ('https',)]


def save_result(output, result):
    path = output / 'results.json'
    # A corrupt report must not silently overwrite earlier observations.
    records = json.loads(path.read_text()) if path.exists() else []
    if not isinstance(records, list):
        raise ValueError('Invalid results.json; preserve it and choose another output directory.')
    records.append(result)
    write_private(path, (json.dumps(records, indent=2) + '\n').encode())


def test_browser(output, browser, phase):
    mac_only()
    print('\nOnly record BLOCKED when the browser shows a policy/content-filter denial.')
    print('A generic connection/DNS/certificate error is inconclusive.')
    context = input('Test context [normal/private/new profile/after reboot]: ').strip() or 'normal'
    if context != 'normal':
        print('Open the requested private window/profile yourself. Paste each printed URL there.')
    batch = cases(phase)
    for index, (url, expected) in enumerate(batch, 1):
        print(f'{index}. {url} — expected: {expected}')
    if context == 'normal':
        result = subprocess.run(['/usr/bin/open', '-a', BROWSERS[browser], *[url for url, _ in batch]])
        if result.returncode:
            print('Could not open browser; test manually or record inconclusive.')
    else:
        subprocess.run(['/usr/bin/pbcopy'], input=('\n'.join(url for url, _ in batch)).encode(), check=True)
        print('All four URLs copied for manual private/profile testing.')
    print('Quick run: HTTPS only. Check the four pages, then enter one combined result.')
    answer = input('y = all match; s = skip; or four codes (b/l/e/s) in page order: ').strip().lower().replace(' ', '')
    while answer not in ('y', 's') and (len(answer) != len(batch) or any(c not in 'bles' for c in answer)):
        answer = input('Enter y, s, or four codes such as bbll: ').strip().lower().replace(' ', '')
    note = input('One optional note for this batch: ').strip()
    for index, (url, expected) in enumerate(batch):
        observed = ('b' if expected == 'blocked' else 'l') if answer == 'y' else ('s' if answer == 's' else answer[index])
        save_result(output, dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            macOS=subprocess.check_output(['/usr/bin/sw_vers', '-productVersion'], text=True).strip(),
            browser=browser, phase=phase, context=context, url=url, expected=expected,
            observed={'b': 'blocked', 'l': 'loaded', 'e': 'inconclusive', 's': 'skipped'}[observed], notes=note))
    print('Recorded observations:', output / 'results.json')


def menu(output):
    mac_only()
    prepare(output)
    print(instructions())
    while True:
        print('\n1 Baseline tests   2 Install BLOCK   3 Install SWAP   4 Install CLEAR')
        print('5 Test browsers    6 Profile status  7 Remove test profile  8 Open files  0 Exit')
        choice = input('Choose: ').strip()
        if choice == '0':
            print('Profiles remain installed until removed. Cleanup: menu option 7 for each browser.')
            return
        try:
            if choice == '6':
                status(system=True)
            elif choice == '8':
                subprocess.run(['/usr/bin/open', str(output)], check=True)
            elif choice in ('1', '2', '3', '4', '5', '7'):
                browser = input('Browser: [c] Chrome / [s] Safari: ').strip().lower()
                browser = {'c': 'chrome', 's': 'safari'}.get(browser)
                if browser is None:
                    print('Choose c or s.'); continue
                if choice == '7':
                    remove(browser)
                elif choice in ('2', '3', '4'):
                    install(output, browser, {'2': 'block', '3': 'swap', '4': 'clear'}[choice])
                else:
                    phase = 'baseline' if choice == '1' else input('Phase [block/swap/clear/removed]: ').strip()
                    if phase not in ('baseline', 'block', 'swap', 'clear', 'removed'):
                        print('Unknown phase.'); continue
                    test_browser(output, browser, phase)
            else:
                print('Choose a menu number.')
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print('Experiment step failed:', error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='menu', choices=['menu', 'prepare', 'package', 'install', 'test', 'status', 'remove'])
    parser.add_argument('--browser', choices=BROWSERS)
    parser.add_argument('--phase', choices=['baseline', 'block', 'swap', 'clear', 'removed'], default='block')
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--system', action='store_true', help='Read system profile inventory; sudo may prompt')
    args = parser.parse_args()
    if args.command in ('install', 'test', 'remove') and not args.browser:
        parser.error('--browser is required for this command')
    if args.command == 'install' and args.phase not in PHASES:
        parser.error('Install phase must be block, swap, or clear')
    if args.command == 'prepare':
        print('Prepared experiment:', prepare(args.output))
    elif args.command == 'package':
        print('Packaged experiment:', package(args.output))
    elif args.command == 'menu':
        menu(args.output)
    elif args.command == 'install':
        install(args.output, args.browser, args.phase)
    elif args.command == 'test':
        test_browser(args.output, args.browser, args.phase)
    elif args.command == 'status':
        status(args.system)
    else:
        remove(args.browser)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print('Experiment failed:', error, file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print('\nStopped. Installed TEST profiles remain until removed in Device Management.')
