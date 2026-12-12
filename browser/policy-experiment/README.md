# Native browser-policy experiment

This tests whether macOS can enforce Orbit's website list in Chrome and Safari
without browser extensions, MDM, or a custom Network Extension. It is an
experiment, not a production enforcement feature. The target Mac runs macOS
26.6.2. The Safari profile keys require macOS 15.2 or later.

## Easiest way

Build the standalone bundle on the development Mac:

```bash
python3 browser/policy-experiment/experiment.py package
```

Copy `.orbit-dev/Orbit-Browser-Policy-Experiment.zip` to the test Mac. Extract the
**whole ZIP**, then double-click **Run Experiment.command**. No Python, Xcode,
Apple developer account, MDM enrollment, or Orbit tokens are needed on that Mac.
If macOS blocks the unsigned launcher, review it and use the normal system
approval procedure; do not disable Gatekeeper.

The launcher generates no system changes until you select an installation or
removal action. Administrator approval in Device Management cannot be bypassed
by a local installation script. Run from the logged-in desktop, not over SSH.

On the development Mac, an alternative interactive interface is:

```bash
bash 'dev/Test Browser Policies.command'
```

## Run the experiment

Test one browser/profile at a time so the source of blocking is clear:

Each test opens four HTTPS pages together and asks for **one combined result**:
enter `y` if all match, or four codes such as `bbll`. There are no per-page
prompts. HTTP variants are outside this quick test.

1. **Baseline:** select option 1. Both `example.com` and `example.org`, their
   `www` subdomains over HTTPS must load first. Unexpected failures
   mean the baseline is inconclusive; inspect existing restrictions first.
2. **Block:** option 2 opens the chosen browser's test profile for approval.
   In System Settings > General > Device Management, approve **Orbit TEST —
   Google Chrome** or **Orbit TEST — Safari**. Then option 5 records browser
   observations: `example.com` should block; `example.org` should still load.
3. **Swap:** option 3 replaces the same test profile with an `example.org` block.
   Keep the browser running. Test whether the original domain unblocks and the
   new one blocks automatically. Record the delay. Do not manually reload Chrome
   policies or restart the browser until checking automatic refresh; report if
   either was needed. This replacement still requires manual profile approval.
4. **Clear:** option 4 replaces the test profile with an empty list and disables
   the Safari experiment's filtering settings. Both sites should load again.
5. Repeat in **private windows and another browser profile**. Open those windows
   yourself; the launcher copies all four test URLs for pasting. If the mode is
   unavailable, record that explicitly as inconclusive with a note.
6. Reinstall **Block**, reboot, and test again. Keep internet access to the public
   test sites. No Orbit server is involved, so this tests persistence without VPS
   dependency rather than trying to load websites with all networking disabled.
7. **Remove:** option 7 targets only the selected experiment profile. Do this for
   both browsers. If macOS refuses command-line removal, the launcher opens Device
   Management for removal by an administrator. Verify the two test profiles are
   absent and both sites load again.

For Chrome, inspect `chrome://policy`: `URLBlocklist` should be mandatory, Status
OK, with the expected list. A profile file on disk or an installed-profile record
does not establish browser enforcement. A connection error, DNS error, or failed
test-site response is not a successful blocking result: look for the browser's
policy/content-filter denial.

The standalone bundle saves timestamps, the macOS version, test URL, phase,
browser/context, expected/observed result, and your notes to `results.tsv`.
The Python interface saves equivalent observations in `results.json`.
Neither uploads results or reads browsing history, tokens, or page contents.
The packaging command excludes observations and all other files from the ZIP.

## Scope and side effects

- Profiles have system scope and can affect other accounts. They have separate
  identifiers under `com.side-forge.orbit.experiment.webpolicy.*`. Block, swap,
  and clear phases retain stable IDs/UUIDs for replacement. No production Orbit
  profile is removed or directly modified.
- Chrome testing sets **only `URLBlocklist`**. It leaves Guest, Incognito, DNS,
  Private Relay, extension installation, and other policy keys alone. Other
  policy sources, especially `URLAllowlist`, can affect the result.
- Safari testing uses **`com.apple.familycontrols.contentfilter`**, with
  `restrictWeb`, `useContentFilter`, and `filterDenyList`. It deliberately does
  **not** use the iOS `com.apple.webcontent-filter` BuiltIn payload. Enabling this
  test also enables Apple's automatic content filtering. Its reach into Chrome
  or other applications, subdomain matching, and effect on private browsing need
  direct observation. Do not install over an existing parental filter that must
  stay untouched: this payload can conflict with that configuration.
- The test cannot guarantee isolation from an existing extension or other
  filter. Record enabled filtering sources, verify the native policy where
  possible, and prove that removal restores the baseline. Cross-browser effects
  should be tested with only one experiment profile installed.
- The experiment does not prove unattended remote updates. Each manual profile
  replacement needs approval. If enforcement works, MDM delivery is a separate
  next experiment. Existing already-open pages may remain visible.
- It does not test all subdomains or lookalike-domain boundary behavior: `www`
  coverage is only one subdomain case. Those need controlled test hosts later.

## Developer commands

```bash
python3 browser/policy-experiment/experiment.py prepare
python3 browser/policy-experiment/experiment.py install --browser chrome --phase block
python3 browser/policy-experiment/experiment.py test --browser chrome --phase block
python3 browser/policy-experiment/experiment.py status --system
python3 browser/policy-experiment/experiment.py remove --browser chrome
python3 -m unittest discover -s tests -p test_policy_experiment.py -v
```

System diagnostics parse profile inventory in memory and print only the
experiment's presence, avoiding disclosure of credentials in other profiles.

References:

- [Apple parental-controls content-filter payload](https://developer.apple.com/documentation/devicemanagement/parentalcontrolscontentfilter)
- [Apple payload schema](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.familycontrols.contentfilter.yaml)
- [Chrome URL filter syntax](https://www.chromium.org/administrators/url-blocklist-filter-format/)
