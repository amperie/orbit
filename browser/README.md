# Browser enforcement deployment notes

## Managed Chrome website modes

The initial server rollout is live. Custom modes require the updated server,
Mac daemon, and version `0.3.1` under the existing Web Store listing. Verification from the target Mac’s standard account is separate
from the automated Chrome smoke test.

Build the universal Mac installer and separate Chrome Web Store update:

```sh
bash packaging/build.sh
```

Upload `Orbit-Chrome-WebStore.zip` to the **existing** listing to keep its extension
ID. Deploy the compatible server before updating the target Mac. Run
`Install Orbit.command` and provide the published ID and distinct DEVICE,
ACTIVITY, and BROWSER credentials. The installer sets up the signed-service
binaries, the machine-level native messaging registration, and the Chrome
configuration profile. Terminal installs can supply credentials through
`--cli --user TARGET --credentials-stdin` as described in
[packaging/README.txt](../packaging/README.txt). Approve the generated profile
in System Settings > General > Device Management, including when upgrading a
previous profile. An MDM service can deliver the profile on an enrolled Mac.

In **Websites → Edit modes**, add named modes with allowed and blocked
domains, apps to block, and a daily schedule or manual selection. The
allowlist takes precedence over the blocklist. With **Allow only listed
sites**, all other web navigation is denied. Existing School settings and
After School blocked domains populate the initial editor, and School
includes any Roblox player and menu-bar entries in Apps. The first save
or manual selection saves the new mode configuration.

Tap a mode to hold it until another is selected or the same button is
tapped again. In automatic operation the first scheduled match wins. After
School is the default outside schedules when present. The daemon caches
policy, resolves the active mode and its app blocks, and publishes a local
Chrome snapshot. Chrome applies the rules and closes disallowed tabs. Check
each existing Chrome profile on the target Mac.

The server's legacy browser endpoint stays available for older extension
installs. The new local policy channel is enabled by the updated managed Chrome
profile. The browser token carries no parent or daemon privileges.

### Target Mac acceptance

1. In the standard account, verify the Orbit profile requires administrator
   credentials to remove. In `chrome://policy` confirm the mandatory machine
   policies and in `chrome://extensions` confirm Orbit cannot be disabled or
   removed. Verify Guest and Incognito are unavailable.
2. Switch modes with an allowed school tab and a disallowed site already open.
   Check that the disallowed tab closes, that a new request to that site is
   blocked, and that an actual school login and assignment work. Test the
   After School blocklist, browser restart, and a schedule transition with the
   VPS disconnected.
3. Confirm the dashboard reports the applied mode. In a test setup, exercise
   a failed Chrome health check with enforcement off. Enable **Block Chrome if
   website protection fails** only after healthy acknowledgements work on the
   target Mac. Repeat the failure and verify Chrome closes. Restore the profile
   or extension, then use **Retry Chrome protection** and reopen Chrome after the
   Mac receives the policy. An ordinary saved policy change also releases
   the previous lockout and opens a new verification window.

Health checks verify the system profile identifier and accept rule and tab
cleanup acknowledgements for the current policy epoch only from the installed
native host under signed Google Chrome. The dashboard's confirmed state is
based on browser rule readback. The navigation check above independently
verifies blocking on the target Mac. Confirmation is per Chrome process;
check every existing Chrome profile during rollout.

## Safari
Run `bash browser/safari/build-project.sh` on a Mac with Xcode. Sign the
generated containing app and extension using an Apple developer identity,
install the app, then enable the extension for the required Safari profiles.
The WebExtension engine is shared, but **Safari support for the managed
extension configuration and runtime APIs must be validated on a real Mac**.
Safari extensions can be disabled in Settings. Packaging the extension
does not automatically enable it or make it non-removable.

## Scope and limitations

The Chrome extension filters web navigation and subframes. DNS and ordinary VPN
routing do not change the destination URL Chrome evaluates. A relay hosted on
an allowed domain, alternate browsers, and traffic from native apps need separate
controls. Safari's unmanaged extension remains user-disableable. The daemon's
optional Chrome app block comes from the integrated managed Chrome setup.

## Standalone legacy browser installer

After publishing the Chrome extension and obtaining its real extension ID and
update URL, configure `ORBIT_BROWSER_TOKEN` on the VPS and run:

```bash
sudo bash browser/install-browsers.sh \
  --chrome-id ACTUAL_32_CHARACTER_EXTENSION_ID \
  --chrome-update-url https://your-extension-update-server/update.xml \
  --server-url https://your-orbit-server \
  --browser-token YOUR_DISTINCT_READ_ONLY_BROWSER_TOKEN \
  --safari-pkg /path/to/your-signed-safari-containing-app.pkg
```

The Safari package option is optional. The script checks package signing and
installs the supplied package, but does not build or sign one. The generated
Chrome configuration profile must be approved through System Settings or MDM;
generating a profile does not install it. Run
`bash browser/check-browsers.sh ACTUAL_32_CHARACTER_EXTENSION_ID` for
diagnostics, then verify a blocked website in each browser.

The extension ID, update URL, signed Safari package, and any required Apple
signing credentials are not in this repository. Without these, a complete
automatic installation is impossible. The current Safari implementation also
needs an actual Safari-managed-settings compatibility test before deployment.

## Foreground website usage

Website tracking is off by default. In **Websites → Website activity**, enable
**Track foreground website usage** and save changes. The browser extension
samples the foreground tab hostname approximately once
per minute while the browser window is focused and the user is not idle.
It sends `{clientId,domain}` to the authenticated `/api/browser/activity`
endpoint; no full URLs, titles, paths, or query strings are transmitted.
Each browser installation has its own random client ID. The server estimates
elapsed seconds between consecutive observations, caps gaps at 90 seconds,
and aggregates by the parent-selected time zone. The parent dashboard exposes
daily and Monday-start weekly totals via `/api/admin/usage`.

This is **not precise per-site screen time**: quick visits may be missed,
idle/focus transitions can overcount up to the next observation, and Safari
API compatibility is not yet validated. The extension requires `tabs` and
`idle` permissions, which must be reviewed when installing/updating it.
Website usage requires the extension to be enabled; the Mac daemon cannot
supply per-site activity on its own. Websites shows recently observed foreground
domains and daily per-domain totals for today and the previous six calendar days.
Turning tracking off clears the foreground observations and leaves the existing
totals to expire normally. App usage retention is managed separately.
