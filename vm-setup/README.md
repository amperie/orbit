# Orbit test VM installer

Use a clean macOS 13 or newer test VM with an administrator account and a
separate target account. The target should be a standard user. Sign into its
desktop once if macOS still needs to create its home directory.

## Download and install

Download `Orbit-Test-VM.zip` and `Orbit-Test-VM.zip.sha256` from the
[GitHub release](https://github.com/amperie/macblock/releases/latest). From the
VM administrator's terminal, run:

```sh
cd ~/Downloads
shasum -a 256 -c Orbit-Test-VM.zip.sha256
ditto -x -k Orbit-Test-VM.zip .
bash Orbit-Test-VM/setup.sh TARGET_MAC_USERNAME
```

Replace `TARGET_MAC_USERNAME` with the output of `whoami` in the target
account. Run setup as the administrator and enter the admin password when
prompted. Setup starts the Command Line Tools installer if the VM needs a
Python runtime. If prompted, finish that installation and rerun setup. Git,
Homebrew, and a local Orbit build are unnecessary.

Setup installs Google Chrome if needed, creates unique VM credentials and
a local TLS certificate, starts the Orbit server, and runs the bundled Mac
installer for the selected user. The HTTPS server listens on loopback at
`https://localhost:18443/`. The system launch daemon starts the server at
boot, including before login. Setup preserves the VM database and credentials
when rerun for the same user. The bundled updater is built without production
update enrollment.

## Finish Chrome setup and verify

1. Sign into the target desktop. In Finder, open
   `~/Library/Application Support/Orbit/Orbit-Chrome.mobileconfig`.
2. Approve **Orbit Chrome Browser Policy** in **System Settings → General →
   Device Management** with admin credentials, then restart Chrome. Check
   `chrome://policy` and `chrome://extensions`. Chrome installs the published
   Orbit Web Store extension. Custom website modes require extension 0.3.1 or
   a compatible later version.
3. Open `https://localhost:18443/` in the VM. As the admin, retrieve the VM
   dashboard token using the command setup prints. Verify the blocker reports
   in, app switching appears in activity, and a test app and site are blocked.
4. Reboot, then verify the server starts automatically and the monitor reports
   after the target logs in.

```sh
sudo launchctl print system/com.side-forge.orbit.test-vm-server
sudo tail -n 50 '/Library/Application Support/OrbitTestVM/server.log'
```

Safari signing, iPhone setup, and SSH tunnel enrollment are separate workflows.
The loopback VM server is reachable only inside the guest.

## Build a bundle from an unreleased checkout

On a Mac with the Swift toolchain, run `bash vm-setup/build.sh 1.2.4` from
the repository. Copy `dist/Orbit-Test-VM.zip` and its checksum to the VM and
follow the usual setup instructions. The build uses the current checkout,
including local edits. The **Build Mac installer** workflow uploads the same
bundle to GitHub Releases after a successful main build.
