#!/bin/bash
set -euo pipefail
umask 077

fail() { echo "$*" >&2; exit 1; }

if [[ ${1:-} == --help || $# -ne 1 ]]; then
  echo 'Usage: bash setup.sh TARGET_MAC_USERNAME'
  echo 'Run from the test VM administrator account. Setup prompts for sudo.'
  [[ ${1:-} == --help ]]
  exit
fi

[[ $(uname -s) == Darwin && $(sw_vers -productVersion | cut -d. -f1) -ge 13 ]] ||
  fail 'This bundle requires macOS 13 or later.'
[[ $EUID -ne 0 ]] || fail 'Run as the VM administrator without a sudo prefix.'
target="$1"
[[ $target =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] || fail 'Use the target Mac account short name.'
target_uid=$(id -u "$target") || fail 'Create the target account first.'
[[ $target_uid -ge 501 && $target_uid -ne $EUID ]] ||
  fail 'Choose a separate local target account.'
cd "$(dirname "$0")"
[[ -f Orbit-Installer/Orbit.pkg && -x Orbit-Installer/OrbitSetup &&
   -f server/server.py && -f dev/https_server.py ]] ||
  fail 'Extract the complete Orbit-Test-VM.zip release bundle first.'

python=/usr/bin/python3
if ! xcode-select -p >/dev/null 2>&1; then
  xcode-select --install
  fail 'Finish installing Command Line Tools in the macOS prompt, then rerun setup.'
fi
"$python" -I -c 'import sqlite3, ssl, zoneinfo' ||
  fail 'Install current Xcode Command Line Tools so system Python supports the Orbit server.'

root='/Library/Application Support/OrbitTestVM'
label='com.side-forge.orbit.test-vm-server'
plist="/Library/LaunchDaemons/$label.plist"
service="system/$label"
url='https://localhost:18443'
lock='/private/var/run/orbit-test-vm-setup.lock'
chrome='/Applications/Google Chrome.app'
work=$(mktemp -d)
locked=0
mounted=0

cleanup() {
  if (( ! mounted )) || hdiutil detach "$work/chrome" -quiet; then
    rm -rf "$work"
  fi
  if (( locked )); then
    sudo rmdir "$lock"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sudo -v
sudo mkdir "$lock" || fail 'Another VM setup is running or left its lock in /private/var/run.'
locked=1
if sudo test -f "$root/target-user"; then
  [[ $(sudo cat "$root/target-user") == "$target" ]] ||
    fail 'This Orbit VM setup already belongs to a different target user.'
else
  for path in "$root" "$plist" '/Library/Application Support/Orbit' \
    '/Library/LaunchDaemons/com.side-forge.orbit.agent.plist' \
    '/Library/PrivilegedHelperTools/orbit-agent'; do
    if sudo test -e "$path" || sudo test -L "$path"; then
      fail "Existing installation or state at $path. Use a clean test VM."
    fi
  done
fi
if ! sudo launchctl print "$service" >/dev/null 2>&1 &&
   sudo lsof -nP -iTCP:18443 -sTCP:LISTEN >/dev/null 2>&1; then
  fail 'Port 18443 is already in use in the VM.'
fi

if [[ ! -d $chrome ]]; then
  echo 'Installing Google Chrome…'
  mkdir "$work/chrome"
  curl -fL --retry 3 --proto '=https' --proto-redir '=https' \
    -o "$work/chrome.dmg" 'https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg'
  hdiutil attach "$work/chrome.dmg" -readonly -nobrowse -mountpoint "$work/chrome" -quiet
  mounted=1
  codesign --verify --deep --strict \
    -R 'anchor apple generic and identifier "com.google.Chrome" and certificate leaf[subject.OU] = "EQHXZ8M8AV"' \
    "$work/chrome/Google Chrome.app"
  sudo ditto "$work/chrome/Google Chrome.app" "$chrome"
  hdiutil detach "$work/chrome" -quiet
  mounted=0
fi

sudo install -d -m 755 -o root -g wheel "$root" "$root/server" "$root/dev"
printf '%s\n' "$target" > "$work/target-user"
sudo install -m 600 -o root -g wheel "$work/target-user" "$root/target-user"
sudo install -d -m 700 -o _www -g _www "$root/data"

if ! sudo test -f "$root/tokens.env"; then
  "$python" -I - <<'PY' > "$work/tokens.env"
import secrets

for role in ("ADMIN", "DEVICE", "ACTIVITY", "BROWSER"):
    print(f"ORBIT_{role}_TOKEN={secrets.token_urlsafe(48)}")
PY
  sudo install -m 640 -o root -g _www "$work/tokens.env" "$root/tokens.env"
fi

if ! sudo test -f "$root/localhost-key.pem" ||
   ! sudo openssl x509 -in "$root/ca.pem" -checkend 604800 -noout >/dev/null 2>&1 ||
   ! sudo openssl x509 -in "$root/localhost.pem" -checkend 604800 -noout >/dev/null 2>&1 ||
   ! sudo openssl verify -x509_strict -purpose sslserver -CAfile "$root/ca.pem" "$root/localhost.pem" >/dev/null 2>&1; then
  cat > "$work/tls.cnf" <<'TLS'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
TLS
  openssl req -new -x509 -newkey rsa:2048 -sha256 -nodes -days 365 \
    -subj '/CN=Orbit Test VM CA' -config "$work/tls.cnf" -extensions ca \
    -keyout "$work/ca-key.pem" -out "$work/ca.pem" 2>/dev/null
  openssl req -new -newkey rsa:2048 -sha256 -nodes -subj '/CN=localhost' \
    -config "$work/tls.cnf" -keyout "$work/localhost-key.pem" -out "$work/localhost.csr" 2>/dev/null
  openssl x509 -req -in "$work/localhost.csr" -sha256 -days 365 \
    -CA "$work/ca.pem" -CAkey "$work/ca-key.pem" -CAcreateserial \
    -extfile "$work/tls.cnf" -extensions server -out "$work/localhost.pem"
  openssl verify -x509_strict -purpose sslserver -CAfile "$work/ca.pem" "$work/localhost.pem"
  rm -f "$work/ca-key.pem"
  sudo security add-trusted-cert -d -r trustRoot -p ssl -s localhost \
    -k /Library/Keychains/System.keychain "$work/ca.pem"
  sudo install -m 644 -o root -g wheel "$work/ca.pem" "$work/localhost.pem" "$root/"
  sudo install -m 640 -o root -g _www "$work/localhost-key.pem" "$root/localhost-key.pem"
fi

cat > "$work/server.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.side-forge.orbit.test-vm-server</string>
  <key>UserName</key><string>_www</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string><string>-ec</string>
    <string>
      umask 077
      set -a
      source "$1/tokens.env"
      set +a
      export ORBIT_DB="$1/data/orbit.sqlite3"
      export ORBIT_DEV_CERT="$1/localhost.pem"
      export ORBIT_DEV_KEY="$1/localhost-key.pem"
      export PORT=18443
      exec /usr/bin/python3 -I "$1/dev/https_server.py"
    </string>
    <string>orbit-test-vm-server</string>
    <string>/Library/Application Support/OrbitTestVM</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Library/Application Support/OrbitTestVM/server.log</string>
  <key>StandardErrorPath</key><string>/Library/Application Support/OrbitTestVM/server.log</string>
</dict>
</plist>
PLIST
plutil -lint "$work/server.plist"
if sudo launchctl print "$service" >/dev/null 2>&1; then
  sudo launchctl bootout "$service"
fi
sudo install -m 644 -o root -g wheel server/{server.py,index.html,app.js,style.css} "$root/server/"
sudo install -m 644 -o root -g wheel dev/https_server.py "$root/dev/"
sudo install -m 644 -o root -g wheel "$work/server.plist" "$plist"
sudo touch "$root/server.log"
sudo chown _www:_www "$root/server.log"
sudo chmod 600 "$root/server.log"
sudo launchctl enable "$service"
sudo launchctl bootstrap system "$plist"

# Use the server's Python TLS runtime and verify against the VM CA.
sudo awk -F= '$1 == "ORBIT_ADMIN_TOKEN" { print $2 }' "$root/tokens.env" > "$work/admin-token"
health_check() {
  "$python" -I - "$root/ca.pem" "$work/admin-token" <<'PY'
from http.client import HTTPSConnection
from pathlib import Path
import ssl
import sys

context = ssl.create_default_context(cafile=sys.argv[1])
token = Path(sys.argv[2]).read_text().strip()
connection = HTTPSConnection("localhost", 18443, timeout=3, context=context)
try:
    connection.request("GET", "/api/admin/health", headers={"Authorization": "Bearer " + token})
    with connection.getresponse() as response:
        if response.status != 200:
            raise SystemExit(f"VM health endpoint returned HTTP {response.status}")
except OSError as error:
    raise SystemExit(f"VM HTTPS health check failed: {error}") from None
finally:
    connection.close()
PY
}
for attempt in {1..20}; do
  if health_check 2>/dev/null; then
    break
  fi
  sleep 1
done
health_check ||
  fail "Local HTTPS server did not become ready. Check $root/server.log."

sudo -v
sudo cat "$root/tokens.env" | "$python" -I -c '
import json, sys
tokens = dict(line.strip().split("=", 1) for line in sys.stdin)
print(json.dumps({
    "serverURL": "https://localhost:18443",
    "deviceToken": tokens["ORBIT_DEVICE_TOKEN"],
    "activityToken": tokens["ORBIT_ACTIVITY_TOKEN"],
    "browserToken": tokens["ORBIT_BROWSER_TOKEN"],
    "extensionID": "nodfkdecpgnodamobchonbhjinhdeoep",
}))
' | sudo -n ./Orbit-Installer/OrbitSetup --install-cli ./Orbit-Installer/Orbit.pkg \
  --user "$target" --credentials-stdin

echo
echo "Orbit is installed for $target. The VM server starts at boot."
echo "Dashboard: $url/"
echo "Read its admin token: sudo sed -n 's/^ORBIT_ADMIN_TOKEN=//p' \"$root/tokens.env\""
echo 'Sign in to the target desktop and approve Orbit-Chrome.mobileconfig in Device Management.'
