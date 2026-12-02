#!/bin/bash
# Standalone bundle launcher: macOS built-ins only. No Python or server needed.
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then
  echo 'Run this experiment on a Mac desktop.'
  exit 1
fi
if [[ "$EUID" == 0 ]]; then
  echo 'Run this launcher as the logged-in user, without sudo.'
  exit 1
fi
version=$(/usr/bin/sw_vers -productVersion)
major=${version%%.*}
rest=${version#*.}
minor=${rest%%.*}
echo "Orbit browser policy experiment — macOS $version (target: 26.6.2)"
echo 'No extension, MDM server, or Orbit credentials are required.'
echo 'Only public example.com/example.org sites are tested. Read README.txt first.'
echo 'Profiles apply to ALL Mac accounts. Safari testing also enables Apple automatic'
echo 'content filtering and may affect other apps. Do not replace an existing parental'
echo 'filter. macOS approval remains manual; opening a profile does not install it.'
echo 'Close this window only after cleanup, or remove the TEST profiles later.'

settings() {
  /usr/bin/open 'x-apple.systempreferences:com.apple.Profiles-Settings.extension'
}

select_browser() {
  local choice
  read -r -p 'Browser: [c] Chrome / [s] Safari: ' choice || return 1
  case "$choice" in
    c|C) browser=chrome; app='Google Chrome' ;;
    s|S) browser=safari; app=Safari ;;
    *) echo 'Choose c or s.'; return 1 ;;
  esac
}

install_phase() {
  local phase=$1 answer
  if [[ "$browser" == safari ]] && (( major < 15 || (major == 15 && minor < 2) )); then
    echo 'Safari experiment requires macOS 15.2+.'; return
  fi
  echo "Open $app TEST profile, phase: $phase. Approve it in Device Management."
  echo 'Existing TEST profile should be replaced, not duplicated.'
  read -r -p 'Open profile for approval? [y/N] ' answer || return
  [[ "$answer" == y || "$answer" == Y ]] || return 0
  /usr/bin/open "$PWD/$browser-$phase.mobileconfig"
  settings
  if [[ "$browser" == chrome ]]; then
    echo 'Inspect chrome://policy: URLBlocklist should be mandatory, Status OK.'
    echo 'Do NOT manually reload policies during the automatic-refresh test.'
  fi
}

observe() {
  local phase=$1 context host url expected answer note i actual blocked_domain=''
  local urls=() expectations=()
  case "$phase" in
    block) blocked_domain=example.com ;;
    swap) blocked_domain=example.org ;;
  esac
  read -r -p 'Context [Return = normal; or private/new-profile/after-reboot]: ' context || return
  context=${context:-normal}
  echo 'Four HTTPS pages, opened together. HTTP variants are not checked in this quick run.'
  echo 'A policy/filter denial counts as blocked; other network errors are inconclusive.'
  for host in example.com www.example.com example.org www.example.org; do
    url="https://$host"
    expected=loaded
    [[ -n "$blocked_domain" && "${host#www.}" == "$blocked_domain" ]] && expected=blocked
    urls+=("$url"); expectations+=("$expected")
    echo "  ${#urls[@]}. $url — expected: $expected"
  done
  if [[ "$context" == normal ]]; then
    /usr/bin/open -a "$app" "${urls[@]}" || echo 'Browser could not open; record errors or skip.'
  else
    printf '%s\n' "${urls[@]}" | /usr/bin/pbcopy
    echo 'All four URLs copied. Open them in the intended window/profile yourself.'
  fi
  echo 'Check all four pages, then return here ONCE.'
  while true; do
    read -r -p '[y] all match expectations / four codes (b=blocked l=loaded e=error s=skip) / [s] skip batch: ' answer || return
    answer=${answer// /}
    case "$answer" in y|Y|s|ssss) break ;; esac
    if [[ ${#answer} == 4 && "$answer" != *[!bles]* ]]; then break; fi
    echo 'Enter y, s, or four letters in page order, for example bbll.'
  done
  read -r -p 'One optional note for this batch [Return = none]: ' note || return
  for ((i=0; i<${#urls[@]}; i++)); do
    if [[ "$answer" == y || "$answer" == Y ]]; then
      actual=l; [[ "${expectations[$i]}" == blocked ]] && actual=b
    elif [[ "$answer" == s ]]; then actual=s
    else actual=${answer:$i:1}; fi
    (umask 077; printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$(/bin/date -u '+%Y-%m-%dT%H:%M:%SZ')" "$version" "$browser" "$phase/$context" \
      "${urls[$i]}" "${expectations[$i]}" "$actual" "$note" >> results.tsv)
  done
  echo "Batch finished. Results saved in $PWD/results.tsv"
  if [[ "$phase" == baseline ]]; then
    echo 'Baseline is now complete. Choose 2 to install BLOCK, then 5 to check it.'
  fi
}

while true; do
  echo ''
  echo '1 Baseline tests   2 Install BLOCK (example.com)   3 Install SWAP (example.org)'
  echo '4 Install CLEAR    5 Record browser tests         6 Inspect profiles/policies'
  echo '7 Remove a TEST profile   8 Read guide   0 Exit'
  read -r -p 'Choose: ' choice || break
  case "$choice" in
    0) break ;;
    1|2|3|4|5|7)
      select_browser || continue
      case "$choice" in
        1) observe baseline ;;
        2) install_phase block ;;
        3) install_phase swap ;;
        4) install_phase clear ;;
        5)
          read -r -p 'Installed phase [block/swap/clear/removed]: ' phase || break
          case "$phase" in block|swap|clear|removed) observe "$phase" ;; *) echo 'Unknown phase.' ;; esac ;;
        7)
          echo "Remove ONLY Orbit TEST — $app. This does not uninstall Orbit."
          read -r -p 'Remove test profile? [y/N] ' answer || break
          if [[ "$answer" == y || "$answer" == Y ]]; then
            if /usr/bin/sudo /usr/bin/profiles remove -type configuration \
                 -identifier "com.side-forge.orbit.experiment.webpolicy.$browser"; then
              echo 'Removal command completed. Verify absence in Device Management.'
            else
              echo 'Removal not confirmed. Remove the named TEST profile in Device Management.'
            fi
            settings
          fi ;;
      esac ;;
    6)
      settings
      echo 'Inspect the two Orbit TEST profiles here; installed does not mean enforced.'
      echo 'For Chrome, open chrome://policy and inspect the effective URLBlocklist.' ;;
    8) /usr/bin/open -a TextEdit "$PWD/README.txt" ;;
    *) echo 'Choose a menu number.' ;;
  esac
done
echo 'TEST profiles remain installed until removed. Use option 7 for each browser.'
