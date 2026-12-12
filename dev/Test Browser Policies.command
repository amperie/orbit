#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Python 3.9+ is required on the test Mac.'
  read -r -p 'Press Return to close.'
  exit 1
fi
python3 browser/policy-experiment/experiment.py "$@"
