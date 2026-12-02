#!/usr/bin/env bash
# Install NexBackend into /opt/nexbackend (Ubuntu 22.04/24.04). Run as root.
# Developed by Nabil Rahman. Usage: sudo scripts/install_ubuntu.sh [path-to-source]
set -euo pipefail

SRC="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
PREFIX=/opt/nexbackend

if [[ $EUID -ne 0 ]]; then echo "run as root (sudo)"; exit 1; fi
. /etc/os-release
if [[ "$ID" != "ubuntu" || ! "$VERSION_ID" =~ ^(22.04|24.04)$ ]]; then
  echo "unsupported system: $PRETTY_NAME (Ubuntu 22.04/24.04 only)"; exit 1
fi
if ! command -v python3.12 >/dev/null; then
  echo "Python 3.12 is required."
  echo "Ubuntu 24.04: sudo apt install python3.12 python3.12-venv"
  echo "Ubuntu 22.04: add the deadsnakes PPA (ppa:deadsnakes/ppa) first, then install python3.12 python3.12-venv"
  exit 1
fi
python3.12 -m venv "$PREFIX"
"$PREFIX/bin/pip" install --upgrade pip
"$PREFIX/bin/pip" install "$SRC"
ln -sf "$PREFIX/bin/nexbackend" /usr/local/bin/nexbackend
install -d -m 750 /etc/nexbackend
echo "Installed. Next: nexbackend init -c /etc/nexbackend/config.yml"
