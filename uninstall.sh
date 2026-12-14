#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -eq 0 ]]; then
  echo "Do not run uninstall.sh with sudo. Run it as your regular user." >&2
  exit 1
fi

sudo rm -f /usr/local/bin/smb-cifs
sudo rm -f /usr/libexec/smb-cifs-helper
sudo rm -f /usr/lib/smb-cifs/smb_cifs.py
sudo rmdir --ignore-fail-on-non-empty /usr/lib/smb-cifs 2>/dev/null || true
sudo rm -f /usr/share/applications/io.github.local.smbcifs.desktop
if command -v update-desktop-database >/dev/null 2>&1; then
  sudo update-desktop-database /usr/share/applications || true
fi

echo "SMB CIFS uninstalled. cifs-utils, smbclient, and user settings were left in place."
