#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -eq 0 ]]; then
  echo "Do not run install.sh with sudo. Run it as your regular user." >&2
  exit 1
fi

sudo apt update
sudo apt install -y \
  python3-gi \
  gir1.2-gtk-4.0 \
  gir1.2-adw-1 \
  smbclient \
  cifs-utils \
  polkitd \
  pkexec

sudo install -d -o root -g root -m 0755 /usr/lib/smb-cifs /usr/libexec
sudo install -o root -g root -m 0644 "$ROOT/smb_cifs.py" /usr/lib/smb-cifs/smb_cifs.py
sudo install -o root -g root -m 0755 "$ROOT/smb-cifs-helper" /usr/libexec/smb-cifs-helper

sudo tee /usr/local/bin/smb-cifs >/dev/null <<'LAUNCHER'
#!/usr/bin/env bash
exec /usr/bin/python3 /usr/lib/smb-cifs/smb_cifs.py "$@"
LAUNCHER
sudo chmod 0755 /usr/local/bin/smb-cifs

sudo tee /usr/share/applications/io.github.local.smbcifs.desktop >/dev/null <<'DESKTOP'
[Desktop Entry]
Name=SMB CIFS
GenericName=SMB share manager
Comment=Manage SMB shares using the Linux kernel CIFS client
Exec=/usr/local/bin/smb-cifs
Icon=folder-remote
Terminal=false
Type=Application
Categories=Network;System;Utility;
StartupNotify=true
DESKTOP

if command -v update-desktop-database >/dev/null 2>&1; then
  sudo update-desktop-database /usr/share/applications || true
fi

echo
echo "SMB CIFS installed. Launch it from the applications menu or with: smb-cifs"
echo "Default mount point: /mnt/smb_cifs/<share_name>"
