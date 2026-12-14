# smb_cifs

`smb_cifs` is a desktop app for finding SMB servers, viewing shared folders, and mounting them on Ubuntu.
<img width="760" height="672" alt="Screenshot From 2026-12-14 19-39-30" src="https://github.com/user-attachments/assets/c5c7ecae-e21b-42f0-ae14-d04a94c2e29a" />
<img width="760" height="672" alt="Screenshot From 2026-12-14 19-39-39" src="https://github.com/user-attachments/assets/8b3867a6-f30d-46da-ab02-70f13a26a799" />


## Install

Run the installer from the project folder:

```bash
chmod +x install.sh
./install.sh
```

The installer may ask for your password to install required system packages. After installation, open **smb_cifs** from the applications menu.

## Use

1. Enter the server address and your SMB username and password.
2. Find the server's shared folders, or scan your local network for servers.
3. Choose a folder and select **Mount**.
4. Select **Open** to view a mounted folder, or **Unmount** when you are done.

The default mount location is `/mnt/smb_cifs`. You can choose another location under `/mnt` in the app.

## Requirements

The app is made for Ubuntu with GNOME. It needs Python, GTK 4, Libadwaita, `smbclient`, and `cifs-utils`. The installer handles system packages.

Your server address, username, and mount location are saved in your user settings. Your password is not saved.

## Uninstall

From the project folder, run:

```bash
./uninstall.sh
```
