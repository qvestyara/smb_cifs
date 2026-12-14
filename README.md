# smb_cifs

`smb_cifs` is a desktop app for finding SMB servers, viewing shared folders, and mounting them on Ubuntu.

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
