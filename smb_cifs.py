#!/usr/bin/python3
"""SMB CIFS - GTK4/Libadwaita frontend for kernel CIFS mounts."""

from __future__ import annotations

import concurrent.futures
import json
import ipaddress
import os
import socket
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

APP_ID = "io.github.local.smbcifs"
HELPER = "/usr/libexec/smb-cifs-helper"
DEFAULT_MOUNT_BASE = "/mnt/smb_cifs"


def config_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "smb-cifs" / "settings.json"


def load_settings() -> dict:
    path = config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return {}


def save_settings(server: str, username: str, mount_base: str) -> None:
    path = config_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"server": server, "username": username, "mount_base": mount_base}, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def valid_field(value: str) -> bool:
    return bool(value) and "\n" not in value and "\r" not in value


def create_auth_files(username: str, password: str) -> tuple[str, str]:
    """Create short-lived auth files in the user's private systemd runtime dir."""
    if not valid_field(username) or not valid_field(password):
        raise ValueError("Username and password cannot contain newline characters.")

    runtime_dir = Path(f"/run/user/{os.getuid()}")
    if not runtime_dir.is_dir() or runtime_dir.stat().st_uid != os.getuid():
        raise RuntimeError("User's private runtime directory was not found: " + str(runtime_dir))

    cifs_fd, cifs_path = tempfile.mkstemp(prefix="smb-cifs-cifs-", dir=runtime_dir)
    smb_fd, smb_path = tempfile.mkstemp(prefix="smb-cifs-smb-", dir=runtime_dir)
    try:
        os.fchmod(cifs_fd, 0o600)
        os.fchmod(smb_fd, 0o600)
        with os.fdopen(cifs_fd, "w", encoding="utf-8") as file:
            file.write(f"username={username}\npassword={password}\n")
        with os.fdopen(smb_fd, "w", encoding="utf-8") as file:
            file.write(f"username = {username}\npassword = {password}\n")
    except Exception:
        for fd in (cifs_fd, smb_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        for path in (cifs_path, smb_path):
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    return cifs_path, smb_path


def remove_files(*paths: str) -> None:
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


def discover_shares(server: str, username: str, password: str) -> list[tuple[str, str]]:
    cifs_auth, smb_auth = create_auth_files(username, password)
    remove_files(cifs_auth)
    try:
        result = subprocess.run(
            ["smbclient", "-g", "-L", f"//{server}", "-A", smb_auth],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
    finally:
        remove_files(smb_auth)

    if result.returncode != 0:
        message = (result.stderr or result.stdout or "Unknown smbclient error.").strip()
        raise RuntimeError(message)

    shares: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in result.stdout.splitlines():
        parts = line.split("|", 2)
        if len(parts) >= 2 and parts[0] == "Disk":
            name = parts[1].strip()
            description = parts[2].strip() if len(parts) > 2 else ""
            if name and name not in seen:
                shares.append((name, description))
                seen.add(name)
    return shares


def mounted_shares(mount_base: str) -> dict[str, str]:
    """Return share -> mount path for CIFS mounts managed under mount_base."""
    result = subprocess.run(
        ["findmnt", "-rn", "-t", "cifs", "-o", "SOURCE,TARGET"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    mounted: dict[str, str] = {}
    for line in result.stdout.splitlines():
        fields = line.split(None, 1)
        if len(fields) != 2:
            continue
        source, target = fields
        if target.startswith(mount_base.rstrip("/") + "/"):
            mounted[Path(target).name] = target
    return mounted


def valid_mount_base(value: str) -> bool:
    """Return whether the configured base path is an absolute directory under /mnt."""
    if "\n" in value or "\r" in value:
        return False
    path = Path(value)
    root = Path("/mnt")
    return path.is_absolute() and path != root and path.is_relative_to(root)


def local_ipv4_networks() -> list[ipaddress.IPv4Network]:
    """Return local IPv4 /24 ranges to scan, centered on each interface address."""
    result = subprocess.run(
        ["ip", "-o", "-4", "addr", "show", "up", "scope", "global"],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not determine the local network.")

    networks: set[ipaddress.IPv4Network] = set()
    for line in result.stdout.splitlines():
        for field in line.split():
            if "/" not in field:
                continue
            try:
                interface = ipaddress.ip_interface(field)
            except ValueError:
                continue
            networks.add(ipaddress.ip_network(f"{interface.ip}/24", strict=False))

    return sorted(networks, key=lambda network: (int(network.network_address), network.prefixlen))


def discover_servers(
    cancel_event: threading.Event,
    on_networks: Callable[[list[ipaddress.IPv4Network]], None] | None = None,
) -> list[str]:
    """Find hosts accepting SMB connections on the local IPv4 networks."""
    networks = local_ipv4_networks()
    addresses = sorted({str(host) for network in networks for host in network.hosts()})
    if not addresses:
        raise RuntimeError("No active IPv4 network found to scan.")
    if on_networks:
        on_networks(networks)

    def has_smb(ip: str) -> bool:
        if cancel_event.is_set():
            return False
        try:
            with socket.create_connection((ip, 445), timeout=0.4):
                return True
        except OSError:
            return False

    found: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        pending = {pool.submit(has_smb, ip): ip for ip in addresses}
        for future in concurrent.futures.as_completed(pending):
            if cancel_event.is_set():
                for task in pending:
                    task.cancel()
                break
            if future.result():
                found.append(pending[future])
    return sorted(found)


class SmbManagerApp(Adw.Application):
    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.window: Adw.ApplicationWindow | None = None
        self.shares: list[tuple[str, str]] = []
        self.busy = False
        self.share_list: Gtk.ListBox | None = None
        self.server_entry: Gtk.EntryRow | None = None
        self.username_entry: Gtk.EntryRow | None = None
        self.mount_entry: Adw.EntryRow | None = None
        self.password_entry: Adw.PasswordEntryRow | None = None
        self.scan_button: Gtk.Button | None = None
        self.status_label: Gtk.Label | None = None
        self.empty_label: Gtk.Label | None = None
        self.server_search_window: Gtk.Window | None = None
        self.server_search_list: Gtk.ListBox | None = None
        self.server_search_status: Gtk.Label | None = None
        self.server_search_button: Gtk.Button | None = None
        self.server_search_cancel: threading.Event | None = None
        self.server_search_stop_button: Gtk.Button | None = None

    def do_activate(self) -> None:
        if self.window:
            self.window.present()
            return

        settings = load_settings()
        self.window = Adw.ApplicationWindow(application=self, title="SMB CIFS")
        self.window.set_default_size(760, 680)
        self.window.set_size_request(560, 480)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        title = Gtk.Label(label="SMB CIFS")
        title.add_css_class("title")
        header.set_title_widget(title)

        refresh_button = Gtk.Button.new_from_icon_name("view-refresh-symbolic")
        refresh_button.set_tooltip_text("Refresh mount status")
        refresh_button.connect("clicked", self.on_refresh_clicked)
        header.pack_end(refresh_button)
        toolbar.add_top_bar(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        content.set_margin_top(22)
        content.set_margin_bottom(22)
        content.set_margin_start(22)
        content.set_margin_end(22)

        heading = Gtk.Label(label="Connect to network shares")
        heading.set_xalign(0)
        heading.add_css_class("title-2")
        content.append(heading)

        description = Gtk.Label(
            label="Find SMB shares and mount them using the Linux kernel CIFS client.",
            xalign=0,
            wrap=True,
        )
        description.add_css_class("dim-label")
        content.append(description)

        connection_group = Adw.PreferencesGroup(title="Server")
        content.append(connection_group)

        self.server_entry = Adw.EntryRow(title="IP address or domain")
        self.server_entry.set_text(str(settings.get("server", "")))
        self.server_search_button = Gtk.Button.new_from_icon_name("system-search-symbolic")
        self.server_search_button.set_tooltip_text("Find SMB servers on the network")
        self.server_search_button.set_valign(Gtk.Align.CENTER)
        self.server_search_button.connect("clicked", self.on_server_search_clicked)
        self.server_entry.add_suffix(self.server_search_button)
        connection_group.add(self.server_entry)

        self.username_entry = Adw.EntryRow(title="SMB username")
        self.username_entry.set_text(str(settings.get("username", "")))
        connection_group.add(self.username_entry)

        self.password_entry = Adw.PasswordEntryRow(title="SMB password")
        connection_group.add(self.password_entry)

        for entry in (self.server_entry, self.username_entry, self.password_entry):
            entry.connect("changed", self.on_credentials_changed)

        self.mount_entry = Adw.EntryRow(title="Mount point")
        self.mount_entry.set_text(str(settings.get("mount_base", DEFAULT_MOUNT_BASE)))
        self.mount_entry.connect("changed", self.on_mount_base_changed)
        connection_group.add(self.mount_entry)

        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        controls.set_halign(Gtk.Align.END)
        self.scan_button = Gtk.Button(label="Find shares")
        self.scan_button.add_css_class("suggested-action")
        self.scan_button.connect("clicked", self.on_scan_clicked)
        self.update_scan_button()
        controls.append(self.scan_button)
        content.append(controls)

        shares_group = Adw.PreferencesGroup(title="SMB shares", description="Shares available on the server")
        content.append(shares_group)

        self.share_list = Gtk.ListBox()
        self.share_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self.share_list.add_css_class("boxed-list")
        shares_group.add(self.share_list)

        self.empty_label = Gtk.Label(label="Enter your password and click “Find shares”.")
        self.empty_label.set_margin_top(14)
        self.empty_label.set_margin_bottom(14)
        self.empty_label.add_css_class("dim-label")
        self.share_list.append(self.empty_label)

        self.status_label = Gtk.Label(label="")
        self.status_label.set_xalign(0)
        self.status_label.add_css_class("dim-label")
        content.append(self.status_label)

        clamp = Adw.Clamp(maximum_size=820)
        clamp.set_child(content)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(clamp)
        toolbar.set_content(scroller)
        self.window.set_content(toolbar)
        self.window.present()

        if not Path(HELPER).is_file():
            self.set_status("The system helper is not installed. Run install.sh from the application directory.")

    def set_status(self, message: str) -> None:
        if self.status_label:
            self.status_label.set_text(message)

    def on_credentials_changed(self, _entry: Gtk.Widget) -> None:
        self.update_scan_button()
        if self.server_entry and self.username_entry and self.mount_entry:
            save_settings(
                self.server_entry.get_text().strip(),
                self.username_entry.get_text().strip(),
                self.mount_entry.get_text().strip() or DEFAULT_MOUNT_BASE,
            )

    def on_mount_base_changed(self, _entry: Gtk.Widget) -> None:
        self.update_scan_button()
        if self.shares:
            self.render_shares()

    def on_server_search_clicked(self, _button: Gtk.Button) -> None:
        if not self.window:
            return
        if self.server_search_window:
            self.server_search_window.present()
            return
        dialog = Gtk.Window(title="Find SMB servers", transient_for=self.window, modal=True)
        dialog.set_default_size(420, 420)
        header = Adw.HeaderBar()
        header_title = Gtk.Label(label="Find SMB servers")
        header_title.add_css_class("title")
        header.set_title_widget(header_title)
        header.set_show_end_title_buttons(True)
        dialog.set_titlebar(header)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(18)
        box.set_margin_bottom(18)
        box.set_margin_start(18)
        box.set_margin_end(18)
        heading = Gtk.Label(label="SMB servers on your network")
        heading.add_css_class("title-2")
        heading.set_xalign(0)
        box.append(heading)
        self.server_search_status = Gtk.Label(label="Detecting local network range…", xalign=0, wrap=True)
        self.server_search_status.add_css_class("dim-label")
        box.append(self.server_search_status)
        self.server_search_list = Gtk.ListBox()
        self.server_search_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self.server_search_list.add_css_class("boxed-list")
        self.server_search_list.set_vexpand(True)
        box.append(self.server_search_list)
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        actions.set_halign(Gtk.Align.END)
        self.server_search_stop_button = Gtk.Button(label="Stop scan")
        self.server_search_stop_button.add_css_class("destructive-action")
        self.server_search_stop_button.connect("clicked", self.on_server_search_action)
        actions.append(self.server_search_stop_button)
        close_button = Gtk.Button(label="Close")
        close_button.connect("clicked", lambda _button: dialog.close())
        actions.append(close_button)
        box.append(actions)
        dialog.set_child(box)
        self.server_search_window = dialog
        dialog.connect("close-request", self.on_server_search_close)
        dialog.present()
        self.start_server_search()

    def on_server_search_close(self, _window: Gtk.Window) -> bool:
        if self.server_search_cancel:
            self.server_search_cancel.set()
        self.server_search_cancel = None
        self.server_search_window = None
        self.server_search_list = None
        self.server_search_status = None
        self.server_search_stop_button = None
        return False

    def on_server_search_action(self, _button: Gtk.Button) -> None:
        if self.server_search_cancel and not self.server_search_cancel.is_set():
            self.server_search_cancel.set()
            if self.server_search_stop_button:
                self.server_search_stop_button.set_sensitive(False)
            if self.server_search_status:
                self.server_search_status.set_text("Stopping scan…")
        else:
            self.start_server_search()

    def start_server_search(self) -> None:
        if not self.server_search_list or not self.server_search_status:
            return
        child = self.server_search_list.get_first_child()
        while child:
            next_child = child.get_next_sibling()
            self.server_search_list.remove(child)
            child = next_child
        self.server_search_status.set_text("Detecting scan range…")
        if self.server_search_cancel:
            self.server_search_cancel.set()
        cancel_event = threading.Event()
        self.server_search_cancel = cancel_event
        scan_range_label = ""
        if self.server_search_stop_button:
            self.server_search_stop_button.set_label("Stop scan")
            self.server_search_stop_button.set_sensitive(True)
            self.server_search_stop_button.remove_css_class("suggested-action")
            self.server_search_stop_button.add_css_class("destructive-action")

        def done(result: object | None, error: Exception | None) -> None:
            if cancel_event is not self.server_search_cancel:
                return
            self.server_search_cancel = None
            if not self.server_search_window or not self.server_search_list or not self.server_search_status:
                return
            if self.server_search_stop_button:
                self.server_search_stop_button.set_label("Scan again")
                self.server_search_stop_button.set_sensitive(True)
                self.server_search_stop_button.remove_css_class("destructive-action")
                self.server_search_stop_button.add_css_class("suggested-action")
            if error:
                self.server_search_status.set_text(f"{error}\nRange: {scan_range_label}" if scan_range_label else str(error))
                return
            servers = list(result or [])
            if cancel_event.is_set():
                ranges_text = f"\n{scan_range_label}" if scan_range_label else ""
                self.server_search_status.set_text(f"Scan stopped.{ranges_text}")
                return
            if not servers:
                self.server_search_status.set_text(f"No SMB servers found. Range: {scan_range_label}")
                return
            self.server_search_status.set_text(f"Servers found: {len(servers)}.")
            for server in servers:
                row = Adw.ActionRow(title=server, subtitle="SMB · port 445")
                row.set_activatable(True)
                row.connect("activated", self.on_server_selected, server)
                self.server_search_list.append(row)

        def show_networks(networks: list[ipaddress.IPv4Network]) -> None:
            nonlocal scan_range_label
            range_labels = []
            for network in networks:
                hosts = list(network.hosts())
                first = hosts[0] if hosts else network.network_address
                last = hosts[-1] if hosts else network.broadcast_address
                range_labels.append(f"{first}–{last} (/{network.prefixlen})")
            ranges = "\n".join(range_labels)
            scan_range_label = ranges

            def update_status() -> bool:
                if cancel_event is self.server_search_cancel and self.server_search_status:
                    self.server_search_status.set_text(f"Scanning range:\n{ranges}")
                return GLib.SOURCE_REMOVE

            GLib.idle_add(update_status)

        self.start_worker(lambda: discover_servers(cancel_event, show_networks), done)

    def on_server_selected(self, _row: Adw.ActionRow, server: str) -> None:
        if self.server_entry:
            self.server_entry.set_text(server)
        if self.server_search_window:
            self.server_search_window.close()

    def update_scan_button(self) -> None:
        if not self.scan_button:
            return
        has_credentials = bool(
            self.server_entry and self.server_entry.get_text().strip()
            and self.username_entry and self.username_entry.get_text().strip()
            and self.password_entry and self.password_entry.get_text().strip()
        )
        has_valid_mount_base = bool(
            self.mount_entry and valid_mount_base(self.mount_entry.get_text().strip())
        )
        self.scan_button.set_sensitive(has_credentials and has_valid_mount_base and not self.busy)

    def show_message(self, heading: str, body: str, error: bool = False) -> None:
        if not self.window:
            return
        dialog = Adw.MessageDialog.new(self.window, heading, body)
        dialog.add_response("ok", "OK")
        dialog.set_default_response("ok")
        dialog.set_close_response("ok")
        if error:
            dialog.set_response_appearance("ok", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.present()

    def start_worker(
        self,
        work: Callable[[], object],
        done: Callable[[object | None, Exception | None], None],
    ) -> None:
        def runner() -> None:
            result: object | None = None
            error: Exception | None = None
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001 - display worker failures in the UI
                error = exc
            GLib.idle_add(lambda: (done(result, error), GLib.SOURCE_REMOVE)[1])

        threading.Thread(target=runner, daemon=True).start()

    def get_form_values(self) -> tuple[str, str, str, str] | None:
        assert self.server_entry and self.username_entry and self.password_entry and self.mount_entry
        server = self.server_entry.get_text().strip()
        username = self.username_entry.get_text().strip()
        password = self.password_entry.get_text()
        mount_base = self.mount_entry.get_text().strip()
        if not server or not username or not password:
            self.show_message("Sign-in details required", "Enter the server address, SMB username, and password.", True)
            return None
        if any(ch in server for ch in "\r\n/\\") or any(ch in username for ch in "\r\n"):
            self.show_message("Invalid details", "Check the server address and username.", True)
            return None
        mount_path = Path(mount_base)
        if not valid_mount_base(mount_base):
            self.show_message("Invalid mount point", "Enter an absolute directory under /mnt.", True)
            return None
        save_settings(server, username, str(mount_path))
        return server, username, password, str(mount_path)

    def on_scan_clicked(self, _button: Gtk.Button) -> None:
        if self.busy:
            return
        values = self.get_form_values()
        if not values:
            return
        server, username, password, mount_base = values
        self.busy = True
        assert self.scan_button
        self.update_scan_button()
        self.set_status(f"Checking access to {server}…")

        def work() -> object:
            return discover_shares(server, username, password)

        def done(result: object | None, error: Exception | None) -> None:
            self.busy = False
            assert self.scan_button
            self.update_scan_button()
            if error:
                self.set_status("Could not retrieve the share list.")
                self.show_message("SMB error", str(error), True)
                return
            self.shares = list(result or [])  # type: ignore[arg-type]
            self.render_shares()
            if self.shares:
                self.set_status(f"Shares found: {len(self.shares)} · Server {server}")
            else:
                self.set_status(f"No accessible disk shares found on {server}.")

        self.start_worker(work, done)

    def on_refresh_clicked(self, _button: Gtk.Button) -> None:
        self.render_shares()
        mount_base = self.mount_entry.get_text().strip() if self.mount_entry else DEFAULT_MOUNT_BASE
        mounted = mounted_shares(mount_base)
        self.set_status(f"CIFS mounts: {len(mounted)} · Mount point: {mount_base}")

    def clear_share_list(self) -> None:
        assert self.share_list
        child = self.share_list.get_first_child()
        while child:
            next_child = child.get_next_sibling()
            self.share_list.remove(child)
            child = next_child

    def render_shares(self) -> None:
        assert self.share_list
        self.clear_share_list()
        mount_base = self.mount_entry.get_text().strip() if self.mount_entry else DEFAULT_MOUNT_BASE
        mounted = mounted_shares(mount_base)

        if not self.shares:
            empty = Gtk.Label(label="No shares found yet. Click “Find shares”.")
            empty.set_margin_top(14)
            empty.set_margin_bottom(14)
            empty.add_css_class("dim-label")
            self.share_list.append(empty)
            return

        for name, description in self.shares:
            row = Adw.ActionRow(title=name)
            subtitle = description or f"//{self.server_entry.get_text().strip()}/{name}"
            row.set_subtitle(subtitle)
            row.add_prefix(Gtk.Image.new_from_icon_name("folder-remote-symbolic"))

            is_mounted = name in mounted
            state = Gtk.Label(label="Mounted" if is_mounted else "Not mounted")
            state.add_css_class("success" if is_mounted else "dim-label")
            row.add_suffix(state)

            if is_mounted:
                open_button = Gtk.Button(label="Open")
                open_button.set_valign(Gtk.Align.CENTER)
                open_button.connect("clicked", self.on_open_share, mounted[name])
                row.add_suffix(open_button)

            action = Gtk.Button(label="Unmount" if is_mounted else "Mount")
            action.set_sensitive(valid_mount_base(mount_base))
            if not is_mounted:
                action.add_css_class("suggested-action")
            action.set_valign(Gtk.Align.CENTER)
            action.connect("clicked", self.on_share_action, name, is_mounted)
            row.add_suffix(action)
            self.share_list.append(row)

    def on_open_share(self, _button: Gtk.Button, mount_path: str) -> None:
        try:
            opened = Gio.AppInfo.launch_default_for_uri(Path(mount_path).as_uri(), None)
            if not opened:
                raise RuntimeError("The system could not open a file manager for this folder.")
        except Exception as exc:  # noqa: BLE001 - display desktop launch errors
            self.show_message("Could not open folder", str(exc), True)

    def on_share_action(self, button: Gtk.Button, share: str, is_mounted: bool) -> None:
        if self.busy:
            return
        server = self.server_entry.get_text().strip() if self.server_entry else ""
        username = self.username_entry.get_text().strip() if self.username_entry else ""
        password = self.password_entry.get_text() if self.password_entry else ""
        mount_base = self.mount_entry.get_text().strip() if self.mount_entry else DEFAULT_MOUNT_BASE

        if not is_mounted and (not username or not password):
            self.show_message("Password required", "Enter the SMB password before mounting the share.", True)
            return

        self.busy = True
        button.set_sensitive(False)
        button.set_label("Working…")
        operation = "unmount" if is_mounted else "mount"
        self.set_status(("Unmounting " if is_mounted else "Mounting ") + share + "…")

        def work() -> object:
            if operation == "unmount":
                command = ["pkexec", HELPER, "unmount", mount_base, share]
                result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
            else:
                cifs_auth, smb_auth = create_auth_files(username, password)
                remove_files(smb_auth)
                try:
                    command = ["pkexec", HELPER, "mount", server, share, mount_base, cifs_auth]
                    result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
                finally:
                    remove_files(cifs_auth)
            if result.returncode != 0:
                message = (result.stderr or result.stdout or "Operation cancelled or an unknown error occurred.").strip()
                raise RuntimeError(message)
            return result.stdout.strip()

        def done(_result: object | None, error: Exception | None) -> None:
            self.busy = False
            if error:
                button.set_sensitive(True)
                self.render_shares()
                self.set_status("Operation failed.")
                self.show_message("Mount error", str(error), True)
                return
            self.render_shares()
            self.set_status(("Unmounted: " if is_mounted else "Mounted: ") + share)

        self.start_worker(work, done)


if __name__ == "__main__":
    app = SmbManagerApp()
    raise SystemExit(app.run(None))
