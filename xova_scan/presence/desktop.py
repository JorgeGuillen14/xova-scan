"""Local status only. The tray process does no discovery and handles no administrator credentials."""

import os
import subprocess
import threading
import time

from . import PRIVACY
from .client import Client
from .services import service_command
from .vault import Vault, now


def _when(epoch):
    return time.strftime("%b %d, %H:%M", time.localtime(epoch)) if epoch else "Waiting"


def lines(status):
    state = {"active": "Connected", "pending": "Waiting for admission", "suspended": "Work suspended",
             "access_refused": "Access refused", "revoked": "Offboarded", "rejected": "Registration rejected", "enrolling": "Enrollment incomplete"}
    headline = state.get(status["state"], "Check enrollment")
    if status["state"] == "active":
        if status["error"] == "offline":
            headline = "Offline"
        elif status["error"] or not status["expires"]:
            headline = "Check work policy"
        elif not status["last_contact"] or now() - status["last_contact"] > 600:
            headline = "Last contact over 10 minutes ago"
    policy = f"{status['policy']} · v{status['version']}" if status["policy"] else "No usable policy"
    assignment = status["repo"] or "No repository"
    if status.get("repository_check") == "github_origin":
        assignment += " · Local GitHub origin check"
    queue = f"Queued reports  {status['queued']}    Requests  {len(status['requests'])}"
    if status.get("queue_needs_attention"):
        queue = "Delivery cannot be verified. Contact IT."
        if status["state"] == "active":
            headline = "Work paused"
    elif status.get("unreported_losses"):
        queue += f"    Gaps awaiting sync  {status['unreported_losses']}"
    return [headline, assignment, policy,
            f"Last contact  {_when(status['last_contact'])}",
            queue,
            ("Archive capacity reached. Contact IT." if status.get("archive_needs_attention")
             else status.get("last_event") or "No recent activity"),
            status.get("update_error") or status.get("privacy") or "No collection authorized"]


def _view(directory, pilot):
    try:
        with Vault(directory, pilot=pilot) as vault:
            return lines(Client(vault).status())
    except Exception:
        return ["Service unavailable", "Check enrollment and local key access."] + [""] * 5


def _request(directory, pilot, command):
    subprocess.Popen([*service_command(directory, pilot=pilot)[:-1], command], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0)


def request_lines(status):
    lines = []
    for item in status["requests"]:
        lines.extend([f'{item["action"].capitalize()} · {item["local_path"]}',
                      f'Policy {item["version"]} · expires {_when(item["expires"])}',
                      item["request"], item["request_hash"], ""])
    return "\n".join(lines) if lines else "No pending local requests."


def _window(directory, pilot):
    import tkinter as tk
    from tkinter import ttk
    frame = tk.Tk()
    frame.title("XOVA Presence")
    frame.resizable(False, False)
    content = ttk.Frame(frame, padding=20)
    content.pack(fill="both", expand=True)
    labels = []
    for index in range(7):
        widget = ttk.Label(content, wraplength=385, justify="left",
                           font="TkHeadingFont" if index == 0 else "TkDefaultFont")
        widget.pack(anchor="w", pady=4)
        labels.append(widget)
        if index in (2, 5):
            ttk.Separator(content).pack(fill="x", pady=8)
    ttk.Label(content, wraplength=385, justify="left", text=PRIVACY).pack(anchor="w", pady=6)
    def requests():
        try:
            with Vault(directory, pilot=pilot) as vault:
                text = request_lines(Client(vault).status())
        except Exception:
            text = "Unlock the device credential store and try again."
        panel = tk.Toplevel(frame)
        panel.title("Local request details")
        view = tk.Text(panel, width=72, height=14, wrap="char", padx=12, pady=12)
        scroll = ttk.Scrollbar(panel, command=view.yview)
        view.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        view.insert("1.0", text)
        view.configure(state="disabled")
        view.pack(fill="both", expand=True)

    buttons = ttk.Frame(content)
    buttons.pack(anchor="w", pady=8)
    ttk.Button(buttons, text="Sync now", command=lambda: _request(directory, pilot, "sync")).pack(side="left")
    ttk.Button(buttons, text="Local requests", command=requests).pack(side="left", padx=8)

    def refresh():
        for widget, value in zip(labels, _view(directory, pilot)):
            widget.configure(text=value)
        frame.after(10000, refresh)

    refresh()
    frame.mainloop()


def run(directory, pilot, *, tray=False):
    if not tray:
        _window(directory, pilot)
        return 0
    import pystray
    from PIL import Image, ImageDraw
    image = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((2, 2, 62, 62), radius=15, fill="#212522")
    for start, end in (((17, 17), (47, 47)), ((17, 47), (47, 17))):
        draw.line((start, end), fill="#ff9a56", width=7)
    values = _view(directory, pilot)
    menu = pystray.Menu(
        pystray.MenuItem("Work status", lambda: _request(directory, pilot, "window"), default=True),
        *(pystray.MenuItem(lambda _, i=i: values[i], None, enabled=False) for i in range(5)),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Sync now", lambda: _request(directory, pilot, "sync")),
        pystray.MenuItem("Refresh status", lambda icon: refresh(icon)),
        pystray.MenuItem("Close tray only", lambda icon: icon.stop()))

    def refresh(icon):
        values[:] = _view(directory, pilot)
        icon.title = "XOVA · " + values[0]
        icon.update_menu()

    stop = threading.Event()

    def setup(icon):
        icon.visible = True
        while not stop.wait(30):
            refresh(icon)

    try:
        pystray.Icon("XOVA Presence", image, "XOVA · " + values[0], menu).run(setup)
    finally:
        stop.set()
    return 0
