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
    return [headline, status["repo"] or "No repository", policy,
            f"Last contact  {_when(status['last_contact'])}",
            f"Queued reports  {status['queued']}    Requests  {len(status['requests'])}",
            status.get("last_event") or "No recent activity",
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
    ttk.Button(content, text="Sync now", command=lambda: _request(directory, pilot, "sync")).pack(anchor="w", pady=8)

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
