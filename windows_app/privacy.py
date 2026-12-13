"""User-controlled privacy: black screen, idle auto-lock, remote-support mode.

Everything here acts only on SAANAND's own windows. It does not touch OS security, accessibility
or monitoring features, and it is always visible/undoable by the user.
"""
from __future__ import annotations

import time
import tkinter as tk


class PrivacyManager:
    def __init__(self, root: tk.Tk, idle_seconds: int, on_idle):
        self.root, self.idle_seconds, self.on_idle = root, idle_seconds, on_idle
        self._last = time.monotonic()
        self._overlay: tk.Toplevel | None = None
        self._target = None
        for ev in ("<Motion>", "<KeyPress>", "<ButtonPress>"):
            root.bind_all(ev, self._touch, add="+")
        self._tick()

    @property
    def active(self) -> bool:
        return self._overlay is not None

    def _touch(self, _e=None):
        self._last = time.monotonic()

    def _tick(self):
        if self.idle_seconds > 0 and time.monotonic() - self._last > self.idle_seconds:
            self._last = time.monotonic()
            self.on_idle()
        if self._overlay is not None:
            self._fit()
        self.root.after(500, self._tick)

    def _fit(self):
        t = self._target
        try:
            self._overlay.geometry(f"{t.winfo_width()}x{t.winfo_height()}+{t.winfo_rootx()}+{t.winfo_rooty()}")
        except tk.TclError:
            self.deactivate()

    def activate(self, target: tk.Misc, banner: str = ""):
        """Cover `target` with an opaque black screen. Esc or double-click reveals it again."""
        if self._overlay is not None:
            return
        self._target = target
        ov = tk.Toplevel(target)
        ov.overrideredirect(True)
        ov.configure(bg="black", cursor="arrow")
        ov.attributes("-topmost", True)
        if banner:
            tk.Label(ov, text=banner, fg="#333", bg="black", font=("Segoe UI", 9)).pack(side="bottom", pady=6)
        ov.bind("<Escape>", lambda e: self.deactivate())
        ov.bind("<Double-Button-1>", lambda e: self.deactivate())
        self._overlay = ov
        target.update_idletasks()
        self._fit()
        ov.focus_force()

    def deactivate(self):
        if self._overlay is not None:
            try:
                self._overlay.destroy()
            finally:
                self._overlay = None

    def toggle(self, target):
        self.deactivate() if self.active else self.activate(target)
