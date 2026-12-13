"""SAANAND -- looks like a wallpaper manager; click the logo 4 times for the secure workspace."""
from __future__ import annotations

import socket
import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PIL import Image, ImageTk  # noqa: E402

from security.key_management import DecryptionError  # noqa: E402
from windows_app import linux_env  # noqa: E402
from windows_app.authentication import AuthError, AuthManager, LockedOut  # noqa: E402
from windows_app.config import Config  # noqa: E402
from windows_app.device_identity import DeviceIdentity  # noqa: E402
from windows_app.privacy import PrivacyManager  # noqa: E402
from windows_app.storage import WIPE_PHRASE, Vault  # noqa: E402
from windows_app.wallpaper import WallpaperLibrary  # noqa: E402

BG, PANEL, FG, MUTED, ACCENT, DANGER = "#0d1117", "#161b22", "#e6edf3", "#8b949e", "#2dd4bf", "#f85149"


def network_available() -> bool:
    """Detects a default route WITHOUT sending any packet (UDP connect only selects a route)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9)); s.close(); return True
    except OSError:
        return False


def style(root):
    root.configure(bg=BG)
    s = ttk.Style(root); s.theme_use("clam")
    s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, bordercolor=PANEL)
    s.configure("TButton", background=PANEL, foreground=FG, padding=6, borderwidth=0)
    s.map("TButton", background=[("active", "#21262d")])
    s.configure("Accent.TButton", background=ACCENT, foreground="#04201c")
    s.configure("Danger.TButton", background=DANGER, foreground="white")
    s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=24)
    s.configure("Treeview.Heading", background="#21262d", foreground=FG)
    s.configure("TLabel", background=BG, foreground=FG)
    s.configure("TCheckbutton", background=BG, foreground=FG)
    s.configure("TEntry", insertcolor=FG)


class Modal(tk.Toplevel):
    def __init__(self, parent, title):
        super().__init__(parent); self.title(title); self.configure(bg=BG)
        self.transient(parent); self.resizable(False, False)
        self.body = ttk.Frame(self, padding=16); self.body.pack()
        self.after(50, self.grab_set)

    def field(self, row, label, show=None):
        ttk.Label(self.body, text=label).grid(row=row, column=0, sticky="w", pady=3, padx=(0, 10))
        e = ttk.Entry(self.body, show=show, width=34); e.grid(row=row, column=1, pady=3)
        return e


class LoginDialog(Modal):
    def __init__(self, app):
        super().__init__(app, "Secure sign-in"); self.app = app
        _, q = app.auth.challenge()
        self.p1 = self.field(0, "Primary password", "•"); self.p2 = self.field(1, "Secondary password", "•")
        ttk.Label(self.body, text=q, foreground=ACCENT, wraplength=330).grid(row=2, column=0, columnspan=2, pady=(8, 2), sticky="w")
        self.ans = self.field(3, "Answer", "•")
        self.msg = ttk.Label(self.body, text="", foreground=DANGER); self.msg.grid(row=4, column=0, columnspan=2)
        bf = ttk.Frame(self.body); bf.grid(row=5, column=0, columnspan=2, pady=8)
        ttk.Button(bf, text="Unlock", style="Accent.TButton", command=self.go).pack(side="left", padx=4)
        ttk.Button(bf, text="Use recovery key…", command=self.recover).pack(side="left", padx=4)
        self.bind("<Return>", lambda e: self.go()); self.p1.focus_set()

    def go(self):
        try:
            master = self.app.auth.login(self.p1.get(), self.p2.get(), self.ans.get())
        except LockedOut as e:
            self.msg.config(text=str(e)); return
        except AuthError:
            self.msg.config(text=f"Authentication failed. {self.app.auth.attempts_left()} attempt(s) before lockout.")
            self.after(100, lambda: (self.destroy(), LoginDialog(self.app))); return
        self.destroy(); self.app.open_workspace(master)

    def recover(self):
        self.destroy(); RecoveryDialog(self.app)


class CredentialsMixin:
    def build_cred_fields(self):
        self.p1 = self.field(0, "Primary password", "•"); self.p2 = self.field(1, "Secondary password", "•")
        self.qs = []
        for i in range(3):
            q = self.field(2 + 2 * i, f"Question {i + 1}"); a = self.field(3 + 2 * i, f"Answer {i + 1}", "•")
            self.qs.append((q, a))

    def creds(self):
        return self.p1.get(), self.p2.get(), [(q.get(), a.get()) for q, a in self.qs]


class SetupDialog(Modal, CredentialsMixin):
    def __init__(self, app):
        super().__init__(app, "Create secure workspace"); self.app = app
        self.build_cred_fields()
        ttk.Label(self.body, text="Answers are case/spacing-insensitive. Nothing is recoverable without\nyour credentials or the recovery key shown next.",
                  foreground=MUTED).grid(row=8, column=0, columnspan=2, pady=6)
        ttk.Button(self.body, text="Create", style="Accent.TButton", command=self.go).grid(row=9, column=0, columnspan=2)

    def go(self):
        p1, p2, qas = self.creds()
        try:
            rk, master = self.app.auth.setup(p1, p2, qas)
        except (ValueError, AuthError) as e:
            messagebox.showerror("SAANAND", str(e), parent=self); return
        self.destroy(); ShowRecoveryKey(self.app, rk, lambda: self.app.open_workspace(master))


class ShowRecoveryKey(Modal):
    def __init__(self, app, key, then):
        super().__init__(app, "Recovery key"); self.then = then
        ttk.Label(self.body, text="Write this down and store it OFFLINE. It is shown once and is the only\nway back in if you forget a credential.", foreground=ACCENT).pack()
        t = tk.Text(self.body, height=3, width=48, bg=PANEL, fg=FG, relief="flat", font=("Consolas", 11), wrap="word")
        t.insert("1.0", key); t.config(state="disabled"); t.pack(pady=8)
        self.ok = tk.BooleanVar()
        ttk.Checkbutton(self.body, text="I have stored the recovery key safely", variable=self.ok, command=self.upd).pack()
        self.btn = ttk.Button(self.body, text="Continue", state="disabled", command=self.done); self.btn.pack(pady=8)
        self.protocol("WM_DELETE_WINDOW", lambda: None)

    def upd(self): self.btn.config(state="normal" if self.ok.get() else "disabled")
    def done(self): self.destroy(); self.then()


class RecoveryDialog(Modal, CredentialsMixin):
    def __init__(self, app):
        super().__init__(app, "Recover with recovery key"); self.app = app
        self.rk = self.field(0, "Recovery key")
        self.p1 = self.field(1, "NEW primary password", "•"); self.p2 = self.field(2, "NEW secondary password", "•")
        self.qs = []
        for i in range(3):
            q = self.field(3 + 2 * i, f"New question {i + 1}"); a = self.field(4 + 2 * i, f"Answer {i + 1}", "•")
            self.qs.append((q, a))
        ttk.Button(self.body, text="Recover", style="Accent.TButton", command=self.go).grid(row=9, column=0, columnspan=2, pady=8)

    def go(self):
        try:
            master = self.app.auth.recover(self.rk.get(), self.p1.get(), self.p2.get(), [(q.get(), a.get()) for q, a in self.qs])
        except (ValueError, AuthError) as e:
            messagebox.showerror("SAANAND", str(e), parent=self); return
        self.destroy(); self.app.open_workspace(master)


class Workspace(tk.Toplevel):
    def __init__(self, app, master_key):
        super().__init__(app); self.app = app; self.title("SAANAND Secure Workspace"); self.configure(bg=BG)
        self.geometry("820x520"); self.vault = Vault(app.cfg.vault_dir, master_key)
        top = ttk.Frame(self, padding=8); top.pack(fill="x")
        for text, cmd, st in [("Import…", self.imp, "Accent.TButton"), ("Export…", self.exp, "TButton"), ("Delete", self.dele, "TButton"),
                              ("Backup…", self.backup, "TButton"), ("Privacy screen", self.privacy, "TButton"),
                              ("Remote-support mode", self.remote, "TButton"), ("Linux…", self.linux, "TButton"),
                              ("Lock", self.close, "TButton"), ("Emergency lock", app.emergency_lock, "Danger.TButton")]:
            ttk.Button(top, text=text, command=cmd, style=st).pack(side="left", padx=2)
        self.tree = ttk.Treeview(self, columns=("name", "size", "added"), show="headings")
        for c, w in (("name", 420), ("size", 100), ("added", 160)):
            self.tree.heading(c, text=c.title()); self.tree.column(c, width=w)
        self.tree.pack(fill="both", expand=True, padx=8, pady=4)
        bot = ttk.Frame(self, padding=8); bot.pack(fill="x")
        self.net = ttk.Label(bot, text="", foreground=MUTED); self.net.pack(side="left")
        ttk.Button(bot, text="Secure wipe…", style="Danger.TButton", command=self.wipe).pack(side="right")
        self.protocol("WM_DELETE_WINDOW", self.close); self.refresh(); self.poll_net()

    def poll_net(self):
        if self.winfo_exists():
            on = network_available()
            self.net.config(text=f"Host network: {'AVAILABLE' if on else 'offline'}  |  SAANAND itself makes no network connections  |  Linux VM network: {'ON' if self.app.vm_net else 'OFF'}")
            self.after(5000, self.poll_net)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in self.vault.list_files():
            self.tree.insert("", "end", iid=r["id"], values=(r["name"], f"{r['size']:,} B", time.strftime("%Y-%m-%d %H:%M", time.localtime(r["added"]))))

    def sel(self):
        s = self.tree.selection()
        return s[0] if s else None

    def imp(self):
        for f in filedialog.askopenfilenames(parent=self, title="Select files to encrypt"):
            try: self.vault.import_file(Path(f))
            except Exception as e: messagebox.showerror("Import failed", str(e), parent=self)
        self.refresh()

    def exp(self):
        fid = self.sel()
        if not fid: return
        name = self.tree.item(fid)["values"][0]
        dest = filedialog.asksaveasfilename(parent=self, initialfile=name, title="Export decrypted copy to…")
        if dest:
            try: self.vault.export_file(fid, Path(dest))
            except (DecryptionError, OSError) as e: messagebox.showerror("Export failed", str(e), parent=self)

    def dele(self):
        fid = self.sel()
        if fid and messagebox.askyesno("Delete", "Permanently delete the selected file from the vault?", icon="warning", parent=self):
            self.vault.delete(fid); self.refresh()

    def backup(self):
        dest = filedialog.asksaveasfilename(parent=self, defaultextension=".zip", initialfile="saanand-backup.zip", title="Save encrypted backup")
        if dest:
            n = self.vault.backup(Path(dest)); messagebox.showinfo("Backup", f"{n} encrypted items saved.\nRestore needs your credentials or recovery key.", parent=self)

    def privacy(self): self.app.privacy.toggle(self)

    def remote(self):
        if messagebox.askyesno("Remote-support mode", "This LOCKS the workspace and shows a black screen over SAANAND while someone else views your screen. Continue?", parent=self):
            self.app.remote_support()

    def linux(self): self.app.launch_linux(self)

    def wipe(self):
        if not messagebox.askokcancel("Secure wipe", "This irreversibly destroys the vault and all encrypted files. A recovery key will NOT help afterwards.\n\nMake a backup first if unsure.", icon="warning", parent=self):
            return
        d = Modal(self, "Type to confirm"); d.transient(self)
        ttk.Label(d.body, text=f'Type exactly:  {WIPE_PHRASE}').pack()
        e = ttk.Entry(d.body, width=34); e.pack(pady=6); e.focus_set()
        def go():
            try: self.vault.wipe_all(e.get())
            except PermissionError as ex: messagebox.showerror("Cancelled", str(ex), parent=d); return
            self.app.auth.forget_local_state(); d.destroy(); self.destroy(); self.app.workspace = None
            messagebox.showinfo("SAANAND", "Vault wiped.")
        ttk.Button(d.body, text="Wipe permanently", style="Danger.TButton", command=go).pack()

    def close(self):
        self.vault.lock(); self.app.privacy.deactivate(); self.app.workspace = None; self.destroy()


class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title("SAANAND Wallpaper Manager"); self.geometry("860x520"); style(self)
        self.cfg = Config(); self.auth = AuthManager(self.cfg, DeviceIdentity(self.cfg.dir))
        self.lib = WallpaperLibrary(self.cfg.dir / "wallpapers"); self.workspace = None; self.vm_net = False
        self.clicks: list[float] = []
        self.privacy = PrivacyManager(self, int(self.cfg.get("auto_lock_minutes")) * 60, self.lock_workspace)
        head = ttk.Frame(self, padding=10); head.pack(fill="x")
        self.logo = tk.Canvas(head, width=44, height=44, bg=BG, highlightthickness=0, cursor="hand2"); self.logo.pack(side="left")
        self.logo.create_oval(3, 3, 41, 41, outline=ACCENT, width=3); self.logo.create_text(22, 22, text="S", fill=ACCENT, font=("Segoe UI", 18, "bold"))
        self.logo.bind("<Button-1>", self.logo_click)
        ttk.Label(head, text="  Wallpaper Manager", font=("Segoe UI", 15)).pack(side="left")
        body = ttk.Frame(self, padding=10); body.pack(fill="both", expand=True)
        left = ttk.Frame(body); left.pack(side="left", fill="y")
        self.lb = tk.Listbox(left, width=28, bg=PANEL, fg=FG, selectbackground=ACCENT, selectforeground="#04201c", relief="flat", highlightthickness=0)
        self.lb.pack(fill="y", expand=True); self.lb.bind("<<ListboxSelect>>", self.preview)
        bf = ttk.Frame(left); bf.pack(pady=6)
        for t, c in (("Add…", self.add), ("Remove", self.remove), ("Set as desktop", self.set_desktop)):
            ttk.Button(bf, text=t, command=c).pack(side="left", padx=2)
        self.canvas = tk.Canvas(body, bg=PANEL, highlightthickness=0); self.canvas.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.canvas.bind("<Configure>", lambda e: self.preview()); self.reload()

    def reload(self):
        self.items = self.lib.list(); self.lb.delete(0, "end")
        for p in self.items: self.lb.insert("end", p.stem)
        if self.items: self.lb.selection_set(0); self.preview()

    def cur(self):
        s = self.lb.curselection(); return self.items[s[0]] if s else None

    def preview(self, _e=None):
        p = self.cur()
        if not p: return
        w, h = max(self.canvas.winfo_width(), 50), max(self.canvas.winfo_height(), 50)
        im = Image.open(p); im.thumbnail((w, h)); self.tkimg = ImageTk.PhotoImage(im)
        self.canvas.delete("all"); self.canvas.create_image(w // 2, h // 2, image=self.tkimg)

    def add(self):
        for f in filedialog.askopenfilenames(title="Add wallpapers", filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.gif *.webp")]):
            try: self.lib.add(Path(f))
            except Exception as e: messagebox.showerror("Wallpaper", str(e))
        self.reload()

    def remove(self):
        p = self.cur()
        if p and messagebox.askyesno("Remove", f"Remove {p.name}?"): self.lib.remove(p); self.reload()

    def set_desktop(self):
        p = self.cur()
        try:
            if p: self.lib.set_desktop(p)
        except OSError as e: messagebox.showerror("Wallpaper", str(e))

    # ---- secret entry ----
    def logo_click(self, _e):
        now = time.monotonic(); win = float(self.cfg.get("logo_click_window_s"))
        self.clicks = [t for t in self.clicks if now - t < win] + [now]
        if len(self.clicks) >= int(self.cfg.get("logo_clicks")):
            self.clicks.clear()
            if self.workspace: self.workspace.lift(); return
            SetupDialog(self) if not self.auth.is_initialized() else LoginDialog(self)

    def open_workspace(self, master): self.workspace = Workspace(self, master)

    def lock_workspace(self):
        if self.workspace: self.workspace.close()

    def emergency_lock(self):
        """Non-destructive: lock vault, drop keys, clear clipboard, hide to wallpaper view."""
        self.lock_workspace()
        try: self.clipboard_clear(); self.update()
        except tk.TclError: pass
        self.privacy.deactivate()
        for w in self.winfo_children():
            if isinstance(w, tk.Toplevel): w.destroy()

    def remote_support(self):
        self.lock_workspace(); self.privacy.activate(self, "Privacy mode — workspace locked (Esc / double-click to show)")

    def launch_linux(self, parent):
        iso = self.cfg.get("linux_iso")
        if not iso or not Path(iso).is_file():
            iso = filedialog.askopenfilename(parent=parent, title="Select SAANAND Linux ISO", filetypes=[("ISO", "*.iso")])
            if not iso: return
            self.cfg.set("linux_iso", iso)
        self.vm_net = messagebox.askyesno("Linux networking", "Enable network access inside the Linux VM for this session?\n\nNo = fully offline (recommended).", default="no", parent=parent)
        try:
            linux_env.launch(Path(iso), memory_mb=int(self.cfg.get("linux_memory_mb")), network=self.vm_net,
                             data_drive=Path(self.cfg.get("linux_data_drive")) if self.cfg.get("linux_data_drive") else None)
        except (OSError, FileNotFoundError) as e: messagebox.showerror("Linux", str(e), parent=parent)


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
