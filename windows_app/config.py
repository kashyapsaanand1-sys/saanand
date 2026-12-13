"""Non-secret application settings (JSON). Nothing sensitive is ever stored here."""
from __future__ import annotations

import json
import os
from pathlib import Path

APP_NAME = "SAANAND"

DEFAULTS = {
    "vault_path": None,            # None -> <data_dir>/vault ; set to an external drive for portability
    "max_failed_attempts": 5,      # failures before temporary lockout begins (3-20)
    "lockout_base_seconds": 30,    # doubles with each further failure, capped at 24 h
    "auto_lock_minutes": 5,        # 0 disables idle auto-lock
    "logo_clicks": 4,
    "logo_click_window_s": 3.0,
    "linux_iso": None,
    "linux_data_drive": None,
    "linux_memory_mb": 2048,
}


def default_data_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    d = Path(base) / APP_NAME
    d.mkdir(parents=True, exist_ok=True)
    return d


class Config:
    def __init__(self, data_dir: Path | None = None):
        self.dir = Path(data_dir) if data_dir else default_data_dir()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "config.json"
        self.values = dict(DEFAULTS)
        if self.path.exists():
            try:
                self.values.update(json.loads(self.path.read_text("utf-8")))
            except (OSError, ValueError):
                pass
        self.values["max_failed_attempts"] = min(20, max(3, int(self.values["max_failed_attempts"])))

    def get(self, key):
        return self.values.get(key, DEFAULTS.get(key))

    def set(self, key, value):
        self.values[key] = value
        self.save()

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.values, indent=2), "utf-8")
        os.replace(tmp, self.path)

    @property
    def vault_dir(self) -> Path:
        p = Path(self.get("vault_path")) if self.get("vault_path") else self.dir / "vault"
        p.mkdir(parents=True, exist_ok=True)
        return p
