"""Wallpaper library (the app's public face) + Windows desktop wallpaper setter."""
from __future__ import annotations

import ctypes
import shutil
import sys
from pathlib import Path

from PIL import Image, ImageDraw

EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp"}


class WallpaperLibrary:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        if not self.list():
            self._make_defaults()

    def list(self) -> list[Path]:
        return sorted(p for p in self.folder.iterdir() if p.suffix.lower() in EXTS)

    def add(self, src: Path) -> Path:
        src = Path(src)
        if src.suffix.lower() not in EXTS:
            raise ValueError("Unsupported image type")
        Image.open(src).verify()
        dst = self.folder / src.name
        n = 1
        while dst.exists():
            dst = self.folder / f"{src.stem}_{n}{src.suffix}"; n += 1
        shutil.copy2(src, dst)
        return dst

    def remove(self, p: Path) -> None:
        if p.parent.resolve() == self.folder.resolve() and p.exists():
            p.unlink()

    def _make_defaults(self):
        pal = [("midnight", (10, 14, 30), (40, 90, 140)), ("ember", (30, 10, 20), (200, 80, 60)),
               ("forest", (8, 24, 20), (50, 140, 100))]
        for name, c1, c2 in pal:
            w, h = 1920, 1080
            im = Image.new("RGB", (w, h)); d = ImageDraw.Draw(im)
            for y in range(h):
                t = y / h
                d.line([(0, y), (w, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(c1, c2)))
            im.save(self.folder / f"{name}.png")

    @staticmethod
    def set_desktop(p: Path) -> None:
        if sys.platform != "win32":
            raise OSError("Setting the desktop wallpaper is only implemented for Windows.")
        # SPI_SETDESKWALLPAPER=20, SPIF_UPDATEINIFILE|SPIF_SENDCHANGE=3
        if not ctypes.windll.user32.SystemParametersInfoW(20, 0, str(Path(p).resolve()), 3):
            raise OSError("Windows refused to change the wallpaper")
