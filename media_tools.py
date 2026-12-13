"""ffmpeg/ffprobe resolution — fixes "ffmpeg is not installed" for good.

Order: system ffmpeg → bundled binary from the imageio-ffmpeg pip package
(installed via requirements.txt, so `pip install -r requirements.txt` is
enough on Windows/macOS/Linux — no manual ffmpeg install needed).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path


def ffmpeg_path() -> str | None:
    found = shutil.which("ffmpeg")
    if found:
        return found
    try:
        import imageio_ffmpeg
        exe = imageio_ffmpeg.get_ffmpeg_exe()
        return exe if exe and Path(exe).exists() else None
    except Exception:
        return None


def ffprobe_path() -> str | None:
    return shutil.which("ffprobe")


def require_ffmpeg() -> str:
    path = ffmpeg_path()
    if not path:
        raise RuntimeError(
            "ffmpeg not found. Fix: pip install -r requirements.txt "
            "(bundles ffmpeg automatically), or install it manually — "
            "Windows: winget install ffmpeg · macOS: brew install ffmpeg · "
            "Ubuntu/Debian: sudo apt install ffmpeg")
    return path


def ffmpeg_version() -> str:
    path = ffmpeg_path()
    if not path:
        return "not found"
    try:
        out = subprocess.run([path, "-version"], capture_output=True,
                             text=True, timeout=10).stdout
        return out.splitlines()[0] if out else path
    except Exception:
        return path


def probe_media(path: Path) -> tuple[float, int, int]:
    """(duration_sec, width, height). Uses ffprobe if present, else parses
    `ffmpeg -i` output (imageio-ffmpeg bundles ffmpeg but not ffprobe)."""
    probe = ffprobe_path()
    if probe:
        out = subprocess.run(
            [probe, "-v", "error", "-select_streams", "v:0",
             "-show_entries", "stream=width,height",
             "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
            capture_output=True, text=True, timeout=30).stdout.strip().splitlines()
        width = height = 0
        duration = 0.0
        for line in out:
            parts = line.split(",")
            if len(parts) == 2 and parts[0].isdigit():
                width, height = int(parts[0]), int(parts[1])
            elif parts and parts[0].replace(".", "", 1).isdigit():
                duration = float(parts[0])
        if duration or width:
            return duration, width, height
    ffmpeg = ffmpeg_path()
    if not ffmpeg:
        return 0.0, 0, 0
    err = subprocess.run([ffmpeg, "-i", str(path)], capture_output=True,
                         text=True, timeout=30).stderr
    duration = 0.0
    m = re.search(r"Duration: (\d+):(\d+):([\d.]+)", err)
    if m:
        duration = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    width = height = 0
    m = re.search(r"Video:.*? (\d{2,5})x(\d{2,5})", err)
    if m:
        width, height = int(m.group(1)), int(m.group(2))
    return duration, width, height


def convert(path: Path, out: Path, args: list[str]) -> Path:
    """Run ffmpeg conversion; raises RuntimeError with a short reason."""
    cmd = [require_ffmpeg(), "-y", "-i", str(path), *args, str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if proc.returncode != 0 or not out.exists():
        tail = (proc.stderr or "").strip().splitlines()
        raise RuntimeError(tail[-1][:200] if tail else "ffmpeg conversion failed")
    return out
