"""Download engine: yt-dlp for 1,000+ sites + public Telegram posts.

Design notes (from researching the best open-source bots):
- Prefer H.264 MP4 so Telegram plays it inline (AV1/VP9 often won't).
- Run yt-dlp in a thread; a shared dict carries progress to the async UI.
- If the file beats Telegram's size cap, re-encode with ffmpeg to fit
  instead of just failing (unless a local Bot API server raises the cap).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import yt_dlp

import media_tools

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)


class DownloadCancelled(Exception):
    pass


class DownloadError(Exception):
    """kind: 'login' (needs cookies/session), 'unsupported', 'gone', 'generic'."""

    def __init__(self, message: str, kind: str = "generic"):
        super().__init__(message)
        self.kind = kind


def extract_url(text: str) -> str | None:
    m = URL_RE.search(text or "")
    return m.group(0).rstrip(").,!") if m else None


def validate_public_url(url: str) -> str:
    """SSRF guard: http(s) only, and the host must resolve to a public IP."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise DownloadError("That doesn't look like a valid http(s) link.")
    host = p.hostname.lower()
    if host in ("localhost",) or host.endswith(".local"):
        raise DownloadError("Local addresses aren't allowed.")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise DownloadError("Couldn't resolve that link's host.")
    # Explicit private ranges. (Not ip.is_private: it also flags 198.18.0.0/15,
    # which fake-IP DNS proxies use for *public* hosts — that would block
    # every legitimate link on such networks.)
    blocked = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
        "::1/128", "fc00::/7", "fe80::/10")]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in blocked):
            raise DownloadError("That link points to a private address — blocked for safety.")
    return url


def is_telegram_post(url: str) -> bool:
    p = urlparse(url)
    return p.hostname in ("t.me", "telegram.me") and len([s for s in p.path.split("/") if s]) >= 2


def _telegram_media_url(url: str) -> str | None:
    """Public t.me posts expose the video in the embed page (og:video)."""
    embed = url.split("?")[0].rstrip("/") + "?embed=1"
    req = urllib.request.Request(embed, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        page = r.read().decode("utf-8", "ignore")
    for pat in (r'property="og:video" content="([^"]+)"',
                r'<video[^>]+src="([^"]+)"'):
        m = re.search(pat, page)
        if m:
            return m.group(1).replace("&amp;", "&")
    return None


def find_cookies() -> Path | None:
    """Cookies file: COOKIES_FILE env, else auto-detect next to the bot.

    Just drop a `cookies.txt` beside bot.py — no .env edit needed.
    """
    env = os.getenv("COOKIES_FILE", "").strip()
    candidates = [Path(env)] if env else []
    here = Path(__file__).parent
    candidates += [here / "cookies.txt", Path("cookies.txt"),
                   here / "instagram_cookies.txt", here / "youtube_cookies.txt"]
    for c in candidates:
        if c and c.exists() and c.stat().st_size > 0:
            return c
    return None


def cookies_status() -> str:
    path = find_cookies()
    if path:
        try:
            text = path.read_text(errors="ignore")
        except Exception:
            text = ""
        sites = [name for name, needle in
                 (("Instagram", "instagram.com"), ("YouTube", "youtube.com"),
                  ("TikTok", "tiktok.com")) if needle in text]
        return f"{path.name} ({', '.join(sites) if sites else 'no known sites inside'})"
    browser = os.getenv("COOKIES_FROM_BROWSER", "").strip()
    return f"from {browser} browser" if browser else "none — Instagram/private videos will fail"


def _ydl_opts(extra: dict | None = None) -> dict:
    opts = {
        "quiet": True, "no_warnings": True, "noplaylist": True, "noprogress": True,
        "socket_timeout": 12, "retries": 3, "fragment_retries": 3,
        "extractor_retries": 1, "file_access_retries": 2,
        "concurrent_fragment_downloads": 16, "http_chunk_size": 10485760,
        "continuedl": True,
        "http_headers": {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
    }
    # Behind a TLS-inspecting proxy, SSL_CERT_FILE points at its CA bundle;
    # tell yt-dlp to use system certs instead of certifi so verification passes.
    ca = os.getenv("SSL_CERT_FILE", "").strip()
    if ca and Path(ca).exists():
        opts["compat_opts"] = {"no-certifi"}
    import shutil as _sh
    if _sh.which("node"):
        opts["js_runtimes"] = {"node": {}}
    ffmpeg = media_tools.ffmpeg_path()
    if ffmpeg:
        opts["ffmpeg_location"] = ffmpeg
    cookies = find_cookies()
    if cookies:
        opts["cookiefile"] = str(cookies)
    browser = os.getenv("COOKIES_FROM_BROWSER", "").strip().lower()
    if browser and not cookies:
        # e.g. COOKIES_FROM_BROWSER=chrome — yt-dlp reads the browser profile.
        # Chrome must be fully closed on Windows for this to work.
        opts["cookiesfrombrowser"] = (browser,)
    try:
        import curl_cffi  # noqa: F401
        from yt_dlp.networking.impersonate import ImpersonateTarget
        opts["impersonate"] = ImpersonateTarget("chrome")
    except Exception:
        pass
    if extra:
        opts.update(extra)
    return opts


def _no_login_variants(extra: dict) -> list[dict]:
    """Fallback anonymous option sets.

    Public videos should never require an account: if the first attempt
    (with any configured cookies) hits a sign-in/bot wall, retry as
    anonymous TV/mobile/web clients, which YouTube serves without login,
    and retry other sites without cookies + browser impersonation.
    """
    variants = []
    yt_clients = [
        ["tv", "android_vr", "ios"],
        ["mweb", "web_safari", "android"],
        ["tv_embedded", "web_embedded"],
    ]
    for clients in yt_clients:
        o = _ydl_opts(dict(extra))
        o.pop("cookiefile", None); o.pop("cookiesfrombrowser", None)
        o["extractor_args"] = {"youtube": {"player_client": clients}}
        variants.append(o)
    o = _ydl_opts(dict(extra))
    o.pop("cookiefile", None); o.pop("cookiesfrombrowser", None)
    variants.append(o)
    return variants


def _is_login_wall(err: str) -> bool:
    """Retryable with another anonymous client: sign-in/bot walls AND
    'Requested format is not available' (some clients return no usable
    formats from cloud IPs). Only stop early for gone/unsupported."""
    low = err.lower()
    if any(k in low for k in ("unsupported url", "video unavailable",
                              "has been removed", "account associated")):
        return False
    return True


def is_iwantclips(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host == "iwantclips.com" or host.endswith(".iwantclips.com")


def _iwantclips_media(url: str) -> dict:
    """iwantclips has no yt-dlp extractor; parse the clip page for its
    public preview video (og:video / mp4 / m3u8 in page JSON). Full
    purchased clips need the account session via cookies.txt."""
    import html as _html
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
               "Referer": "https://iwantclips.com/"}
    cookies = find_cookies()
    if cookies:
        pairs = []
        for line in cookies.read_text(errors="ignore").splitlines():
            parts = line.split("\t")
            if len(parts) >= 7 and "iwantclips" in parts[0]:
                pairs.append(f"{parts[5]}={parts[6]}")
        if pairs:
            headers["Cookie"] = "; ".join(pairs)
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        page = r.read().decode("utf-8", "ignore")
    page = _html.unescape(page).replace("\\/", "/")
    title_m = (re.search(r'property="og:title" content="([^"]+)"', page)
               or re.search(r"<title>([^<]+)</title>", page))
    thumb_m = re.search(r'property="og:image" content="([^"]+)"', page)
    candidates = []
    og = re.search(r'property="og:video(?::url)?" content="([^"]+)"', page)
    if og:
        candidates.append(og.group(1))
    candidates += re.findall(r'https?://[^\s"\'<>]+?\.(?:mp4|m3u8)(?:\?[^\s"\'<>]*)?', page)
    seen, media = set(), []
    for c in candidates:
        c = c.rstrip(").,")
        if c not in seen:
            seen.add(c)
            media.append(c)
    if not media:
        raise DownloadError(
            "No public preview video found on that iwantclips page. "
            "Purchased/full clips need the account session (cookies).", kind="login")
    def score(u: str) -> int:
        return next((int(h) for h in ("2160", "1440", "1080", "720", "480", "360")
                     if h in u), 0)
    media.sort(key=score, reverse=True)
    return {"title": (title_m.group(1).strip() if title_m else "iwantclips video"),
            "duration": None,
            "thumbnail": thumb_m.group(1) if thumb_m else None,
            "_direct": media[0]}


def probe(url: str) -> dict:
    """Metadata only — title, duration, thumbnail — for the quality card."""
    if is_iwantclips(url):
        return _iwantclips_media(url)
    if is_telegram_post(url):
        media = _telegram_media_url(url)
        if not media:
            raise DownloadError("No public video found in that Telegram post (private channels can't be fetched).")
        return {"title": "Telegram video", "duration": None, "thumbnail": None, "_direct": media}
    extra = {"skip_download": True, "socket_timeout": 15, "retries": 1,
             "extractor_retries": 1, "format": "bv*+ba/b/best"}
    attempts = [_ydl_opts(extra)] + _no_login_variants(extra)
    info, last_err = None, None
    for i, opts in enumerate(attempts):
        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=False)
            fmts = info.get("formats") or []
            usable = [f for f in fmts if f.get("vcodec") not in (None, "none")
                      or f.get("acodec") not in (None, "none")]
            if fmts and not usable and i < len(attempts) - 1:
                info = None
                continue
            break
        except yt_dlp.utils.DownloadError as e:
            last_err = e
            if not _is_login_wall(str(e)) or i == len(attempts) - 1:
                break
    if info is None:
        raise DownloadError(*_friendly(str(last_err))) from last_err
    if info.get("_type") == "playlist" and info.get("entries"):
        info = next((e for e in info["entries"] if e), info)
    return info


def _friendly(err: str) -> tuple[str, str]:
    low = err.lower()
    if any(k in low for k in ("private", "login", "sign in", "log in",
                              "age-restricted", "age restricted", "confirm your age",
                              "cookies", "authentication", "403", "forbidden")):
        if "private" in low or "age" in low:
            return ("This one is private or age-restricted, so the site itself blocks it.", "login")
        return ("The site is blocking this server right now. Try again in a minute.", "login")
    if "requested format" in low or "no video formats" in low:
        return ("That site didn't offer a downloadable format from here. Try again in a minute, or try another link.", "generic")
    if "unsupported url" in low:
        return ("That site isn't supported yet. YouTube, TikTok, Instagram, X, Reddit and 1,000+ others work.", "unsupported")
    if "unavailable" in low or "removed" in low or "deleted" in low:
        return ("That video is unavailable or was removed.", "gone")
    msg = err.splitlines()[-1][:220] if err else "Download failed."
    return ((msg[7:] if msg.startswith("ERROR: ") else msg), "generic")


def format_selector(quality: str) -> str:
    if quality == "audio":
        return "ba/b"
    if quality == "best":
        return ("bv*[height<=1080][ext=mp4][vcodec^=avc1]+ba[acodec^=mp4a]/"
                "bv*[height<=1080]+ba[acodec^=mp4a]/"
                "b[height<=1080][ext=mp4]/bv*+ba/b")
    h = quality.rstrip("p")
    return (f"bv*[height<={h}][ext=mp4][vcodec^=avc1]+ba[acodec^=mp4a]/"
            f"bv*[height<={h}]+ba[acodec^=mp4a]/b[height<={h}][ext=mp4]/"
            f"bv*[height<={h}]+ba/b[height<={h}]/b")



def _audio_codec(path: Path) -> str | None:
    """First audio stream codec, or None if the file has no audio."""
    import subprocess
    probe = media_tools.ffprobe_path()
    if probe:
        try:
            out = subprocess.run(
                [probe, "-v", "error", "-select_streams", "a:0",
                 "-show_entries", "stream=codec_name", "-of", "csv=p=0", str(path)],
                capture_output=True, text=True, timeout=20)
            codec = out.stdout.strip()
            return codec or None
        except Exception:
            return "unknown"
    try:
        out = subprocess.run([media_tools.require_ffmpeg(), "-i", str(path)],
                             capture_output=True, text=True, timeout=20)
        import re as _re
        m = _re.search(r"Audio:\s*(\w+)", out.stderr)
        return m.group(1) if m else None
    except Exception:
        return "unknown"


def _ensure_sound(path: Path, state: dict) -> Path:
    """Guarantee playable sound: re-encode non-AAC audio (e.g. opus merged
    into MP4, which phones/Telegram play silent) to AAC, video untouched."""
    if path.suffix.lower() not in (".mp4", ".mov", ".mkv", ".webm", ".m4v"):
        return path
    codec = _audio_codec(path)
    if codec in ("aac", "mp3", "unknown"):
        return path
    if codec is None:
        raise DownloadError("That video came without sound — tap to try again.")
    state.update(stage="Fixing sound", pct=None)
    import subprocess
    out = path.with_name(path.stem + "_sound.mp4")
    cmd = [media_tools.require_ffmpeg(), "-y", "-i", str(path),
           "-map", "0:v:0", "-map", "0:a:0", "-c:v", "copy",
           "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", str(out)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0 or not out.exists() or out.stat().st_size == 0:
        out.unlink(missing_ok=True)
        return path
    path.unlink(missing_ok=True)
    return out

def download(url: str, quality: str, out_dir: Path, state: dict) -> Path:
    """Blocking download; call via asyncio.to_thread. `state` gets progress."""
    out_dir.mkdir(parents=True, exist_ok=True)
    direct = state.pop("_direct", None)
    if is_iwantclips(url) and not direct:
        direct = _iwantclips_media(url)["_direct"]
    if is_telegram_post(url) and not direct:
        direct = _telegram_media_url(url)
    target = direct or url

    def hook(d: dict) -> None:
        if state.get("cancelled"):
            raise DownloadCancelled()
        if d.get("status") == "downloading":
            total = d.get("total_bytes") or d.get("total_bytes_estimate") or 0
            done = d.get("downloaded_bytes") or 0
            state.update(stage="Downloading", downloaded=done, total=total,
                         speed=d.get("speed") or 0, eta=d.get("eta"),
                         pct=(done / total * 100) if total else None)
        elif d.get("status") == "finished":
            state.update(stage="Converting", pct=None)

    extra = {
        "format": format_selector(quality),
        "outtmpl": str(out_dir / "%(id)s.%(ext)s"),
        "progress_hooks": [hook],
        "merge_output_format": "mp4",
        "writethumbnail": quality == "audio",
    }
    if quality == "audio":
        extra["postprocessors"] = [
            {"key": "FFmpegExtractAudio", "preferredcodec": "mp3", "preferredquality": "320"},
            {"key": "EmbedThumbnail"},
            {"key": "FFmpegMetadata"},
        ]
    base_attempts = [_ydl_opts(extra)] + _no_login_variants(extra)
    attempts = []
    for o in base_attempts:
        attempts.append(o)
        for fmt in ("bv*+ba[acodec^=mp4a]/b[ext=mp4]/b", "b/best"):
            if o.get("format") != fmt:
                o2 = dict(o); o2["format"] = fmt; attempts.append(o2)
    path, last_err = None, None
    for i, opts in enumerate(attempts):
        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(target, download=True)
                path = Path(ydl.prepare_filename(info))
            break
        except DownloadCancelled:
            raise
        except yt_dlp.utils.DownloadError as e:
            if state.get("cancelled"):
                raise DownloadCancelled() from e
            last_err = e
            if not _is_login_wall(str(e)) or i == len(attempts) - 1:
                break
            state.update(stage="Retrying…", pct=None)
    if path is None:
        raise DownloadError(*_friendly(str(last_err))) from last_err

    if quality == "audio":
        path = path.with_suffix(".mp3")
    if not path.exists():  # merged/renamed by post-processing
        candidates = sorted(out_dir.glob("*.*"), key=lambda p: p.stat().st_mtime, reverse=True)
        candidates = [c for c in candidates if c.suffix not in (".part", ".ytdl", ".jpg", ".webp")]
        if not candidates:
            raise DownloadError("Download finished but no file was produced.")
        path = candidates[0]
    if quality != "audio":
        path = _ensure_sound(path, state)
    return path


def probe_media(path: Path) -> tuple[float, int, int]:
    return media_tools.probe_media(path)


def compress_to_fit(path: Path, max_bytes: int, state: dict) -> Path:
    """Re-encode H.264/AAC at a bitrate that lands under the size cap."""
    duration, width, height = probe_media(path)
    if not duration:
        raise DownloadError("File is too large for Telegram and couldn't be compressed.")
    state.update(stage="Compressing to fit", pct=None)
    audio_kbps = 96
    total_kbps = max(180, int(max_bytes * 8 / duration / 1000 * 0.94))
    video_kbps = max(120, total_kbps - audio_kbps)
    scale = "scale='min(1280,iw)':-2" if width > 1280 else "scale=trunc(iw/2)*2:trunc(ih/2)*2"
    out = path.with_name(path.stem + "_fit.mp4")
    cmd = [media_tools.require_ffmpeg(), "-y", "-i", str(path), "-vf", scale,
           "-c:v", "libx264", "-preset", "veryfast",
           "-b:v", f"{video_kbps}k", "-maxrate", f"{video_kbps}k",
           "-bufsize", f"{video_kbps * 2}k",
           "-c:a", "aac", "-b:a", f"{audio_kbps}k",
           "-movflags", "+faststart", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    if proc.returncode != 0 or not out.exists():
        raise DownloadError("Compression failed — try a lower quality like 480p.")
    return out


GALLERY_SITES = ("instagram.com", "tiktok.com", "twitter.com", "x.com",
                 "pinterest.", "reddit.com", "facebook.com",
                 "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
                 "redtube.com", "youporn.com", "spankbang.com", "eporner.com",
                 "iwantclips.com")


def gallery_candidate(url: str) -> bool:
    return any(site in url.lower() for site in GALLERY_SITES)


def gallery_download(url: str, out_dir: Path, state: dict) -> list[Path]:
    """Fallback engine (gallery-dl) for photo posts / carousels / reels
    that yt-dlp can't read. Uses the same cookies.txt if present."""
    import shutil as _shutil
    import subprocess as _sp
    exe = _shutil.which("gallery-dl")
    if not exe:
        # pip-installed entry point next to the running python
        import sys
        cand = Path(sys.executable).parent / "gallery-dl"
        exe = str(cand) if cand.exists() else None
    if not exe:
        raise DownloadError("gallery-dl not installed — pip install -r requirements.txt")
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "-d", str(out_dir), "--no-mtime"]
    cookies = find_cookies()
    if cookies:
        cmd += ["--cookies", str(cookies)]
    cmd.append(url)
    state.update(stage="Trying gallery engine", pct=None)
    proc = _sp.run(cmd, capture_output=True, text=True, timeout=600)
    files = [p for p in sorted(out_dir.rglob("*"))
             if p.is_file() and p.suffix.lower() in
             (".mp4", ".mov", ".webm", ".jpg", ".jpeg", ".png", ".webp", ".gif")]
    if not files:
        err = (proc.stderr or proc.stdout or "").lower()
        if any(k in err for k in ("login", "401", "403", "private", "redirect")):
            raise DownloadError("This needs a logged-in session (cookies).", kind="login")
        raise DownloadError("Gallery engine found no media at that link.")
    return files
