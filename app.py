"""iDoctor Downloader — website version of the @idoctorhub_bot Telegram bot.

Paste a link -> pick quality -> live progress -> download the file.
Reuses the bot's download engine (downloader.py / media_tools.py, copied
unchanged). Public links only, including public Google Drive/Docs links.
No Telegram downloads on the website, no private Drive account access,
no X bookmarks — those stay in the bot.

Run:  python app.py            (PORT env, default 8080)
"""
from __future__ import annotations

import asyncio
import os
import re
import secrets
import shutil
import time
import urllib.parse
import urllib.request
from pathlib import Path

from aiohttp import web

import downloader
from downloader import DownloadCancelled, DownloadError

BASE = Path(__file__).parent
DOWNLOADS = BASE / "downloads"
DOWNLOADS.mkdir(exist_ok=True)

# Optional logged-in session for sites that bot-block cloud IPs (YouTube).
# Set COOKIES_TXT as a secret env var (Netscape cookies.txt contents);
# it is written to a private file at boot and never served or logged.
# PO-token provider (no-login YouTube): local token server, localhost only.
try:
    import shutil as _sh, subprocess as _sp
    _pot = "/opt/bgutil/server/build/main.js"
    if _sh.which("node") and os.path.exists(_pot):
        _sp.Popen(["node", _pot], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
except Exception:
    pass
_cookies_txt = os.getenv("COOKIES_TXT", "").strip()
if _cookies_txt:
    _cookie_path = BASE / "cookies.txt"
    _cookie_path.write_text(_cookies_txt + "\n")
    try:
        _cookie_path.chmod(0o600)
    except OSError:
        pass
    os.environ["COOKIES_FILE"] = str(_cookie_path)

MAX_DURATION_SEC = int(os.getenv("MAX_DURATION_MIN", "60")) * 60
MAX_FILE_MB = int(os.getenv("MAX_FILE_MB", "500"))
CONCURRENT = int(os.getenv("CONCURRENT_DOWNLOADS", "2"))
FILE_TTL_SEC = 3600  # finished files are deleted after 1 hour

JOBS: dict[str, dict] = {}
SEMAPHORE = asyncio.Semaphore(CONCURRENT)
RATE: dict[str, list[float]] = {}


def rate_limited(ip: str, limit: int = 20, window: int = 600) -> bool:
    now = time.time()
    hits = [t for t in RATE.get(ip, []) if now - t < window]
    hits.append(now)
    RATE[ip] = hits
    return len(hits) > limit


def platform_of(url: str) -> str:
    host = re.sub(r"^www\.", "", (re.search(r"https?://([^/]+)", url) or [None, ""])[1].lower())
    table = {
        "youtube.com": "YouTube", "youtu.be": "YouTube", "tiktok.com": "TikTok",
        "instagram.com": "Instagram", "x.com": "X", "twitter.com": "X",
        "facebook.com": "Facebook", "fb.watch": "Facebook", "reddit.com": "Reddit",
        "drive.google.com": "Google Drive", "docs.google.com": "Google Docs", "vimeo.com": "Vimeo", "twitch.tv": "Twitch",
        "soundcloud.com": "SoundCloud", "pinterest.com": "Pinterest",
        "pornhub.com": "Video", "xvideos.com": "Video", "xnxx.com": "Video",
        "xhamster.com": "Video", "redtube.com": "Video", "youporn.com": "Video",
        "spankbang.com": "Video", "eporner.com": "Video", "tube8.com": "Video",
        "iwantclips.com": "Video",
    }
    for key, name in table.items():
        if host == key or host.endswith("." + key):
            return name
    return "Web"


# --- Google Docs / Drive (public links only) ---
GOOGLE_RE = re.compile(
    r"https?://(docs|drive)\.google\.com/(document|spreadsheets|presentation|forms|drawings|file)/d/([\w-]{10,})"
    r"|https?://drive\.google\.com/(?:open|uc)\?(?:[^#]*&)?id=([\w-]{10,})"
    r"|https?://drive\.google\.com/drive/(?:u/\d+/)?folders/([\w-]{10,})", re.I)

GOOGLE_EXPORTS = {
    "document": [("gpdf", "PDF", "pdf"), ("gdocx", "DOCX", "docx"),
                 ("gepub", "EPUB", "epub"), ("godt", "ODT", "odt"),
                 ("grtf", "RTF", "rtf"), ("gtxt", "TXT", "txt"),
                 ("ghtml", "HTML", "zip")],
    "spreadsheets": [("gxlsx", "XLSX", "xlsx"), ("gods", "ODS", "ods"),
                     ("gcsv", "CSV", "csv"), ("gtsv", "TSV", "tsv"),
                     ("gpdf", "PDF", "pdf")],
    "presentation": [("gpdf", "PDF", "pdf"), ("gpptx", "PPTX", "pptx"),
                     ("godp", "ODP", "odp"), ("gtxt", "TXT", "txt")],
    "forms": [("gpdf", "PDF", "pdf")],
    "drawings": [("gpdf", "PDF", "pdf"), ("gsvg", "SVG", "svg"),
                 ("gpng", "PNG", "png"), ("gjpg", "JPG", "jpg")],
    "file": [("gfile", "Original file", None)],
    "folder": [("gfolder", "Download all (ZIP)", "zip")],
}


def parse_google(url: str):
    m = GOOGLE_RE.search(url or "")
    if not m:
        return None
    if m.group(5):
        return ("folder", m.group(5))
    if m.group(4):
        return ("file", m.group(4))
    return (m.group(2).lower(), m.group(3))


def is_telegram(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    return host in ("t.me", "telegram.me", "telegram.org")


def _google_export_url(kind: str, file_id: str, fmt: str) -> str:
    base = {"document": "document", "spreadsheets": "spreadsheets",
            "presentation": "presentation", "forms": "forms",
            "drawings": "drawings"}[kind]
    return f"https://docs.google.com/{base}/d/{file_id}/export?format={fmt}"


def _google_direct_url(file_id: str) -> str:
    return ("https://drive.usercontent.google.com/download"
            f"?id={file_id}&export=download&confirm=t")


def _filename_from_headers(headers, fallback: str) -> str:
    disp = headers.get("Content-Disposition") or ""
    m = re.search(r"filename\*=UTF-8''([^;]+)", disp) or re.search(r'filename="([^"]+)"', disp)
    if m:
        name = urllib.parse.unquote(m.group(1)).strip()
        name = re.sub(r"[\\/:*?\"<>|]", "_", name)
        if name:
            return name[:150]
    return fallback


def _google_cookie_header() -> str:
    """Cookie header from the configured cookies.txt (COOKIES_TXT secret),
    so Google Docs/Drive files shared with that account — including
    private ones — can be exported. Empty when no session is configured."""
    path = downloader.find_cookies()
    if not path:
        return ""
    pairs = []
    try:
        for line in path.read_text(errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7 and "google" in parts[0]:
                pairs.append(f"{parts[5]}={parts[6]}")
    except OSError:
        return ""
    return "; ".join(pairs)


def _google_headers() -> dict:
    headers = {"User-Agent": "Mozilla/5.0"}
    cookie = _google_cookie_header()
    if cookie:
        headers["Cookie"] = cookie
    return headers


def _google_folder_files(folder_id: str) -> list[tuple[str, str]]:
    """List public folder files via the embedded folder view."""
    url = f"https://drive.google.com/embeddedfolderview?id={folder_id}#list"
    req = urllib.request.Request(url, headers=_google_headers())
    with urllib.request.urlopen(req, timeout=30) as r:
        page = r.read().decode("utf-8", "ignore")
    files, seen = [], set()
    for fid, name in re.findall(
            r'href="https://drive\.google\.com/file/d/([\w-]{10,})/view[^"]*"[^>]*>(?:<[^>]+>)*\s*([^<]{1,120})',
            page):
        if fid not in seen:
            seen.add(fid)
            files.append((fid, re.sub(r"[\\/:*?\"<>|]", "_", name.strip()) or fid))
    if not files:  # fallback: bare ids
        for fid in re.findall(r"/file/d/([\w-]{10,})", page):
            if fid not in seen and fid != folder_id:
                seen.add(fid)
                files.append((fid, fid))
    return files[:100]


def _google_head(url: str) -> tuple[str, int]:
    req = urllib.request.Request(url, method="HEAD", headers=_google_headers())
    with urllib.request.urlopen(req, timeout=20) as r:
        if "text/html" in (r.headers.get("Content-Type") or "").lower():
            raise DownloadError("private")
        return (_filename_from_headers(r.headers, ""),
                int(r.headers.get("Content-Length") or 0))


def google_probe(url: str) -> dict:
    kind, file_id = parse_google(url)
    exports = GOOGLE_EXPORTS[kind]
    if kind == "folder":
        try:
            files = _google_folder_files(file_id)
        except Exception:
            files = []
        if not files:
            raise DownloadError("That Google Drive folder is private or empty. "
                                "Set sharing to 'Anyone with the link', then try again.")
        return {
            "url": url, "platform": "Google Drive",
            "title": f"Drive folder · {len(files)} files",
            "uploader": "", "duration": None,
            "thumbnail": f"https://drive.google.com/thumbnail?id={files[0][0]}&sz=w640",
            "heights": [],
            "options": [{"value": "gfolder",
                         "label": f"⚡ Download all {len(files)} files (ZIP)"}],
        }
    # probe every format in parallel so buttons show real sizes
    from concurrent.futures import ThreadPoolExecutor

    def probe_one(item):
        value, label, fmt = item
        target = (_google_direct_url(file_id) if kind == "file"
                  else _google_export_url(kind, file_id, fmt))
        try:
            name, size = _google_head(target)
        except Exception:
            return value, label, "", 0
        return value, label, name, size

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(probe_one, exports))
    name = next((n for _, _, n, _ in results if n), "")
    if not name and not any(size for *_, size in results):
        # HEAD may be blocked while GET works; verify with first format
        try:
            name, _ = _google_head(
                _google_direct_url(file_id) if kind == "file"
                else _google_export_url(kind, file_id, exports[0][2]))
        except DownloadError:
            raise DownloadError("That Google file is private. Share it with the "
                                "idoctorhub Google account, or set sharing to "
                                "'Anyone with the link', then try again.")
        except Exception:
            pass
    title = re.sub(r"\.(pdf|docx|txt|xlsx|csv|pptx|epub|odt|rtf|ods|tsv|odp|svg|png|jpg|zip)$",
                   "", name, flags=re.I) or "Google file"
    options = []
    for i, (value, label, _, size) in enumerate(results):
        size_label = f" · {size / 1048576:.1f} MB" if size else ""
        prefix = "⚡ " if i == 0 else ""
        options.append({"value": value, "label": f"{prefix}{label}{size_label}"})
    return {
        "url": url,
        "platform": "Google Drive" if kind == "file" else "Google Docs",
        "title": title,
        "uploader": "",
        "duration": None,
        "thumbnail": f"https://drive.google.com/thumbnail?id={file_id}&sz=w640",
        "heights": [],
        "options": options,
    }


def _google_open(target: str, extra_headers: dict | None = None):
    headers = _google_headers()
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(target, headers=headers)
    r = urllib.request.urlopen(req, timeout=60)
    final_host = urllib.parse.urlparse(r.geturl()).hostname or ""
    if not (final_host.endswith("google.com")
            or final_host.endswith("googleusercontent.com")):
        r.close()
        raise DownloadError("Google redirected somewhere unexpected — download stopped.")
    if "text/html" in (r.headers.get("Content-Type") or "").lower():
        r.close()
        raise DownloadError("That Google file is private. Share it with the "
                            "idoctorhub Google account, or set sharing to "
                            "'Anyone with the link', then try again.")
    return r


def _google_stream(target: str, path: Path, state: dict,
                   total_hint: int = 0) -> int:
    """Single-stream download with retry + resume."""
    done = 0
    started = time.time()
    for attempt in range(4):
        try:
            extra = {"Range": f"bytes={done}-"} if done else None
            with _google_open(target, extra) as r:
                if done and r.status != 206:
                    done = 0  # server ignored Range; restart cleanly
                total = total_hint or (done + int(r.headers.get("Content-Length") or 0))
                with open(path, "ab" if done else "wb") as f:
                    while True:
                        if state.get("cancelled"):
                            raise DownloadCancelled()
                        chunk = r.read(1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
                        if done > MAX_FILE_MB * 1024 * 1024:
                            raise DownloadError(f"File is over {MAX_FILE_MB} MB.")
                        elapsed = max(time.time() - started, 0.1)
                        state.update(stage="Downloading", downloaded=done, total=total,
                                     speed=done / elapsed,
                                     eta=int((total - done) / (done / elapsed)) if total and done else None,
                                     pct=(done / total * 100) if total else None)
            return done
        except (DownloadCancelled, DownloadError):
            raise
        except Exception:
            if attempt == 3:
                raise DownloadError("Google download failed — check the link and try again.")
            state.update(stage=f"Retrying ({attempt + 1}/3)…")
            time.sleep(1.5 * (attempt + 1))
    return done


def _google_parallel(target: str, path: Path, state: dict, total: int) -> bool:
    """6-connection ranged download for large Drive files. False = use stream."""
    from concurrent.futures import ThreadPoolExecutor
    parts = 6
    part_size = (total + parts - 1) // parts
    done_counter = [0]
    started = time.time()
    with open(path, "wb") as f:
        f.truncate(total)

    def fetch_part(index: int) -> None:
        start = index * part_size
        end = min(total - 1, start + part_size - 1)
        if start > end:
            return
        for attempt in range(4):
            try:
                with _google_open(target, {"Range": f"bytes={start}-{end}"}) as r:
                    if r.status != 206:
                        raise DownloadError("no-range")
                    with open(path, "r+b") as f:
                        f.seek(start)
                        while True:
                            if state.get("cancelled"):
                                raise DownloadCancelled()
                            chunk = r.read(1024 * 1024)
                            if not chunk:
                                break
                            f.write(chunk)
                            done_counter[0] += len(chunk)
                            done = done_counter[0]
                            elapsed = max(time.time() - started, 0.1)
                            state.update(stage="Downloading (fast)", downloaded=done,
                                         total=total, speed=done / elapsed,
                                         eta=int((total - done) / (done / elapsed)) if done else None,
                                         pct=done / total * 100)
                return
            except (DownloadCancelled, DownloadError):
                raise
            except Exception:
                if attempt == 3:
                    raise DownloadError("Google download failed — try again.")
                time.sleep(1.5 * (attempt + 1))

    try:
        with ThreadPoolExecutor(max_workers=parts) as pool:
            list(pool.map(fetch_part, range(parts)))
    except DownloadError as e:
        if str(e) == "no-range":
            return False
        raise
    return True


def google_download(url: str, quality: str, out_dir: Path, state: dict) -> Path:
    kind, file_id = parse_google(url)
    out_dir.mkdir(parents=True, exist_ok=True)
    if kind == "folder":
        files = _google_folder_files(file_id)
        if not files:
            raise DownloadError("That Google Drive folder is private or empty.")
        import zipfile
        zpath = out_dir / "google-drive-folder.zip"
        total_done = 0
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for i, (fid, name) in enumerate(files, 1):
                if state.get("cancelled"):
                    raise DownloadCancelled()
                state.update(stage=f"File {i}/{len(files)}", pct=(i - 1) / len(files) * 100)
                tmp = out_dir / f".part-{i}"
                try:
                    _google_stream(_google_direct_url(fid), tmp, state)
                except DownloadError:
                    continue  # skip files that are not public
                total_done += tmp.stat().st_size
                if total_done > MAX_FILE_MB * 1024 * 1024:
                    raise DownloadError(f"Folder is over {MAX_FILE_MB} MB.")
                z.write(tmp, name if "." in name else tmp.name)
                tmp.unlink(missing_ok=True)
        if not zpath.exists() or zpath.stat().st_size < 100:
            raise DownloadError("No public files could be downloaded from that folder.")
        state.update(stage="Done", pct=100)
        return zpath

    exports = {v: (label, fmt) for v, label, fmt in GOOGLE_EXPORTS[kind]}
    if quality not in exports:
        quality = GOOGLE_EXPORTS[kind][0][0]
    label, fmt = exports[quality]
    target = _google_direct_url(file_id) if kind == "file" else _google_export_url(kind, file_id, fmt)
    state.update(stage="Downloading", pct=None)
    # learn filename + size first
    name, total = "", 0
    try:
        name, total = _google_head(target)
    except DownloadError:
        raise DownloadError("That Google file is private. Share it with the "
                            "idoctorhub Google account, or set sharing to "
                            "'Anyone with the link', then try again.")
    except Exception:
        pass
    fallback = f"google-file.{fmt}" if fmt else "google-file"
    name = name or fallback
    if fmt and not name.lower().endswith("." + fmt):
        name = f"{name}.{fmt}"
    path = out_dir / name
    if total > 20 * 1024 * 1024 and _google_parallel(target, path, state, total):
        return path
    _google_stream(target, path, state, total_hint=total)
    return path

async def api_probe(request: web.Request) -> web.Response:
    if rate_limited(request.remote or "?"):
        return web.json_response({"error": "Too many requests — wait a few minutes."}, status=429)
    data = await request.json()
    url = downloader.extract_url((data.get("url") or "").strip())
    if not url:
        return web.json_response({"error": "Paste a valid link first."}, status=400)
    if is_telegram(url):
        return web.json_response({"error": "Telegram downloads are not on the website — use the @idoctorhub_bot Telegram bot for those."}, status=400)
    if parse_google(url):
        try:
            return web.json_response(await asyncio.to_thread(google_probe, url))
        except DownloadError as e:
            return web.json_response({"error": str(e)}, status=400)
    try:
        downloader.validate_public_url(url)
        info = await asyncio.wait_for(asyncio.to_thread(downloader.probe, url), timeout=60)
    except DownloadError as e:
        return web.json_response({"error": str(e)}, status=400)
    except asyncio.TimeoutError:
        return web.json_response({"error": "That link took too long to read. Try again."}, status=504)
    duration = info.get("duration")
    if duration and duration > MAX_DURATION_SEC:
        return web.json_response(
            {"error": f"Too long — max {MAX_DURATION_SEC // 60} minutes."}, status=400)
    fmts = info.get("formats") or []
    heights = sorted({f["height"] for f in fmts
                      if f.get("height") and f.get("vcodec") not in (None, "none")},
                     reverse=True)
    audio_size = max((f.get("filesize") or f.get("filesize_approx") or 0
                      for f in fmts if f.get("vcodec") in (None, "none")
                      and f.get("acodec") not in (None, "none")), default=0)
    sizes = {}
    for h in heights:
        v = max((f.get("filesize") or f.get("filesize_approx") or 0
                 for f in fmts if f.get("height") == h), default=0)
        if v:
            sizes[str(h)] = v + audio_size
    return web.json_response({
        "url": url,
        "platform": platform_of(url),
        "title": info.get("title") or "Untitled",
        "uploader": info.get("uploader") or info.get("channel") or "",
        "duration": duration,
        "thumbnail": info.get("thumbnail"),
        "heights": heights[:8],
        "sizes": sizes,
    })


async def run_job(job_id: str, url: str, quality: str) -> None:
    job = JOBS[job_id]
    state = job["state"]
    out_dir = DOWNLOADS / job_id
    async with SEMAPHORE:
        try:
            state["stage"] = "Downloading"
            try:
                if parse_google(url):
                    path = await asyncio.to_thread(google_download, url, quality, out_dir, state)
                else:
                    path = await asyncio.to_thread(downloader.download, url, quality, out_dir, state)
            except DownloadError:
                if not downloader.gallery_candidate(url):
                    raise
                files = await asyncio.to_thread(downloader.gallery_download, url, out_dir, state)
                path = files[0]
                if len(files) > 1:
                    import zipfile
                    zpath = out_dir / "idoctor-media.zip"
                    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
                        for f in files:
                            z.write(f, f.name)
                    path = zpath
            if path.stat().st_size > MAX_FILE_MB * 1024 * 1024:
                raise DownloadError(f"File is over {MAX_FILE_MB} MB — pick a lower quality.")
            job.update(status="done", file=str(path), filename=path.name,
                       size=path.stat().st_size, finished=time.time())
            state.update(stage="Done", pct=100)
        except DownloadCancelled:
            job.update(status="cancelled", finished=time.time())
            shutil.rmtree(out_dir, ignore_errors=True)
        except Exception as e:  # DownloadError or unexpected
            job.update(status="error", error=str(e)[:300], finished=time.time())
            shutil.rmtree(out_dir, ignore_errors=True)


async def api_download(request: web.Request) -> web.Response:
    if rate_limited(request.remote or "?"):
        return web.json_response({"error": "Too many requests — wait a few minutes."}, status=429)
    data = await request.json()
    url = downloader.extract_url((data.get("url") or "").strip())
    quality = data.get("quality") or "best"
    if quality not in ("best", "2160p", "1440p", "1080p", "720p", "480p", "360p", "audio",
                       "gfile", "gfolder", "gpdf", "gdocx", "gtxt", "gxlsx", "gcsv", "gpptx",
                       "gepub", "godt", "grtf", "ghtml", "gods", "gtsv", "godp", "gsvg", "gpng", "gjpg"):
        return web.json_response({"error": "Pick a quality."}, status=400)
    if not url:
        return web.json_response({"error": "Paste a valid link first."}, status=400)
    if is_telegram(url):
        return web.json_response({"error": "Telegram downloads are not on the website — use the @idoctorhub_bot Telegram bot for those."}, status=400)
    if not parse_google(url):
        try:
            downloader.validate_public_url(url)
        except DownloadError as e:
            return web.json_response({"error": str(e)}, status=400)
    job_id = secrets.token_urlsafe(12)
    JOBS[job_id] = {"status": "running", "state": {"stage": "Queued", "pct": None},
                    "created": time.time()}
    asyncio.create_task(run_job(job_id, url, quality))
    return web.json_response({"job": job_id})


async def api_job(request: web.Request) -> web.Response:
    job = JOBS.get(request.match_info["job"])
    if not job:
        return web.json_response({"error": "Job not found."}, status=404)
    s = job["state"]
    return web.json_response({
        "status": job["status"], "stage": s.get("stage"), "pct": s.get("pct"),
        "speed": s.get("speed"), "eta": s.get("eta"),
        "downloaded": s.get("downloaded"), "total": s.get("total"),
        "error": job.get("error"), "filename": job.get("filename"),
        "size": job.get("size"),
    })


async def api_cancel(request: web.Request) -> web.Response:
    job = JOBS.get(request.match_info["job"])
    if job and job["status"] == "running":
        job["state"]["cancelled"] = True
    return web.json_response({"ok": True})


async def api_file(request: web.Request) -> web.StreamResponse:
    job = JOBS.get(request.match_info["job"])
    if not job or job["status"] != "done" or not Path(job["file"]).exists():
        return web.json_response({"error": "File not ready or expired."}, status=404)
    return web.FileResponse(job["file"], headers={
        "Content-Disposition": f'attachment; filename="{job["filename"]}"'})


async def cleanup_loop() -> None:
    while True:
        await asyncio.sleep(300)
        now = time.time()
        for job_id, job in list(JOBS.items()):
            if job.get("finished") and now - job["finished"] > FILE_TTL_SEC:
                shutil.rmtree(DOWNLOADS / job_id, ignore_errors=True)
                JOBS.pop(job_id, None)


async def on_startup(app: web.Application) -> None:
    asyncio.create_task(cleanup_loop())


def main() -> None:
    app = web.Application(client_max_size=1024 * 1024)
    app.on_startup.append(on_startup)
    app.router.add_get("/health", lambda r: web.json_response({"ok": True, "service": "iDoctor Downloader"}))
    app.router.add_get("/app", lambda r: web.FileResponse(BASE / "static" / "miniapp.html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/", lambda r: web.Response(text=INDEX_HTML, content_type="text/html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/static/logo.jpg", lambda r: web.FileResponse(BASE / "logo.jpg"))
    app.router.add_get("/static/logo.svg", lambda r: web.FileResponse(BASE / "logo.svg"))
    if (BASE / "static").exists():
        app.router.add_static("/static", BASE / "static")
    app.router.add_post("/api/probe", api_probe)
    app.router.add_post("/api/download", api_download)
    app.router.add_get("/api/job/{job}", api_job)
    app.router.add_post("/api/job/{job}/cancel", api_cancel)
    app.router.add_get("/api/file/{job}", api_file)
    web.run_app(app, host="0.0.0.0", port=int(os.getenv("PORT", "8080")))


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>idoctorhub — Downloader & Telegram Bot</title>
<meta name="description" content="idoctorhub downloader and Telegram bot. YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive and Google Docs — public or shared private files. Free for everyone.">
<link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<meta property="og:title" content="idoctorhub — Downloader & Telegram Bot">
<meta property="og:description" content="Paste a link. Download anything. Developed for Pakistan.">
<meta property="og:image" content="/static/logo.svg">
<meta name="twitter:card" content="summary">
<meta name="twitter:image" content="/static/logo.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Oswald:wght@400;500;600&family=Inter:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#070605;--panel:rgba(24,22,19,.74);--line:rgba(201,168,106,.24);--text:#f4efe6;--muted:#a89e8d;--gold:#c9a86a;--gold2:#e9d6ae;--teal:#9a9a9a}
*{box-sizing:border-box;margin:0}
html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font:16px/1.65 "Avenir Next",system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow-x:hidden}
::selection{background:var(--gold);color:#000000}
a{color:inherit}
:focus-visible{outline:2px solid var(--gold);outline-offset:3px;border-radius:4px}
.skip{position:absolute;left:-999px;top:0;background:var(--gold);color:#000000;padding:10px 16px;z-index:200}
.skip:focus{left:12px;top:12px}
#gl{position:fixed;top:0;left:0;z-index:-3;width:100vw;height:100vh;height:100dvh;display:block;pointer-events:none}
.fallback-bg{position:fixed;top:0;left:0;width:100vw;height:100vh;height:100dvh;z-index:-4;pointer-events:none;background:
 radial-gradient(900px 560px at 72% -10%,rgba(255,255,255,.16),transparent 62%),
 radial-gradient(760px 520px at 8% 24%,rgba(255,255,255,.10),transparent 60%),
 linear-gradient(180deg,#0a0a0a,#080807 55%,#070707)}
.vignette{position:fixed;top:0;left:0;width:100vw;height:100vh;height:100dvh;z-index:-2;pointer-events:none;background:radial-gradient(ellipse at center,transparent 52%,rgba(0,0,0,.62) 100%)}
/* portfolio loader */
#loader{position:fixed;inset:0;z-index:100;background:#000;color:#fff;overflow:hidden;
 transition:opacity .7s ease,visibility .7s}
#loader:before{content:"";position:absolute;inset:0;
 background:linear-gradient(90deg,transparent calc(25% - 1px),rgba(255,255,255,.07) 25%,transparent calc(25% + 1px)),
 linear-gradient(90deg,transparent calc(50% - 1px),rgba(255,255,255,.07) 50%,transparent calc(50% + 1px)),
 linear-gradient(90deg,transparent calc(75% - 1px),rgba(255,255,255,.07) 75%,transparent calc(75% + 1px))}
#loader.done{opacity:0;visibility:hidden;pointer-events:none}
#loader.done .loader-in{transform:translateY(-46px);opacity:0}
.loader-in{position:relative;z-index:2;height:100%;display:flex;flex-direction:column;
 justify-content:space-between;padding:34px clamp(22px,5vw,64px);transition:transform .7s ease,opacity .7s ease}
.loader-top{display:flex;align-items:center;gap:14px;animation:rise .9s ease both}
.loader-top img{width:46px;height:46px;border-radius:50%}
.loader-top b{letter-spacing:.34em;text-transform:uppercase;font-size:14px}
.loader-top span{margin-left:auto;color:#9c9c9c;font-size:12px;letter-spacing:.28em;text-transform:uppercase}
.loader-mid{text-align:left;animation:rise 1s .15s ease both}
.loader-mid .eyebrow{text-align:left;margin-bottom:10px}
.loader-name{font-size:clamp(52px,11vw,132px);line-height:.98;font-weight:650;letter-spacing:-.02em}
.loader-name .outline{color:transparent;-webkit-text-stroke:1.5px var(--gold)}
.loader-role{margin-top:18px;color:#9c9c9c;letter-spacing:.3em;text-transform:uppercase;font-size:12.5px}
.loader-role b{color:#fff;font-weight:600}
.loader-bottom{animation:rise 1s .3s ease both}
.loader-row{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:16px}
#loadpct{font-size:clamp(44px,8vw,84px);line-height:1;font-weight:300;font-variant-numeric:tabular-nums}
.loader-note{color:#9c9c9c;font-size:12px;letter-spacing:.28em;text-transform:uppercase;text-align:right}
.load-track{height:2px;background:rgba(255,255,255,.16);overflow:hidden}
#loadbar{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--gold),var(--gold2));transition:width .25s}
@keyframes rise{from{opacity:0;transform:translateY(34px)}to{opacity:1;transform:none}}
.wrap{max-width:1080px;margin:0 auto;padding:26px 20px 70px}
header{position:sticky;top:14px;z-index:50;display:flex;align-items:center;gap:13px;padding:11px 16px;border:1px solid var(--line);
 border-radius:999px;background:rgba(8,8,8,.62);backdrop-filter:blur(16px)}
.logo{width:44px;height:44px;border-radius:50%;object-fit:cover;}
header b{font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;letter-spacing:.18em;text-transform:uppercase;font-size:16px}
header span{color:var(--muted);font-size:12px;display:block;letter-spacing:.08em}
header nav{margin-left:auto;display:flex;gap:20px}
header nav a{color:var(--muted);text-decoration:none;font-size:13.5px;letter-spacing:.06em}
header nav a:hover{color:var(--gold2)}
section{padding:84px 0 8px}
.eyebrow{color:var(--gold);letter-spacing:.38em;text-transform:uppercase;font-size:11.5px;text-align:center;margin-bottom:16px}
.hero{min-height:88vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding-top:56px}
.hero .logo-big{width:112px;height:112px;border-radius:50%;object-fit:cover;box-shadow:0 34px 80px rgba(0,0,0,.7);animation:bob 5s ease-in-out infinite}
h1{font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;font-size:clamp(42px,8vw,84px);line-height:1.04;margin:30px 0 16px}
h1 em{font-style:italic;color:var(--gold2)}
.lede{color:var(--muted);max-width:640px;margin:0 auto 34px;font-size:17px}
.cta{display:flex;gap:14px;flex-wrap:wrap;justify-content:center}
.btn{display:inline-block;padding:14px 28px;border-radius:999px;text-decoration:none;font-weight:600;font-size:15px;transition:transform .25s,background .25s,color .25s}
.btn.gold{background:linear-gradient(180deg,var(--gold2),var(--gold));color:#000000;box-shadow:0 18px 40px rgba(255,255,255,.25)}
.btn.line{border:1px solid var(--line);color:var(--text);background:rgba(18,18,18,.5)}
.btn:hover{transform:translateY(-3px)}
.scroll-hint{margin-top:58px;color:var(--muted);font-size:11px;letter-spacing:.34em;text-transform:uppercase}
.scroll-hint:after{content:"";display:block;width:1px;height:44px;margin:12px auto 0;background:linear-gradient(var(--gold),transparent);animation:drip 2.2s ease-in-out infinite}
@keyframes drip{0%{transform:scaleY(0);transform-origin:top}55%{transform:scaleY(1);transform-origin:top}56%{transform-origin:bottom}100%{transform:scaleY(0);transform-origin:bottom}}
h2.title{font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;font-size:clamp(30px,5vw,46px);text-align:center;line-height:1.15}
h2.title em{font-style:italic;color:var(--gold2)}
.sub{text-align:center;color:var(--muted);max-width:620px;margin:14px auto 36px}
.box{background:var(--panel);border:1px solid var(--line);border-radius:22px;padding:22px;backdrop-filter:blur(16px);
 box-shadow:0 34px 80px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.06);transition:transform .25s ease;will-change:transform}
.row{display:flex;gap:10px}
input{flex:1;background:rgba(8,8,7,.72);border:1px solid var(--line);border-radius:13px;color:var(--text);padding:15px 16px;font-size:16px;min-width:0}
input:focus{outline:2px solid var(--gold);border-color:transparent}
button{border:0;border-radius:13px;padding:15px 24px;font-size:16px;font-weight:650;cursor:pointer;
 background:linear-gradient(180deg,var(--gold2),var(--gold));color:#000000}
button:active{transform:translateY(2px)}button:disabled{opacity:.55;cursor:wait}
.ghost{background:rgba(8,8,7,.72);color:var(--muted);border:1px solid var(--line);font-weight:550}
.chips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:20px 0 6px;perspective:700px}
.chip{border:1px solid var(--line);background:rgba(18,18,18,.66);color:var(--muted);border-radius:999px;padding:6px 14px;font-size:13.5px;transition:transform .2s,border-color .2s}
.chip:hover{transform:translateY(-3px) rotateX(14deg);border-color:var(--gold)}
.chip b{color:var(--text);font-weight:600}.soon{opacity:.62}
#msg{display:none;margin-top:14px;border-radius:12px;padding:13px 16px;background:rgba(90,32,32,.35);border:1px solid rgba(220,120,120,.4);color:#f3caca;font-size:14.5px}
#result{display:none;margin-top:18px}.media{display:flex;gap:16px}
.media img{width:180px;aspect-ratio:16/9;object-fit:cover;border-radius:12px;background:#111}
.media h3{font-size:17px;line-height:1.35}.meta{color:var(--muted);font-size:13.5px;margin-top:6px}
.badge{display:inline-block;background:rgba(255,255,255,.14);color:var(--gold2);border-radius:999px;padding:2px 10px;font-size:12.5px;font-weight:650;margin-bottom:8px}
.qualities{display:flex;flex-wrap:wrap;gap:9px;margin-top:16px}
.q{background:rgba(8,8,7,.72);border:1px solid var(--line);color:var(--text);font-weight:600;padding:12px 18px}
.q:hover{border-color:var(--gold);color:var(--gold2);transform:translateY(-2px)}
#progress{display:none;margin-top:18px}.bar{height:10px;background:rgba(8,8,7,.8);border-radius:999px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--gold),var(--gold2));border-radius:999px;transition:width .4s}
.pmeta{display:flex;justify-content:space-between;color:var(--muted);font-size:13.5px;margin:8px 2px 12px}
#save{display:none;width:100%;text-align:center;text-decoration:none}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px;perspective:1200px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:26px;text-decoration:none;
 backdrop-filter:blur(14px);box-shadow:0 26px 56px rgba(0,0,0,.5);transition:transform .25s ease,border-color .25s;transform-style:preserve-3d;will-change:transform}
.card:hover{border-color:rgba(255,255,255,.55)}
.card .icon{color:var(--text);transform:translateZ(40px)}
.card b{font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;font-size:19px;display:block;margin-bottom:7px;transform:translateZ(28px)}
.card p{color:var(--muted);font-size:14.5px;transform:translateZ(18px)}
.card .tag{display:inline-block;margin-top:16px;color:var(--gold2);font-size:13px;font-weight:650;letter-spacing:.04em}
.about{max-width:760px;margin:0 auto;text-align:center;color:var(--muted);font-size:17px}
.about b{color:var(--text)}
.skills{display:flex;flex-wrap:wrap;gap:10px;justify-content:center;max-width:820px;margin:0 auto}
.skill{border:1px solid var(--line);border-radius:999px;padding:9px 18px;background:rgba(18,18,18,.6);font-size:14px}
.skill b{color:var(--gold2);font-weight:600}
.timeline{max-width:760px;margin:0 auto;border-left:1px solid var(--line);padding-left:28px;display:grid;gap:30px}
.event{position:relative}
.event:before{content:"";position:absolute;left:-34px;top:7px;width:11px;height:11px;border-radius:50%;background:var(--gold);box-shadow:0 0 0 6px rgba(255,255,255,.14)}
.event span{color:var(--gold);font-size:12px;letter-spacing:.24em;text-transform:uppercase}
.event b{display:block;font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;font-size:20px;margin:4px 0}
.event p{color:var(--muted);font-size:15px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:38px}
.stat{background:rgba(18,18,18,.6);border:1px solid var(--line);border-radius:16px;padding:20px;text-align:center}
.stat b{font-family:"Helvetica Neue",system-ui,-apple-system,sans-serif;font-weight:500;font-size:28px;display:block;color:var(--gold2)}
.stat span{color:var(--muted);font-size:13px}
.contact{text-align:center}
footer{margin-top:96px;border-top:1px solid var(--line);padding-top:34px;text-align:center;color:var(--muted);font-size:13.5px}
footer img{width:46px;height:46px;border-radius:50%;object-fit:cover;border:1.5px solid var(--gold);margin-bottom:10px}
footer a{color:var(--gold2);text-decoration:none}
.clock{font-variant-numeric:tabular-nums;letter-spacing:.18em;color:var(--text);font-size:15px;margin:8px 0}
.reveal{opacity:0;transform:translateY(36px)}
.no-anim .reveal{opacity:1;transform:none}
@media(max-width:680px){.row{flex-direction:column}.media{flex-direction:column}.media img{width:100%}header nav{display:none}section{padding-top:62px}}
@media(prefers-reduced-motion:reduce){.logo-ring,.hero .logo-big,.scroll-hint:after{animation:none}html{scroll-behavior:auto}}
.card .icon{width:56px;height:56px;border:1px solid var(--line);border-radius:50%;
 display:grid;place-items:center;background:rgba(255,255,255,.03);margin-bottom:18px;
 transition:background .3s,color .3s,transform .3s}
.card .icon svg{width:29px;height:29px;display:block}
.card:hover .icon{background:var(--gold);color:#171208;transform:translateZ(46px) rotate(-6deg) scale(1.06)}
button.chip{font:inherit;cursor:pointer}
.chip.platform.active{background:var(--gold);border-color:var(--gold)}
.chip.platform.active b{color:#000}
.platform-hint{display:none;text-align:center;color:var(--muted);font-size:14px;margin:16px auto 2px}
.platform-hint.show{display:block}
.platform-hint b{color:var(--text)}
.platform-hint button{background:none;border:0;color:#fff;text-decoration:underline;cursor:pointer;font:inherit;padding:0}

/* glowing doorway sections */
section.door{position:relative;border:1px solid var(--line);border-radius:26px 26px 18px 18px;
 padding:64px clamp(18px,4vw,44px) 44px;margin-top:54px;background:linear-gradient(180deg,rgba(201,168,106,.05),rgba(10,9,8,.28) 34%);
 box-shadow:0 0 0 1px rgba(0,0,0,.4),0 30px 80px rgba(0,0,0,.5),inset 0 1px 0 rgba(233,214,174,.12)}
section.door:before{content:"";position:absolute;inset:-1px;border-radius:inherit;pointer-events:none;
 background:linear-gradient(180deg,rgba(233,214,174,.5),transparent 22%);opacity:.35;
 -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);
 -webkit-mask-composite:xor;mask-composite:exclude;padding:1px}
section.door:after{content:attr(data-door);position:absolute;top:-13px;left:50%;transform:translateX(-50%);
 background:#0a0908;border:1px solid var(--line);color:var(--gold2);border-radius:999px;
 padding:4px 16px;font-size:11px;letter-spacing:.3em;text-transform:uppercase;white-space:nowrap}
.hero{min-height:92vh}
.q-best{background:linear-gradient(180deg,var(--gold2),var(--gold));color:#171208;border-color:transparent;font-weight:750}
button.platform-card{font:inherit;text-align:left;cursor:pointer;width:100%}

/* ===== Tabs: one thing at a time, no long scroll ===== */
.tabbar{position:sticky;top:92px;z-index:49;display:flex;gap:8px;overflow-x:auto;
 padding:10px 4px;margin-top:14px;scrollbar-width:none;-webkit-overflow-scrolling:touch}
.tabbar::-webkit-scrollbar{display:none}
.tab{flex:0 0 auto;border:1px solid var(--line);background:rgba(10,9,8,.72);color:var(--muted);
 border-radius:999px;padding:11px 20px;font-size:14.5px;font-weight:600;cursor:pointer;
 backdrop-filter:blur(14px);transition:all .2s}
.tab:hover{color:var(--text);border-color:var(--gold)}
.tab.active{background:linear-gradient(180deg,var(--gold2),var(--gold));color:#171208;border-color:transparent}
section.panel{display:none}
section.panel.active{display:block;animation:rise .45s ease both}
section.hero.panel{min-height:68vh}
section.door{margin-top:26px}
.panel.active .reveal{opacity:1;transform:none;transition:opacity .6s ease,transform .6s ease}
footer{margin-top:44px}
@media(max-width:680px){.tabbar{top:86px}.tab{padding:10px 16px;font-size:13.5px}}

/* ================= CINEMATIC DARKROOM RESKIN (visuals only) ================= */
:root{--bg:#0A0A0B;--panel:rgba(16,16,18,.82);--line:rgba(242,239,233,.14);
 --text:#F2EFE9;--muted:#9A978F;--gold:#FF3B30;--gold2:#F2EFE9;--red:#FF3B30;
 --display:"Oswald","Arial Narrow",sans-serif;--sans:"Inter",system-ui,sans-serif;
 --mono:"IBM Plex Mono",ui-monospace,monospace}
body{background:#0A0A0B;color:var(--text);font-family:var(--sans)}
::selection{background:var(--red);color:#fff}
.fallback-bg{background:
 radial-gradient(1000px 600px at 78% -12%,rgba(255,59,48,.10),transparent 60%),
 radial-gradient(800px 540px at 6% 22%,rgba(242,239,233,.05),transparent 60%),
 linear-gradient(180deg,#0C0C0D,#0A0A0B 55%,#080809)}
.vignette{background:radial-gradient(ellipse at center,transparent 46%,rgba(0,0,0,.78) 100%)}
/* loader = curtain + counter */
#loader{background:#060607}
.loader-name{font-family:var(--display);text-transform:uppercase;font-weight:600;letter-spacing:.01em}
.loader-name .outline{-webkit-text-stroke:1.5px var(--red);color:transparent}
#loadpct{font-family:var(--mono);font-weight:400}
#loadbar{background:var(--red)}
.loader-top b,.loader-role,.loader-note{font-family:var(--mono)}
/* header + tabs: editorial, mono labels, 1px lines */
header{border-radius:0;border:0;border-bottom:1px solid var(--line);background:rgba(10,10,11,.78);
 padding:14px 4px;top:0}
header b{font-family:var(--display);letter-spacing:.22em}
header span{font-family:var(--mono);text-transform:uppercase;font-size:10.5px;letter-spacing:.24em}
.tabbar{top:76px;border-bottom:1px solid var(--line);padding:0 0 12px;margin-top:18px}
.tab{border-radius:0;border:0;background:transparent;font-family:var(--mono);text-transform:uppercase;
 letter-spacing:.16em;font-size:12px;padding:10px 14px;color:var(--muted);position:relative}
.tab:hover{color:var(--text)}
.tab.active{background:transparent;color:var(--text)}
.tab.active:after{content:"";position:absolute;left:14px;right:14px;bottom:2px;height:2px;background:var(--red)}
/* headings: huge condensed, mask reveal */
h1,h2.title{font-family:var(--display);text-transform:uppercase;font-weight:600;letter-spacing:.005em;line-height:.98}
h1{font-size:clamp(54px,10vw,118px)}
h2.title{font-size:clamp(40px,6.4vw,72px);text-align:left}
h1 em,h2.title em{font-style:normal;color:var(--red)}
.eyebrow{font-family:var(--mono);color:var(--red);text-align:left;letter-spacing:.34em}
.eyebrow:before{content:"● ";font-size:9px;vertical-align:2px}
.sub{text-align:left;margin-left:0;font-family:var(--mono);font-size:13.5px;line-height:1.8}
.lede{font-size:18px}
section.panel.active{animation:wipe .55s cubic-bezier(.7,0,.2,1) both}
@keyframes wipe{from{opacity:0;clip-path:inset(0 0 100% 0);transform:translateY(18px)}
 to{opacity:1;clip-path:inset(0 0 0 0);transform:none}}
.panel.active .reveal{transition:opacity .7s ease,transform .7s cubic-bezier(.2,.7,.2,1)}
/* doors -> editorial frames with oversized numbers + timecode */
section.door{border:0;border-top:1px solid var(--line);border-radius:0;background:transparent;
 box-shadow:none;padding:54px 0 30px;margin-top:34px}
section.door:before{display:none}
section.door:after{content:attr(data-door);top:-11px;left:0;transform:none;background:#0A0A0B;
 border:0;color:var(--muted);font-family:var(--mono);letter-spacing:.28em;padding:2px 10px 2px 0}
/* downloader = render queue panel */
.box{border-radius:2px;border:1px solid var(--line);background:rgba(13,13,15,.88);
 box-shadow:0 30px 70px rgba(0,0,0,.6)}
.box:before{content:"RENDER QUEUE — 00:00:12:04";display:block;font-family:var(--mono);
 font-size:11px;letter-spacing:.3em;color:var(--muted);margin-bottom:16px}
.box:before{border-bottom:1px solid var(--line);padding-bottom:12px}
input{border-radius:2px;background:#0E0E10;font-family:var(--mono);font-size:14.5px}
input:focus{outline:1px solid var(--red)}
button{border-radius:2px;background:var(--red);color:#fff;font-family:var(--mono);
 text-transform:uppercase;letter-spacing:.14em;font-size:13.5px}
button:hover{background:#ff5147}
.ghost{background:transparent;color:var(--muted);border:1px solid var(--line)}
.ghost:hover{background:rgba(242,239,233,.06);color:var(--text)}
.q{background:#101012;border:1px solid var(--line);color:var(--text)}
.q:hover{border-color:var(--red);color:#fff}
.q-best{background:var(--red);color:#fff}
.badge{background:transparent;border:1px solid var(--red);color:var(--red);border-radius:0;
 font-family:var(--mono);text-transform:uppercase;letter-spacing:.18em;font-size:11px}
.media img{border-radius:2px;filter:saturate(.92) contrast(1.05)}
.bar{height:3px;border-radius:0;background:rgba(242,239,233,.14)}
.bar i{background:var(--red);border-radius:0}
.pmeta{font-family:var(--mono);font-size:12px}
#msg{border-radius:2px;font-family:var(--mono);font-size:13px}
/* cards = film-strip frames */
.card{border-radius:2px;background:rgba(14,14,16,.86);border:1px solid var(--line);box-shadow:none;
 position:relative}
.card:before,.card:after{content:"";position:absolute;left:0;right:0;height:10px;opacity:.5;
 background:repeating-linear-gradient(90deg,rgba(242,239,233,.35) 0 8px,transparent 8px 22px)}
.card:before{top:7px}.card:after{bottom:7px}
.card{padding-top:34px;padding-bottom:34px}
.card:hover{border-color:rgba(255,59,48,.65)}
.card b{font-family:var(--display);text-transform:uppercase;letter-spacing:.04em;font-size:22px}
.card .tag{color:var(--red);font-family:var(--mono);text-transform:uppercase;font-size:11.5px;letter-spacing:.16em}
.card .icon{border-radius:0;border-color:var(--line)}
.card:hover .icon{background:var(--red);color:#fff}
/* projects: horizontal scroll strip */
#projects .grid{display:flex;overflow-x:auto;scroll-snap-type:x mandatory;padding-bottom:18px;
 scrollbar-width:thin;scrollbar-color:var(--red) transparent}
#projects .card{flex:0 0 min(340px,84vw);scroll-snap-align:start}
/* skills marquee */
.skills{max-width:none;flex-wrap:nowrap;overflow:hidden;justify-content:flex-start;
 border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:22px 0;
 -webkit-mask:linear-gradient(90deg,transparent,#000 6%,#000 94%,transparent);
 mask:linear-gradient(90deg,transparent,#000 6%,#000 94%,transparent)}
.skills-track{display:flex;gap:0;flex:0 0 auto;animation:marquee 26s linear infinite}
.skills:hover .skills-track{animation-play-state:paused}
@keyframes marquee{to{transform:translateX(-50%)}}
.skill{border:0;border-radius:0;background:transparent;font-family:var(--display);
 text-transform:uppercase;font-size:30px;letter-spacing:.03em;padding:0 30px;white-space:nowrap;
 display:flex;flex-direction:column;gap:2px}
.skill b{color:var(--text);font-weight:600}
.skill small{font-family:var(--mono);font-size:10.5px;letter-spacing:.22em;color:var(--muted);text-transform:uppercase}
.skill .dot{color:var(--red)}
/* stats / about / contact / footer */
.stat{border-radius:2px;background:transparent;border:1px solid var(--line)}
.stat b{font-family:var(--display);color:var(--text)}
.stat span{font-family:var(--mono);text-transform:uppercase;letter-spacing:.18em;font-size:11px}
.about{text-align:left;margin-left:0}
.btn{border-radius:2px;font-family:var(--mono);text-transform:uppercase;letter-spacing:.16em;font-size:13px}
.btn.gold{background:var(--red);color:#fff;box-shadow:none}
.btn.line{border:1px solid var(--line);background:transparent}
footer{border-top:1px solid var(--line);font-family:var(--mono);font-size:12px}
footer a{color:var(--red)}
.clock{font-family:var(--mono);color:var(--text)}
/* magnetic cursor (desktop) */
#cursor{position:fixed;top:0;left:0;width:34px;height:34px;border:1px solid rgba(255,59,48,.8);
 border-radius:50%;pointer-events:none;z-index:120;transform:translate(-50%,-50%);
 transition:width .25s,height .25s,background .25s;display:none}
#cursor.big{width:64px;height:64px;background:rgba(255,59,48,.10)}
@media(hover:hover) and (pointer:fine){#cursor{display:block}}
@media(max-width:680px){h1{font-size:56px}.tabbar{top:70px}section.door{padding-top:44px}}
@media(prefers-reduced-motion:reduce){.skills-track{animation:none}section.panel.active{animation:none}#cursor{display:none}}
.logo,.logo-big,footer img,.loader-top img{border-radius:14%!important;border:1px solid var(--line)}

/* ===== Mobile & tablet fixes ===== */
@media(max-width:1024px){ /* tablet */
 .wrap{max-width:920px;padding:18px 18px 56px}
 h1{font-size:clamp(52px,9vw,84px)}
 h2.title{font-size:clamp(36px,6vw,54px)}
 .grid{grid-template-columns:repeat(2,1fr)}
 #projects .card{flex-basis:min(320px,72vw)}
 .hero{min-height:62vh}
}
@media(max-width:768px){
 .wrap{padding:12px 14px 48px}
 header{padding:10px 2px;gap:10px}
 header .logo{width:38px;height:38px}
 header b{font-size:15px}
 header span{font-size:9.5px}
 .tabbar{top:60px;margin-top:10px;padding-bottom:8px;gap:2px}
 .tab{padding:9px 11px;font-size:11px;letter-spacing:.1em}
 section.door{padding:40px 0 22px;margin-top:24px}
 .hero{min-height:58vh;padding-top:30px}
 .hero .logo-big{width:84px;height:84px}
 h1{font-size:clamp(44px,13vw,64px);margin:22px 0 12px}
 h2.title{font-size:clamp(32px,9vw,44px)}
 .lede{font-size:15.5px}
 .cta{gap:10px}.btn{padding:13px 20px}
 .box{padding:16px}
 .row{flex-direction:column}
 .row input{width:100%}
 .row button{width:100%;padding:14px}
 .media{flex-direction:column}
 .media img{width:100%}
 .qualities .q{flex:1 1 42%;padding:13px 10px}
 .grid{grid-template-columns:1fr}
 #projects .card{flex-basis:84vw}
 .card{padding:30px 20px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .skill{font-size:24px;padding:0 20px}
 .loader-name{font-size:clamp(44px,14vw,72px)}
 footer{font-size:11.5px;padding-top:26px}
}
@media(max-width:420px){
 .tab{padding:8px 9px;font-size:10.5px}
 h1{font-size:42px}
 .stats{grid-template-columns:1fr 1fr;gap:10px}
 .stat{padding:14px 8px}
}

/* ===== Mobile ratio hard fix ===== */
html,body{overflow-x:clip;max-width:100%}
.wrap{width:100%;box-sizing:border-box}
img,svg,video{max-width:100%}
section,.box,.card,.grid,.row{min-width:0}
.card{overflow-wrap:anywhere}
input{font-size:16px} /* stops iOS auto-zoom */
@media(max-width:768px){
 body{font-size:15px}
 .wrap{padding:10px 12px 44px}
 header{top:0;padding:9px 2px}
 .tabbar{top:57px;background:rgba(10,10,11,.92);backdrop-filter:blur(14px);
  margin-left:-12px;margin-right:-12px;padding-left:12px;padding-right:12px}
 .hero{min-height:auto;padding:34px 0 10px}
 .hero .logo-big{width:76px;height:76px}
 h1{font-size:clamp(40px,12.5vw,58px);line-height:1}
 .lede{font-size:15px;padding:0 4px}
 .cta{flex-direction:column;align-items:stretch;width:100%}
 .cta .btn{text-align:center}
 section.door{padding:36px 0 18px}
 h2.title{font-size:clamp(30px,9vw,40px)}
 .sub{font-size:12.5px}
 .box{padding:14px}
 .box:before{letter-spacing:.18em;font-size:10px}
 .grid{grid-template-columns:minmax(0,1fr);gap:12px}
 #projects .grid{display:flex}
 #projects .card{flex-basis:86%}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
 .skill{font-size:21px;padding:0 16px}
 .loader-in{padding:24px 18px}
 .loader-name{font-size:clamp(40px,13vw,60px)}
 .loader-top span{display:none}
 footer{padding-left:4px;padding-right:4px}
}
@media(max-width:420px){
 .tab{font-size:10px;padding:8px 8px;letter-spacing:.06em}
 header b{font-size:14px}
 .qualities .q{flex:1 1 100%}
}

/* door labels removed; downloader fully visible */
section.door:after{display:none!important;content:none!important}
section.door{padding-top:30px;margin-top:18px;border-top:0}
@media(max-width:768px){
 section.door{padding-top:22px;margin-top:10px}
 .eyebrow{margin-bottom:10px}
 h2.title{margin-bottom:4px}
 .sub{margin-bottom:20px}
}

/* ===== Logo-native darkroom touches (logo file untouched) ===== */
.loader-logo{width:118px;height:118px;border-radius:24px;display:block;margin:0 auto 26px;
 animation:logoUp 1.1s cubic-bezier(.2,.7,.2,1) both;box-shadow:0 30px 80px rgba(0,0,0,.65)}
@keyframes logoUp{from{opacity:0;transform:translateY(34px) scale(.94)}to{opacity:1;transform:none}}
.loader-mid{text-align:center}
.loader-mid .eyebrow{text-align:center}
.loader-role{text-align:center}
header .logo{transition:box-shadow .3s,transform .3s}
header .logo:hover{box-shadow:0 0 0 1px rgba(255,59,48,.55),0 0 26px rgba(255,59,48,.45);transform:translateY(-1px)}
.hero{position:relative;overflow:hidden}
.hero-ghost{position:absolute;top:50%;left:50%;width:min(620px,92vw);aspect-ratio:1;
 transform:translate(-50%,-54%);opacity:.07;pointer-events:none;filter:saturate(.4)}
.hero>*:not(.hero-ghost){position:relative;z-index:1}
/* oversized faint section numbers (background watermark, not labels) */
section.door{overflow:hidden}
section.door:before{display:block!important;content:attr(data-num);position:absolute;top:-34px;right:0;
 font-family:var(--display);font-size:clamp(120px,20vw,210px);font-weight:600;line-height:1;
 color:transparent;-webkit-text-stroke:1px rgba(242,239,233,.10);pointer-events:none;z-index:0}
section.door>*{position:relative;z-index:1}
footer .foot-brand{display:flex;align-items:center;justify-content:center;gap:12px}
footer .foot-brand img{margin:0;width:40px;height:40px}
@media(max-width:768px){.loader-logo{width:92px;height:92px}.hero-ghost{width:130vw}}
@media(prefers-reduced-motion:reduce){.loader-logo{animation:none}}

/* loader logo draw-in reveal + navbar logo polish */
.loader-logo{animation:logoDraw 1.25s cubic-bezier(.7,0,.2,1) both}
@keyframes logoDraw{
 from{opacity:0;clip-path:inset(100% 0 0 0);transform:translateY(26px) scale(.96)}
 55%{opacity:1}
 to{opacity:1;clip-path:inset(0 0 0 0);transform:none}}
header .logo{width:42px;height:42px;border-radius:11px!important}
header b{font-family:var(--display);font-size:19px;letter-spacing:.2em}
header span{color:var(--muted)}
@media(prefers-reduced-motion:reduce){.loader-logo{animation:none}}
</style></head><body>
<a class="skip" href="#download">Skip to downloader</a>
<div id="loader" role="status" aria-label="Loading idoctorhub">
  <div class="loader-in">
    <div class="loader-top">
      <b>idoctorhub</b>
      <span>Est. 2026 — Pakistan</span>
    </div>
    <div class="loader-mid"><img class="loader-logo" src="/static/logo.svg" alt="idoctorhub logo">
      <p class="eyebrow">Cinematic Darkroom</p>
      <div class="loader-name">idoctor<span class="outline">hub</span></div>
      <p class="loader-role"><b>Downloader</b> · Bot · Cinematic Darkroom</p>
    </div>
    <div class="loader-bottom">
      <div class="loader-row">
        <div id="loadpct">0%</div>
        <div class="loader-note">Loading<br>experience</div>
      </div>
      <div class="load-track"><i id="loadbar"></i></div>
    </div>
  </div>
</div>
<div class="fallback-bg" aria-hidden="true"></div>
<canvas id="gl" aria-hidden="true"></canvas>
<div class="vignette" aria-hidden="true"></div>
<div class="wrap">
<header>
  <img class="logo" src="/static/logo.svg" alt="idoctorhub logo">
  <div><b>idoctorhub</b><span>Downloader · Bot</span></div>
</header>
<nav class="tabbar" aria-label="Tabs" role="tablist">
  <button type="button" class="tab" role="tab" data-tab="top">Home</button>
  <button type="button" class="tab" role="tab" data-tab="download">Downloader</button>
  <button type="button" class="tab" role="tab" data-tab="platforms">Platforms</button>
  <button type="button" class="tab" role="tab" data-tab="about">About</button>
  <button type="button" class="tab" role="tab" data-tab="skills">Skills</button>
  <button type="button" class="tab" role="tab" data-tab="projects">Projects</button>
  <button type="button" class="tab" role="tab" data-tab="services">Services</button>
  <button type="button" class="tab" role="tab" data-tab="contact">Contact</button>
</nav>

<section class="hero panel" id="top"><img class="hero-ghost" src="/static/logo.svg" alt="" aria-hidden="true">
  <img class="logo-big" src="/static/logo.svg" alt="idoctorhub logo">
  <h1>Paste a link.<br><em>Download anything.</em></h1>
  <p class="lede">The idoctorhub universe — a quiet, fast downloader for video, audio, Google Drive files and Google Docs, public or shared private. Free for everyone.</p>
  <div class="cta">
    <a class="btn gold" href="#download">Start downloading</a>
    <a class="btn line" href="https://t.me/idoctorhub_bot">Open Telegram bot</a>
  </div>
</section>

<section class="door panel" data-door="Door 01 · Downloader" id="download" data-num="01" aria-label="Downloader">
  <p class="eyebrow reveal">The Downloader</p>
  <h2 class="title reveal">One link. <em>Every format.</em></h2>
  <p class="sub reveal">YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive &amp; Docs — and 1,000+ sites. Video up to 4K, MP3 audio, Google Drive folders as ZIP, Docs/Sheets/Slides in every format.</p>
  <div class="box tilt reveal">
    <div class="row">
      <input id="url" type="url" placeholder="Paste video or Google Drive/Docs link here…" autocomplete="off" aria-label="Link to download">
      <button class="ghost" id="paste" type="button">Paste</button>
      <button class="ghost" id="clear" type="button" aria-label="Clear link" style="display:none">✕</button>
      <button id="fetch" type="button">Fetch</button>
    </div>
    <div id="progress">
      <div class="pmeta" style="margin:0 0 6px"><span id="stage">Queued…</span><b id="pct" style="font-family:'IBM Plex Mono',monospace;font-size:20px;color:#FF3B30">0%</b></div>
      <div class="bar"><i id="fill"></i></div>
      <div class="pmeta"><span id="speed"></span><button class="ghost" id="cancel" type="button">Cancel</button></div>
    </div>
    <div id="msg" role="alert"></div>
    <div id="result">
      <div class="media"><img id="thumb" alt=""><div>
        <span class="badge" id="platform"></span><h3 id="title"></h3><div class="meta" id="meta"></div>
      </div></div>
      <div class="qualities" id="qualities"></div>
      <a id="save"><button type="button" style="width:100%">Save file</button></a>
    </div>
  </div>
</section>

<section class="door panel" data-door="Door 02 · Platforms" id="platforms" data-num="02" aria-label="Supported platforms">
  <p class="eyebrow reveal">Supported Platforms</p>
  <h2 class="title reveal">Every link. <em>One hub.</em></h2>
  <p class="sub reveal">Every social media downloader works here — paste any link below, it fetches instantly and downloads in the quality you pick. Plus 1,000+ more sites.</p>
  <div class="box tilt reveal" style="margin-bottom:22px">
    <div class="row">
      <input id="url2" type="url" placeholder="Paste your link here — auto-fetch…" autocomplete="off" aria-label="Link to download">
      <button class="ghost" id="paste2" type="button">Paste</button>
      <button id="fetch2" type="button">Fetch</button>
    </div>
  </div>
  <div class="grid">
    <button type="button" class="card tilt reveal platform-card" data-name="YouTube"><b>YouTube</b><p>Video up to 4K · MP3 · subtitles-ready</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="TikTok"><b>TikTok</b><p>No-watermark style fetch · MP3</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Instagram"><b>Instagram</b><p>Reels · posts · carousels</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="X"><b>X</b><p>Video posts · MP3</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Facebook"><b>Facebook</b><p>Public videos · reels</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Reddit"><b>Reddit</b><p>Videos with audio merged</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Google Drive"><b>Google Drive</b><p>Files · whole folders as ZIP</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Google Docs"><b>Google Docs</b><p>Docs · Sheets · Slides · Drawings, every format</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Vimeo"><b>Vimeo</b><p>HD video · MP3</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Twitch"><b>Twitch</b><p>Clips · VODs</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Pinterest"><b>Pinterest</b><p>Video pins · images</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="SoundCloud"><b>SoundCloud</b><p>Audio tracks</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Threads"><b>Threads</b><p>Video posts</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Snapchat"><b>Snapchat</b><p>Spotlight videos</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="LinkedIn"><b>LinkedIn</b><p>Public video posts</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Dailymotion"><b>Dailymotion</b><p>HD video</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Tumblr"><b>Tumblr</b><p>Video posts</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Kick"><b>Kick</b><p>Clips · VODs</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Rumble"><b>Rumble</b><p>HD video</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Bilibili"><b>Bilibili</b><p>HD video · MP3</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Likee"><b>Likee</b><p>Short videos · MP3</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="9GAG"><b>9GAG</b><p>Funny videos · GIFs</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Imgur"><b>Imgur</b><p>Images · albums · GIFs</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Streamable"><b>Streamable</b><p>Video links</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Niconico"><b>Niconico</b><p>HD video</p><span class="tag">Paste link ↓</span></button>
    <button type="button" class="card tilt reveal platform-card" data-name="Coub"><b>Coub</b><p>Loops · GIFs</p><span class="tag">Paste link ↓</span></button>
  </div>
</section>

<section class="door panel" data-door="Door 03 · About" id="about" data-num="03" aria-label="About">
  <p class="eyebrow reveal">About</p>
  <h2 class="title reveal">A small hub, <em>built with intent.</em></h2>
  <p class="about reveal" style="margin-top:22px"><b>idoctorhub</b> began as a Telegram downloader bot and grew into a family of tools — bot, website, news and feedback channels — sharing one engine and one promise: paste a link, choose a format, save the file. No accounts, no noise, files deleted from the server within the hour.</p>
  <div class="stats">
    <div class="stat reveal"><b>1,000+</b><span>supported sites</span></div>
    <div class="stat reveal"><b>4K</b><span>max video quality</span></div>
    <div class="stat reveal"><b>All</b><span>downloaders, all working</span></div>
    <div class="stat reveal"><b>Free</b><span>for everyone</span></div>
  </div>
</section>

<section class="door panel" data-door="Door 04 · Skills" id="skills" data-num="04" aria-label="Skills">
  <p class="eyebrow reveal">Skills</p>
  <h2 class="title reveal">Crafted in <em>code.</em></h2>
  <p class="sub reveal">The stack behind the hub.</p>
  <div class="skills reveal">
    <span class="skill"><b>Python <span class="dot">●</span></b><small>async services</small></span>
    <span class="skill"><b>yt-dlp <span class="dot">●</span></b><small>media engine</small></span>
    <span class="skill"><b>Telegram <span class="dot">●</span></b><small>bot platform</small></span>
    <span class="skill"><b>Three.js <span class="dot">●</span></b><small>WebGL</small></span>
    <span class="skill"><b>GLSL <span class="dot">●</span></b><small>shaders</small></span>
    <span class="skill"><b>GSAP <span class="dot">●</span></b><small>motion</small></span>
    <span class="skill"><b>Docker <span class="dot">●</span></b><small>deployment</small></span>
    <span class="skill"><b>FFmpeg <span class="dot">●</span></b><small>transcoding</small></span>
  </div>
</section>

<section class="door panel" data-door="Door 05 · Projects" id="projects" data-num="05" aria-label="Projects">
  <p class="eyebrow reveal">Projects</p>
  <h2 class="title reveal">idoctorhub <em>Projects</em></h2>
  <p class="sub reveal">One hub for every downloader — bot, website and channels.</p>
  <div class="grid">
    <a class="card tilt reveal" href="https://t.me/idoctorhub_bot"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 7V4"/><circle cx="12" cy="3" r="1.1" fill="currentColor" stroke="none"/><rect x="4.5" y="7" width="15" height="12" rx="3.5"/><path d="M4.5 12H2.8M21.2 12h-1.7"/><circle cx="9" cy="11.5" r="1.15" fill="currentColor" stroke="none"/><circle cx="15" cy="11.5" r="1.15" fill="currentColor" stroke="none"/><path d="M9.8 15.2c.7.6 1.4.9 2.2.9s1.5-.3 2.2-.9"/></svg></span><b>iDoctor Telegram Bot</b>
      <p>Send any link in Telegram, pick quality, watch live progress. Social media, Drive and more.</p><span class="tag">Open @idoctorhub_bot →</span></a>
    <a class="card tilt reveal" href="#download"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18"/><path d="M5.2 6.5h13.6M5.2 17.5h13.6"/></svg></span><b>Downloader Website</b>
      <p>This site — video, MP3, Google Drive files and Google Docs exports, public or shared private.</p><span class="tag">You are here ↓</span></a>
    <a class="card tilt reveal" href="https://t.me/iDoctorNews"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5.5A1.5 1.5 0 0 1 5.5 4H17v15H6a2 2 0 0 1-2-2z"/><path d="M17 8h2.5A1.5 1.5 0 0 1 21 9.5V17a2 2 0 0 1-2 2"/><rect x="7" y="7" width="4" height="4" rx=".8"/><path d="M13.5 8h2M13.5 10.5h2M7 14h8.5M7 16.8h5.5"/></svg></span><b>iDoctor News</b>
      <p>New downloaders, updates, milestones and launches — announced the moment they happen.</p><span class="tag">Join @iDoctorNews →</span></a>
    <a class="card tilt reveal" href="https://t.me/iDoctorhub_feedback"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.6A8.5 8.5 0 1 1 21 11.5z"/><circle cx="8.2" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="12" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="15.8" cy="11.5" r="1.05" fill="currentColor" stroke="none"/></svg></span><b>iDoctor Feedback</b>
      <p>Tell us what to build next. Every message goes straight to the team.</p><span class="tag">Send feedback →</span></a>
    <a class="card tilt reveal" href="https://t.me/idoctorhub_bot"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2.2"/><path d="M12 3.8v1.4M12 18.8v1.4M3.8 12h1.4M18.8 12h1.4"/></svg></span><b>All Downloaders</b>
      <p>Vimeo, Twitch, Pinterest, SoundCloud, Threads, Snapchat, LinkedIn, Kick, Rumble, Bilibili and more — every downloader works on this site, free for everyone.</p><span class="tag">Try them all →</span></a>
  </div>
</section>

<section class="door panel" data-door="Door 06 · Services" id="services" data-num="06" aria-label="Services">
  <p class="eyebrow reveal">Services</p>
  <h2 class="title reveal">What the hub <em>does for you.</em></h2>
  <p class="sub reveal"></p>
  <div class="grid">
    <div class="card tilt reveal"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M7.5 5v14M16.5 5v14M3 9.5h4.5M3 14.5h4.5M16.5 9.5H21M16.5 14.5H21"/><path d="M10.8 9.8v4.4l3.8-2.2z" fill="currentColor" stroke="none"/></svg></span><b>Video Download</b><p>Best, 4K, 2K, 1080p, 720p, 480p or 360p from 1,000+ sites — auto-fetch on paste, live speed and ETA, auto-save when done.</p></div>
    <div class="card tilt reveal"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 16v-3.5a8 8 0 0 1 16 0V16"/><rect x="2.8" y="14.5" width="4.2" height="6.5" rx="2"/><rect x="17" y="14.5" width="4.2" height="6.5" rx="2"/><path d="M19 21a3 3 0 0 1-3 1.5h-2.5"/></svg></span><b>MP3 Extraction</b><p>Audio-only in 320 kbps with cover art and metadata.</p></div>
    <div class="card tilt reveal"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 18.5h11a4.25 4.25 0 0 0 .6-8.45A6.25 6.25 0 0 0 6 8.2 4.75 4.75 0 0 0 6.5 18.5z"/><path d="M12 11.5V17M9.4 14.6 12 17.2l2.6-2.6"/></svg></span><b>Google Drive &amp; Docs</b><p>Drive files and whole folders (ZIP), fast parallel downloads; Docs, Sheets, Slides and Drawings in every format — public or shared private files.</p></div>
  </div>
</section>

<section class="door panel contact" data-door="Door 07 · Contact" id="contact" data-num="07" aria-label="Contact">
  <p class="eyebrow reveal">Contact</p>
  <h2 class="title reveal">Say <em>hello.</em></h2>
  <p class="sub reveal">Feedback, ideas and new downloader requests are welcome.</p>
  <div class="cta reveal">
    <a class="btn gold" href="https://t.me/iDoctorhub_feedback">Send feedback</a>
  </div>
</section>

<footer>
  <div class="foot-brand"><img src="/static/logo.svg" alt="idoctorhub logo">
  <b style="color:var(--text);font-family:var(--display);letter-spacing:.22em;font-size:18px">IDOCTORHUB</b></div>
  <div class="clock" id="clock" aria-label="Current time in Islamabad, Pakistan">--:-- PKT</div>
  <div>Prefer Telegram? <a href="https://t.me/idoctorhub_bot">@idoctorhub_bot</a> · <a href="https://t.me/iDoctorNews">News</a> · <a href="https://t.me/iDoctorhub_feedback">Feedback</a></div>
  <div style="margin-top:8px">Only download content you have the right to save. Files are deleted from the server within 1 hour.</div>
  <div style="margin-top:18px;font-size:14px">© 2026 idoctorhub. All rights reserved.</div>
  <div style="margin-top:10px;font-size:16px;font-family:var(--sans);color:var(--text)">Developed for <svg width="28" height="19" viewBox="0 0 30 20" role="img" aria-label="Flag of Pakistan" style="vertical-align:-3px;border:1px solid rgba(242,239,233,.3);border-radius:2px"><rect width="30" height="20" fill="#01411C"/><rect width="7.5" height="20" fill="#F2EFE9"/><circle cx="19.5" cy="10" r="4.6" fill="#F2EFE9"/><circle cx="21.3" cy="9" r="3.9" fill="#01411C"/><path d="M23.6 5.2l.7 1.9 2 .1-1.6 1.2.5 1.9-1.6-1.1-1.6 1.1.5-1.9-1.6-1.2 2-.1z" fill="#F2EFE9"/></svg> with ❤️ by 🌍</div>
</footer>
</div>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/0.160.0/three.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/ScrollTrigger.min.js"></script>
<script src="https://unpkg.com/lenis@1.1.14/dist/lenis.min.js"></script>
<script>
const $=id=>document.getElementById(id);let currentUrl="",jobId=null,poller=null;
const fmtDur=s=>s?Math.floor(s/60)+":"+String(Math.floor(s%60)).padStart(2,"0"):"";
const fmtSize=b=>b?(b/1048576).toFixed(1)+" MB":"";
const fmtSpeed=b=>b?(b/1048576).toFixed(1)+" MB/s":"";
function showMsg(t){$("msg").textContent=t;$("msg").style.display=t?"block":"none"}
$("paste").onclick=async()=>{try{$("url").value=await navigator.clipboard.readText();syncClear();fetchInfo()}catch(e){$("url").focus()}};
$("url").addEventListener("keydown",e=>{if(e.key==="Enter")fetchInfo()});
function syncClear(){$("clear").style.display=$("url").value?"block":"none"}
$("clear").onclick=()=>{$("url").value="";syncClear();$("result").style.display="none";showMsg("");$("url").focus()};
let autoTimer=null;
$("url").addEventListener("input",()=>{syncClear();clearTimeout(autoTimer);
  if(/https?:\/\/\S+\./.test($("url").value))autoTimer=setTimeout(fetchInfo,650)});
$("url").addEventListener("paste",()=>setTimeout(()=>{syncClear();fetchInfo()},60));
const box=document.querySelector(".box");
["dragover","dragleave","drop"].forEach(ev=>box.addEventListener(ev,e=>{e.preventDefault();
  box.style.borderColor=ev==="dragover"?"var(--gold)":"";
  if(ev==="drop"){const t=e.dataTransfer.getData("text/plain")||e.dataTransfer.getData("text/uri-list");
    if(t){$("url").value=t.trim();syncClear();fetchInfo()}}}));
$("fetch").onclick=fetchInfo;
async function fetchInfo(){
  const url=$("url").value.trim();if(!url)return showMsg("Paste a link first.");
  showMsg("");$("result").style.display="none";$("save").style.display="none";$("progress").style.display="none";
  $("fetch").disabled=true;$("fetch").textContent="Fetching…";
  try{
    const r=await fetch("/api/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
    const d=await r.json();if(!r.ok)throw new Error(d.error||"Could not read that link.");
    currentUrl=d.url;$("platform").textContent=d.platform;$("title").textContent=d.title;
    $("meta").textContent=[d.uploader,fmtDur(d.duration)].filter(Boolean).join(" · ");
    $("thumb").src=d.thumbnail||"/static/logo.jpg";
    let qs;
    if(d.options){qs=d.options.map(o=>[o.value,o.label])}
    else{
      const hs=(d.heights&&d.heights.length?d.heights:[1080,720,480,360])
        .filter(h=>[2160,1440,1080,720,480,360].includes(h));
      qs=[["best","⚡ Download Best"]];
      hs.forEach(h=>{const sz=d.sizes&&d.sizes[h]?" · "+fmtSize(d.sizes[h]):"";
        qs.push([h+"p",(h>=2160?"4K ":h>=1440?"2K ":"")+h+"p"+sz])});
      qs.push(["audio","MP3 audio"]);
    }
    $("qualities").innerHTML="";
    qs.forEach(([q,label],i)=>{const b=document.createElement("button");b.className="q"+(i===0?" q-best":"");b.textContent=label;b.onclick=()=>startDownload(q);$("qualities").appendChild(b)});
    $("result").style.display="block";
  }catch(e){showMsg(e.message)}
  $("fetch").disabled=false;$("fetch").textContent="Fetch";
}
async function startDownload(quality){
  showMsg("");$("save").style.display="none";$("progress").style.display="block";
  $("fill").style.width="0";$("pct").textContent="0%";$("cancel").style.display="";$("stage").textContent="Queued…";$("speed").textContent="";
  document.querySelectorAll(".q").forEach(b=>b.disabled=true);
  const r=await fetch("/api/download",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:currentUrl,quality})});
  const d=await r.json();
  if(!r.ok){showMsg(d.error||"Download failed.");$("progress").style.display="none";document.querySelectorAll(".q").forEach(b=>b.disabled=false);return}
  jobId=d.job;window._dlStart=Date.now();clearInterval(poller);poller=setInterval(poll,400);poll();
}
async function poll(){
  const r=await fetch("/api/job/"+jobId);const d=await r.json();
  if(d.pct!=null){$("fill").style.width=Math.min(100,d.pct)+"%";$("pct").textContent=Math.floor(Math.min(100,d.pct))+"%"}
  $("stage").textContent=d.stage||"Working";
  const mmss=v=>Math.floor(v/60)+":"+String(Math.floor(v%60)).padStart(2,"0");
  $("speed").textContent=[d.downloaded?fmtSize(d.downloaded)+(d.total?" / "+fmtSize(d.total):""):"",
    fmtSpeed(d.speed),d.eta?"ETA "+mmss(d.eta):""].filter(Boolean).join(" · ");
  if(d.status==="done"){clearInterval(poller);$("fill").style.width="100%";$("pct").textContent="100%";$("stage").textContent="Done ✓ "+fmtSize(d.size);
    $("save").href="/api/file/"+jobId;$("save").style.display="block";$("cancel").style.display="none";
    const a=document.createElement("a");a.href="/api/file/"+jobId;a.download="";document.body.appendChild(a);a.click();a.remove();
    document.querySelectorAll(".q").forEach(b=>b.disabled=false)}
  if(d.status==="error"||d.status==="cancelled"){clearInterval(poller);$("progress").style.display="none";
    showMsg(d.status==="cancelled"?"Cancelled.":(d.error||"Download failed."));
    document.querySelectorAll(".q").forEach(b=>b.disabled=false)}
}
$("cancel").onclick=()=>{if(jobId)fetch("/api/job/"+jobId+"/cancel",{method:"POST"})};
</script>
<script>
(function(){
  "use strict";
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* Cinematic loader */
  var bar=document.getElementById('loadbar'), pct=document.getElementById('loadpct'), n=0, done=false;
  var iv=setInterval(function(){ n=Math.min(92,n+Math.random()*15);
    bar.style.width=n+'%'; pct.textContent=Math.floor(n)+'%'; },140);
  function finish(){ if(done) return; done=true; clearInterval(iv);
    bar.style.width='100%'; pct.textContent='100%';
    setTimeout(function(){ document.getElementById('loader').classList.add('done'); },300); }
  if(document.readyState==='complete'){ setTimeout(finish,650); }
  else{ window.addEventListener('load',function(){ setTimeout(finish,650); }); }
  setTimeout(finish,3400); /* failsafe */

  /* Live clock (Pakistan) */
  var clock=document.getElementById('clock');
  function tick(){ try{
    var now=new Date(), sec=now.getSeconds();
    var parts=new Intl.DateTimeFormat('en-US',{timeZone:'Asia/Karachi',hour12:true,hour:'numeric',minute:'2-digit'}).formatToParts(now);
    var h='',m='',ap='';
    parts.forEach(function(x){ if(x.type==='hour')h=x.value; if(x.type==='minute')m=x.value; if(x.type==='dayPeriod')ap=x.value; });
    var colon='<span style="opacity:'+(sec%2?0:1)+'">:</span>';
    clock.innerHTML=h+colon+m+' '+ap+' PKT · Islamabad';
  }catch(e){ clock.textContent=new Date().toLocaleTimeString(); } }
  tick(); setInterval(tick,500);

  /* 3D tilt cards */
  if(!reduced && window.matchMedia('(hover:hover)').matches){
    document.querySelectorAll('.tilt').forEach(function(el){
      el.addEventListener('mousemove',function(e){
        var r=el.getBoundingClientRect(), x=(e.clientX-r.left)/r.width-.5, y=(e.clientY-r.top)/r.height-.5;
        el.style.transform='perspective(1000px) rotateY('+(x*9)+'deg) rotateX('+(-y*9)+'deg)';
      });
      el.addEventListener('mouseleave',function(){ el.style.transform='perspective(1000px)'; });
    });
  }

  /* Tabs: every thing on its own tab — no long scrolling */
  var tabIds=['top','download','platforms','about','skills','projects','services','contact'];
  window.showTab=function(id){
    if(tabIds.indexOf(id)<0) id='top';
    tabIds.forEach(function(t){
      var el=document.getElementById(t);
      if(el) el.classList.toggle('active', t===id);
    });
    document.querySelectorAll('.tab').forEach(function(b){
      var on=b.dataset.tab===id;
      b.classList.toggle('active',on);
      b.setAttribute('aria-selected',on?'true':'false');
      if(on) b.scrollIntoView({block:'nearest',inline:'center',behavior:reduced?'auto':'smooth'});
    });
    if(location.hash!=='#'+id) history.replaceState(null,'','#'+id);
    window.scrollTo({top:0,behavior:reduced?'auto':'smooth'});
  };
  document.querySelectorAll('.tab').forEach(function(b){
    b.addEventListener('click',function(){ showTab(b.dataset.tab); });
  });
  document.querySelectorAll('a[href^="#"]').forEach(function(a){
    a.addEventListener('click',function(e){
      var id=a.getAttribute('href').slice(1);
      if(tabIds.indexOf(id)>=0){ e.preventDefault(); showTab(id); }
    });
  });
  window.addEventListener('hashchange',function(){
    showTab(location.hash.slice(1)||'top');
  });
  showTab(location.hash.slice(1)||'top');

  /* Supported Platforms tab: paste there -> fetch + download in Door 01 */
  var input=document.getElementById('url'), input2=document.getElementById('url2');
  function useSecondBar(){
    var v=input2.value.trim(); if(!v) return;
    input.value=v; syncClear();
    showTab('download');
    fetchInfo();
  }
  if(input2){
    var t2=null;
    input2.addEventListener('input',function(){ clearTimeout(t2);
      if(/https?:\/\/\S+\./.test(input2.value)) t2=setTimeout(useSecondBar,650); });
    input2.addEventListener('paste',function(){ setTimeout(useSecondBar,60); });
    input2.addEventListener('keydown',function(e){ if(e.key==='Enter') useSecondBar(); });
    document.getElementById('fetch2').addEventListener('click',useSecondBar);
    document.getElementById('paste2').addEventListener('click',async function(){
      try{ input2.value=await navigator.clipboard.readText(); useSecondBar(); }
      catch(e){ input2.focus(); } });
    document.querySelectorAll('.platform-card').forEach(function(card){
      card.addEventListener('click',function(){
        input2.placeholder='Paste '+card.dataset.name+' link here — auto-fetch…';
        input2.focus();
        input2.scrollIntoView({behavior:reduced?'auto':'smooth',block:'center'});
      });
    });
  }

  /* Cinematic Darkroom 3D: one wireframe film reel, cursor-reactive,
     GLSL grain + chromatic fringe backdrop. Lazy, 60fps-capped. */
  var canvas=document.getElementById('gl');
  function webglOK(){ try{ var c=document.createElement('canvas');
    return !!(window.WebGLRenderingContext && (c.getContext('webgl')||c.getContext('experimental-webgl')));
  }catch(e){ return false; } }
  if(reduced || typeof THREE==='undefined' || !webglOK()){
    canvas.style.display='none'; return;
  }
  var renderer;
  try{ renderer=new THREE.WebGLRenderer({canvas:canvas,antialias:true,alpha:true,powerPreference:'low-power'}); }
  catch(e){ canvas.style.display='none'; return; }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio||1,1.5));
  var scene=new THREE.Scene();
  var camera=new THREE.PerspectiveCamera(55,1,0.1,100);
  camera.position.set(0,0,14);

  /* grain + chromatic-aberration backdrop */
  var uniforms={ uTime:{value:0}, uMouse:{value:new THREE.Vector2(.5,.5)} };
  var backdrop=new THREE.Mesh(new THREE.PlaneGeometry(90,55),
    new THREE.ShaderMaterial({ uniforms:uniforms, depthWrite:false,
      vertexShader:'varying vec2 vUv; void main(){ vUv=uv; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0); }',
      fragmentShader:[
        'precision highp float; varying vec2 vUv;',
        'uniform float uTime; uniform vec2 uMouse;',
        'float hash(vec2 p){ return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453); }',
        'void main(){ vec2 uv=vUv; vec2 c=uv-0.5;',
        '  float vig=smoothstep(0.95,0.35,length(c)*1.5);',
        '  vec3 col=vec3(0.039,0.039,0.043);',
        '  float glow=pow(max(0.0,1.0-length(uv-uMouse)*1.7),2.6);',
        '  col+=vec3(0.30,0.045,0.035)*glow*0.55;',          /* signal-red glow at cursor */
        '  float ca=length(c)*0.012;',                        /* chromatic fringe */
        '  col.r+=ca*0.6; col.b+=ca*0.35;',
        '  float grain=hash(uv*vec2(1920.0,1080.0)+fract(uTime)*7.13)-0.5;',
        '  col+=grain*0.045;',                                /* film grain */
        '  col*=mix(0.55,1.0,vig);',
        '  gl_FragColor=vec4(col,1.0); }'
      ].join('\n')}));
  backdrop.position.z=-22;
  scene.add(backdrop);

  /* 3D logo object: the idoctorhub robot mark as minimal line geometry,
     two extruded layers, slow rotation, cursor-follow tilt */
  var reel=new THREE.Group();
  var lineMat=new THREE.LineBasicMaterial({color:0xF2EFE9,transparent:true,opacity:0.5});
  var redMat=new THREE.LineBasicMaterial({color:0xFF3B30,transparent:true,opacity:0.95});
  function seg(pts,mat,z){
    var v=pts.map(function(p){ return new THREE.Vector3(p[0],p[1],z||0); });
    return new THREE.Line(new THREE.BufferGeometry().setFromPoints(v),mat);
  }
  function circleAt(cx,cy,r,mat,z,segN){
    var pts=[]; segN=segN||48;
    for(var i=0;i<=segN;i++){ var a=i/segN*Math.PI*2; pts.push([cx+Math.cos(a)*r,cy+Math.sin(a)*r]); }
    return seg(pts,mat,z);
  }
  function roundedRect(cx,cy,w,h,r,mat,z){
    var pts=[],corners=[[cx+w/2-r,cy+h/2-r,0],[cx-w/2+r,cy+h/2-r,Math.PI/2],
      [cx-w/2+r,cy-h/2+r,Math.PI],[cx+w/2-r,cy-h/2+r,Math.PI*1.5]];
    corners.forEach(function(c){
      for(var i=0;i<=8;i++){ var a=c[2]+i/8*Math.PI/2;
        pts.push([c[0]+Math.cos(a)*r,c[1]+Math.sin(a)*r]); }
    });
    pts.push(pts[0]);
    return seg(pts,mat,z);
  }
  [0,-0.55].forEach(function(z,layer){
    var m=layer? new THREE.LineBasicMaterial({color:0xF2EFE9,transparent:true,opacity:0.16}) : lineMat;
    var r=layer? new THREE.LineBasicMaterial({color:0xFF3B30,transparent:true,opacity:0.3}) : redMat;
    reel.add(roundedRect(0,0.85,4.5,3.35,0.95,m,z));            /* robot head */
    reel.add(seg([[0,2.85],[0,3.55]],m,z));                      /* antenna */
    reel.add(circleAt(0,3.85,0.34,r,z));                         /* red dot */
    reel.add(seg([[-2.25,0.85],[-2.95,0.85]],m,z));              /* ears */
    reel.add(seg([[2.25,0.85],[2.95,0.85]],m,z));
    reel.add(circleAt(-1.0,1.05,0.3,m,z));                       /* eyes */
    reel.add(circleAt(1.0,1.05,0.3,m,z));
    reel.add(seg([[-0.75,0.05],[0.75,0.05]],m,z));               /* mouth */
    reel.add(seg([[0,-1.15],[0,-2.45],[-0.8,-1.75],[0,-2.45],[0.8,-1.75]],r,z)); /* arrow */
    reel.add(seg([[-1.35,-3.05],[1.35,-3.05]],m,z));             /* base line */
  });
  reel.position.set(4.6,0.2,-2);
  scene.add(reel);

  function resize(){
    renderer.setSize(window.innerWidth,window.innerHeight,false);
    camera.aspect=window.innerWidth/window.innerHeight;
    camera.updateProjectionMatrix();
    reel.position.x = window.innerWidth<720 ? 2.2 : 4.6;
  }
  resize();
  var lastW=window.innerWidth;
  window.addEventListener('resize',function(){
    if(window.innerWidth!==lastW){ lastW=window.innerWidth; resize(); }
  });

  var mx=0,my=0,tx=0,ty=0;
  window.addEventListener('pointermove',function(e){
    mx=e.clientX/window.innerWidth-0.5;
    my=e.clientY/window.innerHeight-0.5;
    uniforms.uMouse.value.set(e.clientX/window.innerWidth,1-e.clientY/window.innerHeight);
  },{passive:true});

  var visible=true,last=0;
  document.addEventListener('visibilitychange',function(){ visible=!document.hidden; });
  function frame(now){
    requestAnimationFrame(frame);
    if(!visible) return;
    if(now-last<15) return; /* 60fps ceiling */
    last=now;
    uniforms.uTime.value=now*0.001;
    reel.rotation.y=Math.sin(now*0.00022)*0.5+tx*0.55; /* slow turn + cursor */
    tx+=(mx-tx)*0.045; ty+=(my-ty)*0.045;      /* cursor-reactive tilt */
    reel.rotation.x=-ty*0.4;
    renderer.render(scene,camera);
  }
  /* lazy-start the 3D scene after load */
  if(document.readyState==='complete') requestAnimationFrame(frame);
  else window.addEventListener('load',function(){ requestAnimationFrame(frame); });
})();
</script>

<div id="cursor" aria-hidden="true"></div>

<script>
(function(){
  "use strict";
  var reduced=window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  /* skills infinite marquee: wrap + duplicate once */
  var skills=document.querySelector('.skills');
  if(skills && !skills.querySelector('.skills-track')){
    var track=document.createElement('div'); track.className='skills-track';
    while(skills.firstChild) track.appendChild(skills.firstChild);
    track.innerHTML+=track.innerHTML; /* seamless loop */
    skills.appendChild(track);
  }
  /* magnetic cursor */
  var cur=document.getElementById('cursor');
  if(cur && !reduced && window.matchMedia('(hover:hover) and (pointer:fine)').matches){
    var x=innerWidth/2,y=innerHeight/2,cx=x,cy=y;
    addEventListener('pointermove',function(e){ x=e.clientX; y=e.clientY; },{passive:true});
    (function loop(){ cx+=(x-cx)*0.16; cy+=(y-cy)*0.16;
      cur.style.transform='translate('+(cx-17)+'px,'+(cy-17)+'px)';
      requestAnimationFrame(loop); })();
    document.querySelectorAll('a,button,.tab,.card').forEach(function(el){
      el.addEventListener('mouseenter',function(){ cur.classList.add('big'); });
      el.addEventListener('mouseleave',function(){ cur.classList.remove('big'); });
    });
  } else if(cur){ cur.style.display='none'; }
})();
</script>
</body></html>
"""

if __name__ == "__main__":
    main()
