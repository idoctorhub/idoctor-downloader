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
    }
    for key, name in table.items():
        if host == key or host.endswith("." + key):
            return name
    return "Web"


# --- Google Docs / Drive (public links only) ---
GOOGLE_RE = re.compile(
    r"https?://(docs|drive)\.google\.com/(document|spreadsheets|presentation|forms|file)/d/([\w-]{10,})"
    r"|https?://drive\.google\.com/open\?id=([\w-]{10,})", re.I)

GOOGLE_EXPORTS = {
    "document": [("gpdf", "PDF", "pdf"), ("gdocx", "DOCX", "docx"), ("gtxt", "TXT", "txt")],
    "spreadsheets": [("gxlsx", "XLSX", "xlsx"), ("gcsv", "CSV", "csv"), ("gpdf", "PDF", "pdf")],
    "presentation": [("gpdf", "PDF", "pdf"), ("gpptx", "PPTX", "pptx")],
    "forms": [("gpdf", "PDF", "pdf")],
    "file": [("gfile", "Original file", None)],
}


def parse_google(url: str):
    m = GOOGLE_RE.search(url or "")
    if not m:
        return None
    if m.group(4):
        return ("file", m.group(4))
    return (m.group(2).lower(), m.group(3))


def is_telegram(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    return host in ("t.me", "telegram.me", "telegram.org")


def _google_export_url(kind: str, file_id: str, fmt: str) -> str:
    base = {"document": "document", "spreadsheets": "spreadsheets",
            "presentation": "presentation", "forms": "forms"}[kind]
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


def google_probe(url: str) -> dict:
    kind, file_id = parse_google(url)
    exports = GOOGLE_EXPORTS[kind]
    fmt = exports[0][2]
    probe_url = _google_direct_url(file_id) if kind == "file" else _google_export_url(kind, file_id, fmt)
    req = urllib.request.Request(probe_url, method="HEAD",
                                 headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            ctype = (r.headers.get("Content-Type") or "").lower()
            if "text/html" in ctype:
                raise DownloadError("That Google file isn't public. Set sharing to 'Anyone with the link', then try again.")
            name = _filename_from_headers(r.headers, "")
    except DownloadError:
        raise
    except Exception:
        name = ""
    title = re.sub(r"\.(pdf|docx|txt|xlsx|csv|pptx)$", "", name, flags=re.I) or "Google file"
    return {
        "url": url,
        "platform": "Google Drive" if kind == "file" else "Google Docs",
        "title": title,
        "uploader": "",
        "duration": None,
        "thumbnail": f"https://drive.google.com/thumbnail?id={file_id}&sz=w640",
        "heights": [],
        "options": [{"value": v, "label": label} for v, label, _ in exports],
    }


def google_download(url: str, quality: str, out_dir: Path, state: dict) -> Path:
    kind, file_id = parse_google(url)
    exports = {v: (label, fmt) for v, label, fmt in GOOGLE_EXPORTS[kind]}
    if quality not in exports:
        quality = GOOGLE_EXPORTS[kind][0][0]
    label, fmt = exports[quality]
    target = _google_direct_url(file_id) if kind == "file" else _google_export_url(kind, file_id, fmt)
    out_dir.mkdir(parents=True, exist_ok=True)
    state.update(stage="Downloading", pct=None)
    req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        final_host = urllib.parse.urlparse(r.geturl()).hostname or ""
        if not (final_host.endswith("google.com") or final_host.endswith("googleusercontent.com")):
            raise DownloadError("Google redirected somewhere unexpected — download stopped.")
        ctype = (r.headers.get("Content-Type") or "").lower()
        if "text/html" in ctype:
            raise DownloadError("That Google file isn't public. Set sharing to 'Anyone with the link', then try again.")
        fallback = f"google-file.{fmt}" if fmt else "google-file"
        name = _filename_from_headers(r.headers, fallback)
        if fmt and not name.lower().endswith("." + fmt):
            name = f"{name}.{fmt}"
        total = int(r.headers.get("Content-Length") or 0)
        path = out_dir / name
        done = 0
        started = time.time()
        with open(path, "wb") as f:
            while True:
                if state.get("cancelled"):
                    raise DownloadCancelled()
                chunk = r.read(256 * 1024)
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
    heights = sorted({f["height"] for f in info.get("formats") or []
                      if f.get("height") and f.get("vcodec") not in (None, "none")},
                     reverse=True)
    return web.json_response({
        "url": url,
        "platform": platform_of(url),
        "title": info.get("title") or "Untitled",
        "uploader": info.get("uploader") or info.get("channel") or "",
        "duration": duration,
        "thumbnail": info.get("thumbnail"),
        "heights": heights[:6],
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
    if quality not in ("best", "1080p", "720p", "480p", "360p", "audio",
                       "gfile", "gpdf", "gdocx", "gtxt", "gxlsx", "gcsv", "gpptx"):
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
    app.router.add_get("/", lambda r: web.Response(text=INDEX_HTML, content_type="text/html"))
    app.router.add_get("/static/logo.jpg", lambda r: web.FileResponse(BASE / "logo.jpg"))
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
<title>idoctorhub — iDoctor Downloader | YouTube, TikTok, Google Drive & more</title>
<meta name="description" content="idoctorhub portfolio and downloader. Paste a link, pick quality, download. YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive, Google Docs and 1,000+ sites. Free, no sign-up.">
<link rel="icon" href="/static/logo.jpg">
<style>
:root{--bg:#070d1a;--card:rgba(19,28,48,.78);--line:#22304d;--text:#eef3fb;--muted:#93a4bf;--accent:#14b8a6;--accent2:#0ea5e9;--accent3:#a855f7}
*{box-sizing:border-box;margin:0}
body{background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;min-height:100vh;overflow-x:hidden}
/* animated 3D backdrop */
.bg{position:fixed;inset:0;z-index:-2;background:radial-gradient(900px 520px at 50% -10%,#123a4a,var(--bg) 65%)}
.orb{position:fixed;border-radius:50%;filter:blur(70px);opacity:.5;z-index:-1;animation:float 11s ease-in-out infinite}
.orb.a{width:420px;height:420px;background:#0d9488;top:-120px;left:-100px}
.orb.b{width:380px;height:380px;background:#0369a1;bottom:-140px;right:-80px;animation-delay:-4s}
.orb.c{width:260px;height:260px;background:#7e22ce;top:42%;left:62%;opacity:.32;animation-delay:-7s}
@keyframes float{0%,100%{transform:translateY(0) scale(1)}50%{transform:translateY(-42px) scale(1.07)}}
.grid3d{position:fixed;inset:auto -20% -32% -20%;height:46vh;z-index:-1;pointer-events:none;
 background:linear-gradient(transparent 95%,rgba(20,184,166,.35) 100%),linear-gradient(90deg,transparent 95%,rgba(14,165,233,.3) 100%);
 background-size:56px 56px;transform:perspective(520px) rotateX(64deg);transform-origin:top;
 -webkit-mask-image:linear-gradient(to bottom,transparent,#000 45%);mask-image:linear-gradient(to bottom,transparent,#000 45%)}
/* loading animation */
#loader{position:fixed;inset:0;z-index:99;background:radial-gradient(700px 420px at 50% 38%,#123a4a,#070d1a 70%);
 display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;transition:opacity .55s,visibility .55s}
#loader.done{opacity:0;visibility:hidden}
.logo-ring{position:relative;width:132px;height:132px;animation:bob 2.2s ease-in-out infinite}
.logo-ring img{width:100%;height:100%;border-radius:50%;object-fit:cover;border:3px solid var(--accent);box-shadow:0 24px 60px rgba(20,184,166,.45)}
.logo-ring:before{content:"";position:absolute;inset:-13px;border-radius:50%;
 background:conic-gradient(from 0deg,var(--accent),var(--accent2),var(--accent3),transparent 72%);
 -webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));
 mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));
 animation:spin 1.15s linear infinite}
.logo-ring:after{content:"";position:absolute;inset:-26px;border-radius:50%;border:1px dashed rgba(147,164,191,.4);animation:spin 7s linear infinite reverse}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes bob{0%,100%{transform:translateY(0)}50%{transform:translateY(-10px)}}
#loader h2{font-size:26px;letter-spacing:.4px}
#loader h2 em{font-style:normal;background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.load-track{width:min(300px,72vw);height:8px;background:#0d1626;border:1px solid var(--line);border-radius:999px;overflow:hidden}
#loadbar{display:block;height:100%;width:0;border-radius:999px;background:linear-gradient(90deg,var(--accent),var(--accent2),var(--accent3));transition:width .25s}
#loadpct{color:var(--muted);font-size:13px;font-variant-numeric:tabular-nums}
.wrap{max-width:920px;margin:0 auto;padding:28px 18px 64px}
header{display:flex;align-items:center;gap:13px}
.logo{width:52px;height:52px;border-radius:50%;object-fit:cover;border:2px solid var(--accent);box-shadow:0 10px 28px rgba(20,184,166,.4)}
header b{font-size:21px}header span{color:var(--muted);font-size:13px;display:block}
header nav{margin-left:auto;display:flex;gap:16px}header nav a{color:var(--muted);text-decoration:none;font-size:14px}header nav a:hover{color:var(--text)}
.hero{text-align:center;margin:54px 0 8px;transform-style:preserve-3d}
.hero .logo-big{width:104px;height:104px;border-radius:50%;object-fit:cover;border:3px solid var(--accent);
 box-shadow:0 30px 70px rgba(20,184,166,.45),0 6px 0 rgba(14,165,233,.35);animation:bob 4.5s ease-in-out infinite}
h1{font-size:clamp(32px,6.4vw,52px);line-height:1.12;margin:22px 0 10px;text-shadow:0 14px 34px rgba(0,0,0,.55)}
h1 em{font-style:normal;background:linear-gradient(90deg,var(--accent),var(--accent2),var(--accent3));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{text-align:center;color:var(--muted);margin-bottom:30px}
.box{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:20px;backdrop-filter:blur(14px);
 box-shadow:0 30px 70px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.07);transition:transform .25s ease;will-change:transform}
.row{display:flex;gap:10px}input{flex:1;background:#0d1626;border:1px solid var(--line);border-radius:12px;color:var(--text);padding:15px 16px;font-size:16px;min-width:0}
input:focus{outline:2px solid var(--accent);border-color:transparent}
button{border:0;border-radius:12px;padding:15px 22px;font-size:16px;font-weight:650;cursor:pointer;background:linear-gradient(90deg,var(--accent),var(--accent2));color:#04202b;box-shadow:0 12px 26px rgba(14,165,233,.35)}
button:active{transform:translateY(2px)}button:disabled{opacity:.55;cursor:wait}
.ghost{background:#0d1626;color:var(--muted);border:1px solid var(--line);font-weight:550;box-shadow:none}
.chips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:20px 0 6px;perspective:700px}
.chip{border:1px solid var(--line);background:rgba(19,28,48,.75);color:var(--muted);border-radius:999px;padding:6px 14px;font-size:13.5px;transition:transform .2s,border-color .2s}
.chip:hover{transform:translateY(-3px) rotateX(14deg);border-color:var(--accent)}
.chip b{color:var(--text);font-weight:600}.soon{opacity:.65}
#msg{display:none;margin-top:14px;border-radius:12px;padding:13px 16px;background:#3a1620;border:1px solid #7f2d3f;color:#fecdd3;font-size:14.5px}
#result{display:none;margin-top:18px}.media{display:flex;gap:16px}.media img{width:180px;aspect-ratio:16/9;object-fit:cover;border-radius:12px;background:#0d1626}
.media h2{font-size:17px;line-height:1.35}.meta{color:var(--muted);font-size:13.5px;margin-top:6px}
.badge{display:inline-block;background:rgba(20,184,166,.15);color:var(--accent);border-radius:999px;padding:2px 10px;font-size:12.5px;font-weight:650;margin-bottom:8px}
.qualities{display:flex;flex-wrap:wrap;gap:9px;margin-top:16px}
.q{background:#0d1626;border:1px solid var(--line);color:var(--text);font-weight:600;padding:12px 18px;box-shadow:none}
.q:hover{border-color:var(--accent);color:var(--accent);transform:translateY(-2px)}
#progress{display:none;margin-top:18px}.bar{height:12px;background:#0d1626;border-radius:999px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--accent2));border-radius:999px;transition:width .4s}
.pmeta{display:flex;justify-content:space-between;color:var(--muted);font-size:13.5px;margin:8px 2px 12px}
#save{display:none;width:100%;text-align:center;text-decoration:none}
h2.section{text-align:center;font-size:clamp(24px,4.5vw,34px);margin:56px 0 6px}
.section-sub{text-align:center;color:var(--muted);margin-bottom:24px}
.projects{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;perspective:1100px}
.project{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:22px;text-decoration:none;color:var(--text);
 backdrop-filter:blur(12px);box-shadow:0 24px 50px rgba(0,0,0,.45);transition:transform .25s ease,border-color .25s;transform-style:preserve-3d;will-change:transform}
.project:hover{border-color:var(--accent)}
.project .icon{font-size:30px;display:block;margin-bottom:12px;transform:translateZ(38px)}
.project b{font-size:17px;display:block;margin-bottom:6px;transform:translateZ(26px)}
.project p{color:var(--muted);font-size:14px;transform:translateZ(16px)}
.project .tag{display:inline-block;margin-top:14px;color:var(--accent);font-size:13px;font-weight:650}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:34px}
.stat{background:rgba(19,28,48,.6);border:1px solid var(--line);border-radius:16px;padding:18px;text-align:center}
.stat b{font-size:26px;display:block;background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.stat span{color:var(--muted);font-size:13px}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:34px}
.step{background:rgba(19,28,48,.6);border:1px solid var(--line);border-radius:16px;padding:18px;transition:transform .25s}
.step:hover{transform:translateY(-5px) rotateX(6deg)}
.step b{display:block;margin-bottom:5px}.step p{color:var(--muted);font-size:14px}.num{color:var(--accent);font-weight:800}
footer{text-align:center;color:var(--muted);font-size:13.5px;margin-top:48px}footer a{color:var(--accent);text-decoration:none}
footer img{width:44px;height:44px;border-radius:50%;object-fit:cover;border:2px solid var(--accent);margin-bottom:10px}
@media(max-width:640px){.row{flex-direction:column}.media{flex-direction:column}.media img{width:100%}.steps{grid-template-columns:1fr}header nav{display:none}}
@media(prefers-reduced-motion:reduce){.orb,.logo-ring,.hero .logo-big{animation:none}}
</style></head><body>
<div id="loader" aria-label="Loading idoctorhub">
  <div class="logo-ring"><img src="/static/logo.jpg" alt="idoctorhub logo"></div>
  <h2>idoctor<em>hub</em></h2>
  <div class="load-track"><i id="loadbar"></i></div>
  <div id="loadpct">0%</div>
</div>
<div class="bg"></div><div class="orb a"></div><div class="orb b"></div><div class="orb c"></div><div class="grid3d"></div>
<div class="wrap">
<header><img class="logo" src="/static/logo.jpg" alt="idoctorhub logo"><div><b>idoctorhub</b><span>iDoctor Downloader</span></div>
<nav><a href="#download">Downloader</a><a href="#projects">Projects</a><a href="https://t.me/idoctorhub_bot">Telegram Bot</a><a href="https://t.me/iDoctorNews">News</a></nav></header>

<div class="hero">
  <img class="logo-big" src="/static/logo.jpg" alt="idoctorhub logo">
  <h1>Paste a link.<br><em>Download anything.</em></h1>
</div>
<p class="sub">YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive &amp; Docs, and 1,000+ sites.<br>Free · No sign-up · MP4 up to 1080p · MP3 audio · Google Docs as PDF/DOCX</p>

<div class="box tilt" id="download">
  <div class="row">
    <input id="url" type="url" placeholder="Paste video or Google Drive/Docs link here…" autocomplete="off">
    <button class="ghost" id="paste" type="button">Paste</button>
    <button id="fetch" type="button">Fetch</button>
  </div>
  <div id="msg"></div>
  <div id="result">
    <div class="media"><img id="thumb" alt=""><div>
      <span class="badge" id="platform"></span><h2 id="title"></h2><div class="meta" id="meta"></div>
    </div></div>
    <div class="qualities" id="qualities"></div>
    <div id="progress">
      <div class="bar"><i id="fill"></i></div>
      <div class="pmeta"><span id="stage">Queued…</span><span id="speed"></span></div>
      <button class="ghost" id="cancel" type="button">Cancel</button>
    </div>
    <a id="save"><button type="button" style="width:100%">⬇ Save file</button></a>
  </div>
</div>

<div class="chips">
  <span class="chip"><b>YouTube</b></span><span class="chip"><b>TikTok</b></span><span class="chip"><b>Instagram</b></span>
  <span class="chip"><b>X</b></span><span class="chip"><b>Facebook</b></span><span class="chip"><b>Reddit</b></span>
  <span class="chip"><b>Google Drive</b></span><span class="chip"><b>Google Docs</b></span>
</div>
<div class="chips soon">
  <span class="chip">Soon · Vimeo</span><span class="chip">Soon · Twitch</span><span class="chip">Soon · Pinterest</span><span class="chip">Soon · SoundCloud</span>
  <span class="chip">Soon · Threads</span><span class="chip">Soon · Snapchat</span><span class="chip">Soon · LinkedIn</span><span class="chip">Soon · Kick</span>
</div>

<h2 class="section" id="projects">idoctorhub <span style="color:var(--accent)">Projects</span></h2>
<p class="section-sub">One hub for every downloader — bot, website and channels.</p>
<div class="projects">
  <a class="project tilt" href="https://t.me/idoctorhub_bot"><span class="icon">🤖</span><b>iDoctor Telegram Bot</b>
    <p>Send any link in Telegram, pick quality, watch live progress. Social media, Drive and more.</p><span class="tag">Open @idoctorhub_bot →</span></a>
  <a class="project tilt" href="#download"><span class="icon">🌐</span><b>iDoctor Downloader Website</b>
    <p>This site — paste a link in your browser. Video, MP3, Google Drive files and Google Docs exports.</p><span class="tag">You are here ↓</span></a>
  <a class="project tilt" href="https://t.me/iDoctorNews"><span class="icon">📰</span><b>iDoctor News</b>
    <p>New downloaders, updates, milestones and launches — announced the moment they happen.</p><span class="tag">Join @iDoctorNews →</span></a>
  <a class="project tilt" href="https://t.me/iDoctorhub_feedback"><span class="icon">💬</span><b>iDoctor Feedback</b>
    <p>Tell us what to build next. Every message goes straight to the team.</p><span class="tag">Send feedback →</span></a>
  <a class="project tilt" href="https://github.com/idoctorhub/idoctor-downloader"><span class="icon">💻</span><b>Open Source on GitHub</b>
    <p>The downloader website code, public on GitHub under idoctorhub.</p><span class="tag">View repository →</span></a>
  <a class="project tilt" href="https://t.me/idoctorhub_bot"><span class="icon">🔜</span><b>12 Upcoming Downloaders</b>
    <p>Vimeo, Twitch, Pinterest, SoundCloud, Threads, Snapchat, LinkedIn, Kick and more — unlocking at 1,000 monthly users.</p><span class="tag">Help unlock them →</span></a>
</div>

<div class="stats">
  <div class="stat"><b>1,000+</b><span>supported sites</span></div>
  <div class="stat"><b>1080p</b><span>max video quality</span></div>
  <div class="stat"><b>12</b><span>upcoming downloaders</span></div>
  <div class="stat"><b>Free</b><span>no sign-up needed</span></div>
</div>

<div class="steps">
  <div class="step"><span class="num">1</span><b>Copy the link</b><p>From YouTube, TikTok, Instagram, Google Drive/Docs or any supported site.</p></div>
  <div class="step"><span class="num">2</span><b>Pick quality</b><p>Video quality or MP3 — Google Docs as PDF, DOCX, XLSX and more.</p></div>
  <div class="step"><span class="num">3</span><b>Save the file</b><p>Watch live progress, then save straight to your device.</p></div>
</div>

<footer><img src="/static/logo.jpg" alt="idoctorhub logo"><br>
<b style="color:var(--text)">idoctorhub</b><br>
Prefer Telegram? Use <a href="https://t.me/idoctorhub_bot">@idoctorhub_bot</a> · <a href="https://t.me/iDoctorNews">News</a> · <a href="https://t.me/iDoctorhub_feedback">Feedback</a><br>
Only download content you have the right to save. Files are deleted from the server within 1 hour.</footer>
</div>
<script>
const $=id=>document.getElementById(id);let currentUrl="",jobId=null,poller=null;
const fmtDur=s=>s?Math.floor(s/60)+":"+String(Math.floor(s%60)).padStart(2,"0"):"";
const fmtSize=b=>b?(b/1048576).toFixed(1)+" MB":"";
const fmtSpeed=b=>b?(b/1048576).toFixed(1)+" MB/s":"";
function showMsg(t){$("msg").textContent=t;$("msg").style.display=t?"block":"none"}
$("paste").onclick=async()=>{try{$("url").value=await navigator.clipboard.readText();fetchInfo()}catch(e){$("url").focus()}};
$("url").addEventListener("keydown",e=>{if(e.key==="Enter")fetchInfo()});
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
    const qs=d.options?d.options.map(o=>[o.value,o.label]):[["best","Best"],["1080p","1080p"],["720p","720p"],["480p","480p"],["360p","360p"],["audio","🎧 MP3"]];
    $("qualities").innerHTML="";
    qs.forEach(([q,label])=>{const b=document.createElement("button");b.className="q";b.textContent=label;b.onclick=()=>startDownload(q);$("qualities").appendChild(b)});
    $("result").style.display="block";
  }catch(e){showMsg(e.message)}
  $("fetch").disabled=false;$("fetch").textContent="Fetch";
}
async function startDownload(quality){
  showMsg("");$("save").style.display="none";$("progress").style.display="block";
  $("fill").style.width="0";$("stage").textContent="Queued…";$("speed").textContent="";
  document.querySelectorAll(".q").forEach(b=>b.disabled=true);
  const r=await fetch("/api/download",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:currentUrl,quality})});
  const d=await r.json();
  if(!r.ok){showMsg(d.error||"Download failed.");$("progress").style.display="none";document.querySelectorAll(".q").forEach(b=>b.disabled=false);return}
  jobId=d.job;clearInterval(poller);poller=setInterval(poll,800);poll();
}
async function poll(){
  const r=await fetch("/api/job/"+jobId);const d=await r.json();
  if(d.pct!=null)$("fill").style.width=Math.min(100,d.pct)+"%";
  $("stage").textContent=(d.stage||"Working")+(d.pct!=null?" · "+Math.floor(d.pct)+"%":"");
  $("speed").textContent=[fmtSpeed(d.speed),d.eta?"ETA "+d.eta+"s":""].filter(Boolean).join(" · ");
  if(d.status==="done"){clearInterval(poller);$("fill").style.width="100%";$("stage").textContent="Done ✓ "+fmtSize(d.size);
    $("save").href="/api/file/"+jobId;$("save").style.display="block";$("cancel").style.display="none";
    document.querySelectorAll(".q").forEach(b=>b.disabled=false)}
  if(d.status==="error"||d.status==="cancelled"){clearInterval(poller);$("progress").style.display="none";
    showMsg(d.status==="cancelled"?"Cancelled.":(d.error||"Download failed."));
    document.querySelectorAll(".q").forEach(b=>b.disabled=false)}
}
$("cancel").onclick=()=>{if(jobId)fetch("/api/job/"+jobId+"/cancel",{method:"POST"})};
</script>
<script>
// Loading animation: logo ring + progress, fades out when ready
(function(){
  var bar=document.getElementById('loadbar'), pct=document.getElementById('loadpct'), n=0;
  var iv=setInterval(function(){ n=Math.min(92,n+Math.random()*16);
    bar.style.width=n+'%'; pct.textContent=Math.floor(n)+'%'; },140);
  function finish(){ clearInterval(iv); bar.style.width='100%'; pct.textContent='100%';
    setTimeout(function(){ document.getElementById('loader').classList.add('done'); },260); }
  if(document.readyState==='complete'){ setTimeout(finish,650); }
  else{ window.addEventListener('load',function(){ setTimeout(finish,650); }); }
  setTimeout(finish,3200); // failsafe: never trap the page behind the loader
  // 3D tilt on cards
  document.querySelectorAll('.tilt').forEach(function(el){
    el.addEventListener('mousemove',function(e){
      var r=el.getBoundingClientRect(), x=(e.clientX-r.left)/r.width-.5, y=(e.clientY-r.top)/r.height-.5;
      el.style.transform='perspective(900px) rotateY('+(x*10)+'deg) rotateX('+(-y*10)+'deg) translateZ(0)';
    });
    el.addEventListener('mouseleave',function(){ el.style.transform='perspective(900px)'; });
  });
})();
</script></body></html>"""

if __name__ == "__main__":
    main()
