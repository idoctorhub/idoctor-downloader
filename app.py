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
import threading
import time
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path

from aiohttp import web

import downloader
from downloader import DownloadCancelled, DownloadError

BASE = Path(__file__).parent

# 📱 Mini App disabled 1 hour (ish 2026-12-27 21:51 PKT:
# "1 ghnta kalye mini app ko disable karo"). Time-based
# auto-expire: after this unix time /app serves miniapp.html
# again automatically, NO redeploy needed to restore.
# 1798393860 = 2026-12-27 22:51:00 Asia/Karachi.
# /ad (ads in bot) and website downloaders stay working.
MINIAPP_DISABLED_UNTIL = 1798393860

_MINIAPP_MAINTENANCE_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>📱 Mini App</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;
justify-content:center;background:#000;color:#fff;
font-family:system-ui,-apple-system,sans-serif;text-align:center}
.card{padding:32px 24px;max-width:340px}
h1{font-size:22px;margin:0 0 12px}
p{color:#bbb;line-height:1.5;margin:0 0 20px}
a{display:inline-block;background:#fff;color:#000;font-weight:700;
text-decoration:none;padding:12px 22px;border-radius:12px}
</style></head><body><div class="card">
<h1>📱 Mini App temporarily disabled</h1>
<p>Back in 1 hour — by 10:51 PM PKT.<br>
Downloaders in the bot keep working 👇</p>
<a href="https://t.me/idoctorhub_bot">🦇 Back to Bot</a>
</div>
<script>
// Auto-reload once the disable window ends.
var left = 1798393860 - Math.floor(Date.now()/1000);
if (left > 0) setTimeout(function(){location.reload()},
  (left + 2) * 1000);
</script>
</body></html>"""


async def miniapp_page(request):
    """📱 /app — maintenance page during the 1-hour disable
    window, real Mini App automatically after it expires."""
    if time.time() < MINIAPP_DISABLED_UNTIL:
        return web.Response(
            text=_MINIAPP_MAINTENANCE_HTML,
            content_type="text/html",
            headers={"Cache-Control": "no-cache"})
    return web.FileResponse(
        BASE / "static" / "miniapp.html",
        headers={"Cache-Control": "no-cache"})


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

# ---------- Mini App pass gate (ish 2026-12-18) ----------
# Mini App downloads need a bot-issued pass: the bot signs
# "v1.<user_id>.<expiry>" with Ed25519 ONLY for verified members
# of both channels (7-day expiry). Only the PUBLIC key lives
# here — no bot token / private key on Railway. The main website
# Downloader tab stays public: the gate applies ONLY to requests
# flagged as Mini App (miniapp flag / X-MiniApp header).
import base64 as _b64mod
import hashlib as _hashlib

_MINIAPP_PUBKEY_B64 = "qOKxlJc-7ztQO97YZJZMZpDMbYamfJSGtwr5wCSvYGA"


def _b64d(s: str) -> bytes:
    return _b64mod.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# Pure-python Ed25519 verification (RFC 8032), verify-only.
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _ED_Q - 2, _ED_Q) % _ED_Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _ED_Q - 2, _ED_Q) % _ED_Q)


def _ed_mul(P, e: int):
    if e == 0:
        return (0, 1)
    Q = _ed_mul(P, e // 2)
    Q = _ed_add(Q, Q)
    if e & 1:
        Q = _ed_add(Q, P)
    return Q


def _ed_decode_point(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = s[31] >> 7
    x = _ed_xrecover(y)
    if x & 1 != sign:
        x = _ED_Q - x
    return (x, y)


def _ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        R = _ed_decode_point(sig[:32])
        A = _ed_decode_point(pub)
        S = int.from_bytes(sig[32:], "little")
        if S >= _ED_L:
            return False
        h = int.from_bytes(
            _hashlib.sha512(sig[:32] + pub + msg).digest(), "little")
        return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, h))
    except Exception:
        return False


def verify_miniapp_pass(token: str, tg_user_id=None) -> int | None:
    """Return pass user_id if valid+unexpired (+matches the Mini
    App's Telegram user id when present), else None."""
    try:
        payload_b64, sig_b64 = (token or "").split(".", 1)
        payload = _b64d(payload_b64)
        sig = _b64d(sig_b64)
        if not _ed_verify(_b64d(_MINIAPP_PUBKEY_B64), payload, sig):
            return None
        ver, uid, exp = payload.decode().split(".")
        if ver != "v1" or int(exp) < time.time():
            return None
        if tg_user_id and int(tg_user_id) != int(uid):
            return None
        return int(uid)
    except Exception:
        return None


def miniapp_gate(request: web.Request, data: dict):
    """None = allowed. Response = blocked (Mini App only; the
    public website tab never sends the miniapp flag)."""
    if not (data.get("miniapp") or request.headers.get("X-MiniApp")):
        return None
    token = data.get("pass") or request.headers.get("X-MiniApp-Pass") or ""
    uid = verify_miniapp_pass(token, data.get("tg_user_id"))
    if uid is None:
        return web.json_response(
            {"error": "Join both channels, then open the Mini App "
                      "from the iBatman bot.",
             "join_required": True}, status=403)
    # AdsGram 1-day ad pass (ish 2026-12-27): signed bot pass
    # proves membership; downloads ALSO need an active ad pass
    # (watch one rewarded ad -> 1 day). Owner + tester exempt.
    if not adpass_active(uid):
        return web.json_response(
            {"error": "Watch one ad to activate your 1-day pass 👇",
             "ad_required": True}, status=403)
    return None


# ---------- AdsGram 1-day ad pass (ish 2026-12-27) ----------
# "start up me direct ads show and 1 day pass active; bot pass
# bhi 7 din, ad dekh kar renew." One rewarded ad (OnClicka
# Spot 6157602 primary, AdsGram block 68390 fallback)
# activates a 1-day pass for
# BOTH the Mini App and the bot. This server is the shared
# store: Mini App reports the reward here, the bot asks here
# (signed with its Ed25519 pass key, verified above).
# Identity: the bot-signed pass token when present (verified);
# otherwise the Mini App's Telegram user id (unverified —
# initData validation would need the bot token on Railway,
# which stays off this server by design). Reward itself is
# client-reported (ad network show() promise) — a determined
# user could call the endpoint without watching; accepted
# limit, same as most rewarded-ad gates.
# Store file is on Railway's ephemeral disk: a redeploy
# clears passes and users simply watch one ad again.
import json as _adpass_json
import threading as _adpass_threading

ADPASS_TTL_SEC = 24 * 3600  # 1 day (ish 2026-12-27 19:21)
ADPASS_EXEMPT = {8619010885, 9033049332}  # owner + tester
_ADPASS_FILE = BASE / "adpass.json"
_ADPASS_LOCK = _adpass_threading.Lock()
_ADPASS: dict[str, float] = {}
try:
    _ADPASS = {str(k): float(v) for k, v in
               _adpass_json.loads(_ADPASS_FILE.read_text()).items()}
except Exception:
    _ADPASS = {}


def adpass_expiry(uid) -> float:
    try:
        return float(_ADPASS.get(str(int(uid)), 0))
    except Exception:
        return 0.0


def adpass_active(uid) -> bool:
    try:
        uid = int(uid)
    except Exception:
        return False
    return uid in ADPASS_EXEMPT or adpass_expiry(uid) > time.time()


def _adpass_save() -> None:
    try:
        tmp = _ADPASS_FILE.with_suffix(".tmp")
        tmp.write_text(_adpass_json.dumps(_ADPASS))
        tmp.replace(_ADPASS_FILE)
    except Exception:
        pass


def _adpass_uid(data: dict):
    """Verified uid from signed pass, else Mini App tg id."""
    uid = verify_miniapp_pass(data.get("pass") or "",
                              data.get("tg_user_id"))
    if uid is not None:
        return uid, True
    try:
        uid = int(data.get("tg_user_id") or 0)
    except Exception:
        uid = 0
    return (uid or None), False


async def api_adpass_status(request: web.Request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    uid, signed = _adpass_uid(data)
    if uid is None:
        return web.json_response(
            {"active": False, "exempt": False, "signed": False,
             "expires_at": 0})
    exp = adpass_expiry(uid)
    return web.json_response({
        "active": adpass_active(uid),
        "exempt": uid in ADPASS_EXEMPT,
        "signed": signed,
        "expires_at": int(exp) if exp > time.time() else 0})


async def api_adpass_reward(request: web.Request):
    if rate_limited(request.remote or "?", limit=30, window=600):
        return web.json_response(
            {"error": "Too many tries — wait a bit."}, status=429)
    try:
        data = await request.json()
    except Exception:
        data = {}
    uid, signed = _adpass_uid(data)
    if uid is None:
        return web.json_response(
            {"error": "Open the Mini App from the iBatman bot."},
            status=400)
    exp = time.time() + ADPASS_TTL_SEC
    with _ADPASS_LOCK:
        _ADPASS[str(uid)] = exp
        _adpass_save()
    return web.json_response({
        "active": True, "signed": signed,
        "expires_at": int(exp), "days": 1})


def rate_limited(ip: str, limit: int = 20, window: int = 600) -> bool:
    now = time.time()
    hits = [t for t in RATE.get(ip, []) if now - t < window]
    hits.append(now)
    RATE[ip] = hits
    return len(hits) > limit


def platform_of(url: str) -> str:
    host = re.sub(r"^www\.", "", (re.search(r"https?://([^/]+)", url) or [None, ""])[1].lower())
    table = {
        "music.youtube.com": "YouTube Music",
        "open.spotify.com": "Spotify", "spotify.link": "Spotify",
        "music.apple.com": "Apple Music", "deezer.com": "Deezer",
        "tidal.com": "Tidal", "music.amazon.com": "Amazon Music",
        "music.amazon.co.uk": "Amazon Music", "jiosaavn.com": "JioSaavn",
        "anghami.com": "Anghami", "bandcamp.com": "Bandcamp",
        "audiomack.com": "Audiomack", "mixcloud.com": "Mixcloud",
        "youtube.com": "YouTube", "youtu.be": "YouTube", "tiktok.com": "TikTok",
        "instagram.com": "Instagram", "x.com": "X", "twitter.com": "X",
        "facebook.com": "Facebook", "fb.watch": "Facebook", "reddit.com": "Reddit",
        "drive.google.com": "Google Drive", "docs.google.com": "Google Docs", "vimeo.com": "Vimeo", "twitch.tv": "Twitch",
        "soundcloud.com": "SoundCloud", "pinterest.com": "Pinterest",
        "capcut.com": "CapCut", "capcutshare.com": "CapCut",
        "pornhub.com": "Video", "xvideos.com": "Video", "xnxx.com": "Video",
        "xhamster.com": "Video", "redtube.com": "Video", "youporn.com": "Video",
        "spankbang.com": "Video", "eporner.com": "Video", "tube8.com": "Video",
        "iwantclips.com": "Video",
    }
    for key, name in table.items():
        if host == key or host.endswith("." + key):
            return name
    return "Web"



# --- Music links (paste-link only; public metadata -> official-audio
# match -> MP3 320k with artwork+tags. DRM services are never ripped
# and no bypass/downloader API is used.) ---
import html as _html
import json as _json

_MUSIC_MAX_TRACKS = 25
_MUSIC_UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) "
             "AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/124.0 Safari/537.36"}
_MUSIC_FAIL = "Couldn't read that song link — paste a public track, album or playlist link 🎵"
_NATIVE_MUSIC_HOSTS = ("music.youtube.com", "bandcamp.com",
                       "audiomack.com", "mixcloud.com", "soundcloud.com")
_MUSIC_HOSTS = ("open.spotify.com", "spotify.link", "spotify.com",
                "music.apple.com", "deezer.com", "deezer.page.link",
                "tidal.com", "music.amazon.com", "music.amazon.co.uk",
                "music.amazon.de", "music.amazon.in", "jiosaavn.com",
                "anghami.com") + _NATIVE_MUSIC_HOSTS


def _host_of(url: str) -> str:
    return (urllib.parse.urlparse(url or "").hostname or "").lower()


def is_music_url(url: str) -> bool:
    host = _host_of(url)
    return any(host == h or host.endswith("." + h) for h in _MUSIC_HOSTS)


def _is_native_music(url: str) -> bool:
    host = _host_of(url)
    return any(host == h or host.endswith("." + h)
               for h in _NATIVE_MUSIC_HOSTS)


class _MusicRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        downloader.validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _music_get(url: str, limit: int = 2_000_000, timeout: int = 15):
    """(final_url, bytes) with SSRF guard on every hop."""
    downloader.validate_public_url(url)
    req = urllib.request.Request(url, headers=_MUSIC_UA)
    opener = urllib.request.build_opener(_MusicRedirect())
    with opener.open(req, timeout=timeout) as r:
        return r.geturl(), r.read(limit + 1)[:limit]


def _music_text(url: str, limit: int = 2_000_000):
    final, raw = _music_get(url, limit)
    return final, raw.decode("utf-8", "ignore")


def _clean_music(value, limit: int = 160) -> str:
    return re.sub(r"\s+", " ", _html.unescape(str(value or ""))).strip()[:limit].strip()


def _song(title, artist, album=None, year=None, artwork=None, duration=None):
    title, artist = _clean_music(title), _clean_music(artist)
    if not title:
        return None
    out = {"title": title, "artist": artist}
    if _clean_music(album):
        out["album"] = _clean_music(album)
    m = re.search(r"(19|20)\d{2}", str(year or ""))
    if m:
        out["year"] = m.group(0)
    if artwork and str(artwork).startswith(("http://", "https://")):
        out["artwork"] = str(artwork)
    try:
        if duration and float(duration) > 0:
            out["duration"] = float(duration)
    except (TypeError, ValueError):
        pass
    return out


def _music_info(platform, title, uploader, tracks, duration=None, thumbnail=None):
    tracks = [t for t in tracks if t][:_MUSIC_MAX_TRACKS]
    if not tracks:
        raise DownloadError(_MUSIC_FAIL)
    return {"platform": platform, "title": _clean_music(title) or tracks[0]["title"],
            "uploader": _clean_music(uploader) or tracks[0].get("artist", ""),
            "duration": duration if len(tracks) == 1 else None,
            "thumbnail": thumbnail or tracks[0].get("artwork"),
            "tracks": tracks}


def _og(html_text: str, prop: str) -> str:
    m = re.search(rf'<meta[^>]+property="og:{prop}"[^>]+content="([^"]*)"',
                  html_text or "") or re.search(
        rf'<meta[^>]+content="([^"]*)"[^>]+property="og:{prop}"', html_text or "")
    return _clean_music(m.group(1)) if m else ""


# Spotify (public embed metadata)
_SPOTIFY_RE = re.compile(r"spotify\.com/(?:intl-[a-z-]+/)?(track|album|playlist)/([A-Za-z0-9]+)")


def _spotify_info(url: str) -> dict:
    m = _SPOTIFY_RE.search(url or "")
    if not m:
        final, _ = _music_text(url)
        m = _SPOTIFY_RE.search(final)
    if not m:
        raise DownloadError(_MUSIC_FAIL)
    kind, ident = m.group(1), m.group(2)
    _, page = _music_text(f"https://open.spotify.com/embed/{kind}/{ident}")
    m2 = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', page, re.S)
    if not m2:
        raise DownloadError(_MUSIC_FAIL)
    try:
        entity = _json.loads(m2.group(1))["props"]["pageProps"]["state"]["data"]["entity"]
    except Exception:
        raise DownloadError(_MUSIC_FAIL)
    images = ((entity.get("visualIdentity") or {}).get("image")
              or (entity.get("coverArt") or {}).get("sources") or [])
    artwork = None
    for img in images:
        if isinstance(img, dict) and img.get("url"):
            artwork = img["url"]
    if kind == "track":
        artists = ", ".join(str(a.get("name", "")) for a in entity.get("artists") or []
                            if isinstance(a, dict))
        rd = entity.get("releaseDate")
        song = _song(entity.get("title") or entity.get("name"), artists,
                     year=rd.get("isoString") if isinstance(rd, dict) else None,
                     artwork=artwork,
                     duration=(entity.get("duration") or 0) / 1000 or None)
        info = _music_info("Spotify", song and song["title"], artists, [song],
                           duration=song and song.get("duration"), thumbnail=artwork)
    else:
        album = entity.get("title") if kind == "album" else None
        tracks = [_song(i.get("title"), i.get("subtitle"), album=album,
                        artwork=artwork,
                        duration=(i.get("duration") or 0) / 1000 or None)
                  for i in entity.get("trackList") or [] if isinstance(i, dict)]
        info = _music_info("Spotify", entity.get("title") or entity.get("name"),
                           entity.get("subtitle"), tracks, thumbnail=artwork)
    if not info.get("thumbnail"):
        try:
            _, text = _music_text("https://open.spotify.com/oembed?url="
                                  + urllib.parse.quote(
                                      f"https://open.spotify.com/{kind}/{ident}"))
            thumb = _json.loads(text).get("thumbnail_url")
            if thumb:
                info["thumbnail"] = thumb
                for t in info["tracks"]:
                    t.setdefault("artwork", thumb)
        except Exception:
            pass
    return info


# Apple Music (public iTunes lookup / playlist page)
_APPLE_RE = re.compile(r"music\.apple\.com/(?:[a-z]{2}/)?(song|album|playlist)/[^/]+/([A-Za-z0-9.\-]+)")


def _itunes_song(row: dict):
    art = row.get("artworkUrl100") or ""
    return _song(row.get("trackName"), row.get("artistName"),
                 album=row.get("collectionName"), year=row.get("releaseDate"),
                 artwork=art.replace("100x100", "600x600") if art else None,
                 duration=(row.get("trackTimeMillis") or 0) / 1000 or None)


def _apple_info(url: str) -> dict:
    m = _APPLE_RE.search(url or "")
    if not m:
        raise DownloadError(_MUSIC_FAIL)
    kind, ident = m.group(1), m.group(2)
    if kind == "playlist":
        _, page = _music_text(url)
        title = re.sub(r"\s+on Apple Music$", "", _og(page, "title")) or "Apple Music"
        artwork = _og(page, "image") or None
        tracks, seen = [], set()

        def walk(obj):
            if len(tracks) >= _MUSIC_MAX_TRACKS:
                return
            if isinstance(obj, dict):
                name, artist = obj.get("title") or obj.get("name"), obj.get("artistName")
                if artist and isinstance(name, str) and len(name) < 200:
                    key = (name.lower(), str(artist).lower())
                    if key not in seen:
                        seen.add(key)
                        s = _song(name, artist, artwork=artwork)
                        if s:
                            tracks.append(s)
                for v in obj.values():
                    walk(v)
            elif isinstance(obj, list):
                for v in obj:
                    walk(v)

        m3 = re.search(r'id="serialized-server-data"[^>]*>(.*?)</script>', page, re.S)
        if m3:
            try:
                walk(_json.loads(m3.group(1)))
            except Exception:
                pass
        return _music_info("Apple Music", title, "Apple Music", tracks,
                           thumbnail=artwork)
    query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    track_id = (query.get("i") or [None])[0]
    lookup_id = track_id or ident
    # entity=song 400s on a track id; only album lookups take it.
    _, text = _music_text("https://itunes.apple.com/lookup?id="
                          + urllib.parse.quote(str(lookup_id))
                          + ("&entity=song&limit=50" if kind == "album" else ""))
    results = [r for r in _json.loads(text).get("results") or [] if isinstance(r, dict)]
    collection = next((r for r in results if r.get("wrapperType") == "collection"), None)
    rows = [r for r in results if r.get("trackName")]
    if track_id:
        rows = [r for r in rows if str(r.get("trackId")) == str(track_id)] or rows
        rows = rows[:1]
    tracks = [_itunes_song(r) for r in rows]
    if len([t for t in tracks if t]) == 1:
        t = [t for t in tracks if t][0]
        return _music_info("Apple Music", t["title"], t["artist"], [t],
                           duration=t.get("duration"))
    return _music_info("Apple Music",
                       (collection or {}).get("collectionName") or "Apple Music",
                       (collection or {}).get("artistName"), tracks)


# Deezer (public API, no key)
_DEEZER_RE = re.compile(r"deezer\.com/(?:[a-z]{2}/)?(track|album|playlist)/(\d+)")


def _deezer_song(row: dict, album=None, artwork=None):
    alb = row.get("album") or {}
    return _song(row.get("title"), (row.get("artist") or {}).get("name"),
                 album=album or alb.get("title"),
                 year=row.get("release_date"),
                 artwork=artwork or alb.get("cover_xl") or alb.get("cover_big"),
                 duration=row.get("duration"))


def _deezer_info(url: str) -> dict:
    m = _DEEZER_RE.search(url or "")
    if not m:
        final, _ = _music_text(url)
        m = _DEEZER_RE.search(final)
    if not m:
        raise DownloadError(_MUSIC_FAIL)
    kind, ident = m.group(1), m.group(2)
    _, text = _music_text(f"https://api.deezer.com/{kind}/{ident}")
    data = _json.loads(text)
    if data.get("error"):
        raise DownloadError(_MUSIC_FAIL)
    if kind == "track":
        s = _deezer_song(data)
        return _music_info("Deezer", s and s["title"], s and s["artist"], [s],
                           duration=s and s.get("duration"))
    artwork = data.get("cover_xl") or data.get("cover_big") or data.get("picture_xl")
    album = data.get("title") if kind == "album" else None
    _, text = _music_text(f"https://api.deezer.com/{kind}/{ident}/tracks?limit=100")
    rows = _json.loads(text).get("data") or []
    tracks = [_deezer_song(r, album=album, artwork=artwork) for r in rows]
    uploader = (data.get("artist") or {}).get("name") or (data.get("creator") or {}).get("name")
    return _music_info("Deezer", data.get("title"), uploader, tracks,
                       thumbnail=artwork)


def _itunes_enrich(song: dict) -> dict:
    """Fill album/artwork/duration from public iTunes search."""
    try:
        term = urllib.parse.quote(f"{song.get('artist','')} {song['title']}")
        _, text = _music_text(
            f"https://itunes.apple.com/search?term={term}&entity=song&limit=5")
        for row in _json.loads(text).get("results") or []:
            if str(row.get("trackName", "")).lower() == song["title"].lower():
                s = _itunes_song(row)
                if s:
                    for k in ("album", "year", "artwork", "duration"):
                        if s.get(k) and not song.get(k):
                            song[k] = s[k]
                break
    except Exception:
        pass
    return song


def _itunes_album_tracks(artist: str, album: str) -> list:
    try:
        term = urllib.parse.quote(f"{artist} {album}")
        _, text = _music_text(
            f"https://itunes.apple.com/search?term={term}&entity=album&limit=5")
        cid = None
        for row in _json.loads(text).get("results") or []:
            if str(row.get("collectionName", "")).lower() == album.lower():
                cid = row.get("collectionId")
                break
        if not cid:
            return []
        _, text = _music_text(
            f"https://itunes.apple.com/lookup?id={cid}&entity=song&limit=50")
        return [_itunes_song(r) for r in _json.loads(text).get("results") or []
                if r.get("trackName")]
    except Exception:
        return []


def _og_music_info(url: str, platform: str) -> dict:
    """Tidal / Amazon Music / JioSaavn / Anghami: public og metadata."""
    _, page = _music_text(url)
    title, desc, image = _og(page, "title"), _og(page, "description"), _og(page, "image")
    if not title or title.lower() in ("amazon music", "tidal", "jiosaavn", "anghami"):
        raise DownloadError(_MUSIC_FAIL)
    title = re.sub(r"\s*[|\-–]\s*(TIDAL|Amazon Music|JioSaavn|Anghami).*$", "", title).strip()
    artist, name, album = "", title, None
    low = url.lower()
    if "tidal.com" in low:
        # og:title is "Artist - Title"
        if " - " in title:
            artist, name = [p.strip() for p in title.split(" - ", 1)]
        if "/album/" in low:
            tracks = _itunes_album_tracks(artist, name)
            if tracks:
                return _music_info(platform, name, artist, tracks, thumbnail=image or None)
            raise DownloadError(_MUSIC_FAIL)
    elif "jiosaavn" in low:
        m = re.search(r"song by (.+?)(?: from | on JioSaavn|$)", desc, re.I)
        if m:
            artist = m.group(1).strip()
        m = re.search(r"from the (?:album|movie) (.+?)(?:\.|$)", desc, re.I)
        if m:
            album = m.group(1).strip()
        if " - " in name and not album:
            name, album = [p.strip() for p in name.split(" - ", 1)]
        if "/album/" in low:
            tracks = _itunes_album_tracks(artist, name)
            if tracks:
                return _music_info(platform, name, artist, tracks, thumbnail=image or None)
    elif "anghami" in low:
        if " - " in title:
            name, artist = [p.strip() for p in title.rsplit(" - ", 1)]
    else:  # Amazon Music
        m = re.search(r"by (.+?) on Amazon", desc, re.I)
        if m:
            artist = m.group(1).strip()
        if " - " in title and not artist:
            name, artist = [p.strip() for p in title.rsplit(" - ", 1)]
    song = _itunes_enrich(_song(name, artist, album=album,
                                artwork=image or None) or {})
    if not song:
        raise DownloadError(_MUSIC_FAIL)
    return _music_info(platform, song["title"], song["artist"], [song],
                       duration=song.get("duration"), thumbnail=image or None)


def music_probe(url: str) -> dict:
    """Metadata for music links; native hosts go through yt-dlp."""
    host = _host_of(url)
    try:
        if "spotify" in host:
            return _spotify_info(url)
        if host == "music.apple.com":
            return _apple_info(url)
        if "deezer" in host:
            return _deezer_info(url)
        if host.endswith("tidal.com"):
            return _og_music_info(url, "Tidal")
        if "music.amazon" in host:
            return _og_music_info(url, "Amazon Music")
        if host.endswith("jiosaavn.com"):
            return _og_music_info(url, "JioSaavn")
        if host.endswith("anghami.com"):
            return _og_music_info(url, "Anghami")
        if _is_native_music(url):
            try:
                info = downloader.probe(url)
            except DownloadError:
                raise DownloadError(_MUSIC_FAIL)
            title = info.get("title") or "Untitled"
            artist = info.get("artist") or info.get("uploader") or info.get("channel") or ""
            song = _song(info.get("track") or title, artist,
                         album=info.get("album"),
                         year=info.get("release_year") or info.get("release_date"),
                         artwork=info.get("thumbnail"),
                         duration=info.get("duration"))
            out = _music_info(platform_of(url), title, artist, [song],
                              duration=info.get("duration"),
                              thumbnail=info.get("thumbnail"))
            out["native"] = True
            return out
    except DownloadError:
        raise
    except Exception:
        raise DownloadError(_MUSIC_FAIL)
    raise DownloadError(_MUSIC_FAIL)


def _music_options(info: dict) -> list:
    tracks = info["tracks"]
    opts = []
    if len(tracks) > 1:
        opts.append({"value": "mzip",
                     "label": f"🎧 All {len(tracks)} tracks · ZIP (MP3 320)"})
        opts.append({"value": "mmp3", "label": "🎧 First track · MP3 320"})
    else:
        opts.append({"value": "mmp3", "label": "🎧 MP3 320"})
    if info.get("thumbnail"):
        opts.append({"value": "mart", "label": "📸 Artwork JPG"})
    if info.get("native") and _host_of(info.get("_url", "")) == "music.youtube.com":
        opts.append({"value": "best", "label": "⚡ Video best"})
    return opts


def _tokens(text: str) -> set:
    return {t for t in re.findall(r"[^\W_]+", str(text or "").lower(), re.UNICODE)
            if len(t) >= 2}


def _match_score(entry: dict, song: dict) -> float:
    title = str(entry.get("title") or "")
    low = title.lower()
    score = 0.0
    want = _tokens(song.get("title")) | _tokens(song.get("artist"))
    got = _tokens(title) | _tokens(entry.get("uploader") or entry.get("channel"))
    if want:
        score += 10 * len(want & got) / len(want)
    if "official audio" in low:
        score += 4
    elif "official" in low:
        score += 2
    if str(entry.get("uploader") or "").lower().endswith("- topic"):
        score += 3
    if any(k in low for k in ("cover", "karaoke", "instrumental", "sped up",
                              "slowed", "nightcore", "remix", "reaction",
                              "tutorial", "live at", "live version")):
        score -= 5
    dur, want_dur = entry.get("duration") or 0, song.get("duration") or 0
    if dur and want_dur:
        diff = abs(dur - want_dur)
        score += 4 if diff <= 5 else 2 if diff <= 15 else 0 if diff <= 45 else -6
    elif dur:
        score += 3 if 60 <= dur <= 600 else -6 if dur < 30 or dur > 1200 else 0
    return score


def _match_youtube(song: dict) -> list:
    import yt_dlp
    query = " ".join(x for x in (song.get("artist"), song.get("title"),
                                 "official audio") if x)
    opts = downloader._ydl_opts({"skip_download": True, "extract_flat": True,
                                 "socket_timeout": 12, "retries": 1,
                                 "extractor_retries": 1})
    opts.pop("cookiefile", None)
    opts.pop("cookiesfrombrowser", None)
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(f"ytsearch8:{query}", download=False)
    except Exception:
        raise DownloadError("Couldn't find that song to download 🎵")
    entries = [e for e in (info or {}).get("entries") or [] if e]
    title_tokens = _tokens(song.get("title"))

    def passes(e):
        if _match_score(e, song) < 5:
            return False
        if not title_tokens:
            return True
        got = _tokens(e.get("title")) | _tokens(e.get("uploader") or e.get("channel"))
        return len(title_tokens & got) / len(title_tokens) >= 0.5

    entries = [e for e in entries if passes(e)]
    if not entries:
        raise DownloadError("Couldn't find that exact song to download 🎵")
    urls = []
    for e in sorted(entries, key=lambda e: _match_score(e, song), reverse=True):
        u = e.get("url") or e.get("webpage_url")
        if not u and e.get("id"):
            u = f"https://www.youtube.com/watch?v={e['id']}"
        if u and u not in urls:
            urls.append(u)
    if not urls:
        raise DownloadError("Couldn't find that song to download 🎵")
    return urls[:3]


def _safe_music_name(song: dict, ext: str = "mp3") -> str:
    name = re.sub(r'[\\/:*?"<>|]+', " ",
                  f"{song.get('artist','')} - {song.get('title','song')}")
    name = re.sub(r"\s+", " ", name).strip(" .-")[:100].strip(" .-") or "song"
    return f"{name}.{ext}"


def _fetch_artwork(song: dict, out_dir: Path):
    art = song.get("artwork")
    if not art:
        return None
    try:
        _, raw = _music_get(art, limit=5_000_000)
        if len(raw) < 1000 or not (raw[:3] == b"\xff\xd8\xff"
                                   or raw[:8] == b"\x89PNG\r\n\x1a\n"
                                   or raw[:4] == b"RIFF"):
            return None
        ext = "jpg" if raw[:3] == b"\xff\xd8\xff" else "png" if raw[:4] == b"\x89PNG" else "webp"
        path = out_dir / f"artwork.{ext}"
        path.write_bytes(raw)
        return path
    except Exception:
        return None


def _retag_mp3(path: Path, song: dict, artwork) -> Path:
    """One ffmpeg pass: embed artwork + ID3 tags (no mutagen needed)."""
    import subprocess
    import media_tools
    ffmpeg = media_tools.ffmpeg_path()
    if not ffmpeg:
        return path
    out = path.with_name(path.stem + "_tagged.mp3")
    cmd = [ffmpeg, "-y", "-i", str(path)]
    if artwork:
        cmd += ["-i", str(artwork), "-map", "0:a", "-map", "1:v",
                "-c:v", "mjpeg", "-disposition:v", "attached_pic"]
    else:
        cmd += ["-map", "0:a"]
    cmd += ["-c:a", "copy", "-id3v2_version", "3"]
    for key, val in (("title", song.get("title")), ("artist", song.get("artist")),
                     ("album", song.get("album")), ("date", song.get("year"))):
        if val:
            cmd += ["-metadata", f"{key}={val}"]
    if artwork:
        cmd += ["-metadata:s:v", "title=Album cover",
                "-metadata:s:v", "comment=Cover (front)"]
    cmd.append(str(out))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if r.returncode == 0 and out.exists() and out.stat().st_size > 1000:
            path.unlink(missing_ok=True)
            return out
    except Exception:
        pass
    out.unlink(missing_ok=True)
    return path


class _StateView(dict):
    """Per-track progress state that still sees parent cancellation."""
    def __init__(self, parent):
        super().__init__()
        self._parent = parent

    def get(self, key, default=None):
        if key == "cancelled":
            return self._parent.get("cancelled", default)
        return super().get(key, default)


def _download_track(song: dict, url: str, native: bool, work: Path,
                    state: dict) -> Path:
    work.mkdir(parents=True, exist_ok=True)
    if state.get("cancelled"):
        raise DownloadCancelled()
    if song.get("duration") and song["duration"] > MAX_DURATION_SEC:
        raise DownloadError(f"Too long — max {MAX_DURATION_SEC // 60} minutes.")
    artwork = _fetch_artwork(song, work)
    targets = [url] if native else _match_youtube(song)
    if state.get("cancelled"):
        raise DownloadCancelled()
    path, last_err = None, None
    for target in targets:
        try:
            path = downloader.download(target, "audio", work, state)
            break
        except DownloadCancelled:
            raise
        except Exception as e:
            last_err = e
    if path is None:
        raise DownloadError(str(last_err)[:200] if last_err else
                            "Couldn't find that song to download 🎵")
    path = _retag_mp3(path, song, artwork)
    if artwork:
        artwork.unlink(missing_ok=True)
    final = work / _safe_music_name(song)
    if path != final:
        if final.exists():
            final.unlink()
        path.replace(final)
    return final


def music_download(url: str, quality: str, out_dir: Path, state: dict) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    state.update(stage="Reading song", pct=None, downloaded=0, total=0,
                 speed=0, eta=None)
    info = music_probe(url)
    tracks, native = info["tracks"], bool(info.get("native"))
    if quality == "mart":
        song = dict(tracks[0])
        if not song.get("artwork") and info.get("thumbnail"):
            song["artwork"] = info["thumbnail"]
        art = _fetch_artwork(song, out_dir)
        if not art:
            raise DownloadError("No artwork found for that song 🎵")
        if art.suffix != ".jpg":
            import subprocess
            import media_tools
            jpg = out_dir / "artwork.jpg"
            r = subprocess.run([media_tools.require_ffmpeg(), "-y", "-i", str(art),
                                str(jpg)], capture_output=True, text=True, timeout=60)
            if r.returncode != 0 or not jpg.exists():
                raise DownloadError("No artwork found for that song 🎵")
            art.unlink(missing_ok=True)
            art = jpg
        final = out_dir / _safe_music_name(song, "jpg").replace(".jpg", " artwork.jpg")
        art.replace(final)
        state.update(stage="Done", pct=100)
        return final
    if quality == "mzip" and len(tracks) > 1:
        from concurrent.futures import ThreadPoolExecutor
        chosen = tracks[:_MUSIC_MAX_TRACKS]
        results, errors, done = {}, [], [0]
        state.update(stage=f"Downloading music 0/{len(chosen)}", pct=0)

        def one(item):
            i, song = item
            try:
                results[i] = _download_track(
                    song, url, native, out_dir / f"track{i + 1:02d}",
                    _StateView(state))
            except DownloadCancelled:
                raise
            except Exception as e:
                errors.append(str(e))
            finally:
                done[0] += 1
                state.update(stage=f"Downloading music {done[0]}/{len(chosen)}",
                             pct=round(done[0] / len(chosen) * 100, 1))

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(one, enumerate(chosen)))
        if state.get("cancelled"):
            raise DownloadCancelled()
        paths = [results[i] for i in sorted(results)]
        if not paths:
            raise DownloadError(errors[0] if errors else
                                "Couldn't find that song to download 🎵")
        if sum(p.stat().st_size for p in paths) > MAX_FILE_MB * 1024 * 1024:
            raise DownloadError(f"File is over {MAX_FILE_MB} MB — pick a lower quality.")
        import zipfile
        zip_name = re.sub(r'[\\/:*?"<>|]+', " ",
                          f"{info.get('uploader','')} - {info['title']}").strip(" -")
        zpath = out_dir / f"{(zip_name or 'music')[:100].strip(' .-')}.zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_STORED) as z:
            for i, p in enumerate(paths, 1):
                z.write(p, f"{i:02d} {p.name}")
        state.update(stage="Done", pct=100)
        return zpath
    state.update(stage="Downloading music", pct=None)
    path = _download_track(tracks[0], url, native, out_dir / "track01", state)
    final = out_dir / path.name
    if path != final:
        path.replace(final)
    return final



# --- CapCut templates (paste-link only; no Platforms card) ---
# Root cause of "not save as mp4": yt-dlp's CapCut extractor labels the
# stream ext="unknown_video" with no codecs, so the generic path saved
# "<id>.unknown_video" even though the stream itself is an MP4. This
# route parses the public template page itself, then guarantees the
# finished file really is H.264+AAC MP4 (faststart) before saving.
_CAPCUT_FAIL = ("Couldn't read that CapCut template — it may be private, "
                "removed, or region-blocked. Paste a public CapCut "
                "template link 🎬")
_CAPCUT_PAGE_HOSTS = ("capcut.com", "capcutshare.com")
_CAPCUT_STREAM_HOSTS = ("capcut.com", "capcutshare.com", "capcutcdn.com",
                        "capcutcdn-us.com", "ibyteimg.com")
# Live bug: probe succeeded, then capcut_download re-fetched the page
# seconds later and CapCut blocked/rate-limited that second fetch from
# the Railway IP. Cache the probe (incl. signed stream) briefly so the
# download click reuses it; re-probe only on miss/expiry/stale stream.
_CAPCUT_CACHE: dict = {}
_CAPCUT_CACHE_LOCK = threading.Lock()
_CAPCUT_CACHE_TTL = 600
_CAPCUT_CACHE_MAX = 64


def _capcut_key(url: str) -> str:
    """Normalized cache key: template id when present, else path."""
    try:
        parts = urllib.parse.urlsplit(url or "")
    except Exception:
        return (url or "").strip().lower()
    path = re.sub(r"/+$", "", parts.path or "")
    m = re.search(r"/template-detail/(?:[^/]+/)?(\d{6,})", path)
    if m:
        return "capcut:" + m.group(1)
    path = re.sub(r"^/[a-z]{2}(?:-[a-z]{2})?(?=/template-detail/)", "",
                  path, flags=re.I)
    return "capcut:" + (parts.netloc.lower() + path.lower())


def _capcut_cache_get(url: str):
    key, now = _capcut_key(url), time.time()
    with _CAPCUT_CACHE_LOCK:
        hit = _CAPCUT_CACHE.get(key)
        if hit and now - hit[0] < _CAPCUT_CACHE_TTL:
            return dict(hit[1])
        _CAPCUT_CACHE.pop(key, None)
    return None


def _capcut_cache_put(url: str, info: dict) -> None:
    now = time.time()
    with _CAPCUT_CACHE_LOCK:
        for k in [k for k, v in _CAPCUT_CACHE.items()
                  if now - v[0] >= _CAPCUT_CACHE_TTL]:
            _CAPCUT_CACHE.pop(k, None)
        _CAPCUT_CACHE[_capcut_key(url)] = (now, dict(info))
        while len(_CAPCUT_CACHE) > _CAPCUT_CACHE_MAX:
            _CAPCUT_CACHE.pop(next(iter(_CAPCUT_CACHE)), None)


def _capcut_alt_locale(url: str):
    """Same template without locale prefix (/ur-pk/template-detail/..)."""
    alt = re.sub(r"^(https?://[^/]+)/[a-z]{2}(?:-[a-z]{2})?"
                 r"(?=/template-detail/)", r"\1", url or "", flags=re.I)
    return alt if alt != url else None


class _CapcutStreamStale(DownloadError):
    """Signed stream rejected (401/403/404/410): fresh probe may fix."""


def is_capcut_url(url: str) -> bool:
    host = _host_of(url)
    return any(host == h or host.endswith("." + h)
               for h in _CAPCUT_PAGE_HOSTS)


def _capcut_host_ok(url: str, hosts) -> bool:
    host = _host_of(url)
    # ByteDance CDN hosts also come as v16-capcutcdn.com /
    # v16-capcutcdn-us.com (hyphen, not subdomain) — allow -<cdn host>
    # for CDN entries only, never for page hosts.
    return any(host == h or host.endswith("." + h)
               or ("capcutcdn" in h and host.endswith("-" + h))
               for h in hosts)


class _CapcutRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only inside CapCut domains (SSRF-checked)."""
    hosts = _CAPCUT_PAGE_HOSTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        downloader.validate_public_url(newurl)
        if not _capcut_host_ok(newurl, self.hosts):
            raise DownloadError(_CAPCUT_FAIL)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _capcut_page(url: str):
    """(final_url, html) for a template page; allowlist + SSRF per hop."""
    downloader.validate_public_url(url)
    if not _capcut_host_ok(url, _CAPCUT_PAGE_HOSTS):
        raise DownloadError(_CAPCUT_FAIL)
    headers = dict(_MUSIC_UA)
    headers.update({
        "Accept": "text/html,application/xhtml+xml,application/xml;"
                  "q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1",
    })
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_CapcutRedirect())
    try:
        with opener.open(req, timeout=20) as r:
            raw = r.read(3_000_001)[:3_000_000]
            return r.geturl(), raw.decode("utf-8", "ignore")
    except DownloadError:
        raise
    except Exception as e:
        print(f"[capcut] page fetch failed host={_host_of(url)} "
              f"err={type(e).__name__}:"
              f"{getattr(e, 'code', '')}", flush=True)
        raise DownloadError(_CAPCUT_FAIL)


def _meta_content(page: str, key: str) -> str:
    m = re.search(rf'<meta[^>]+(?:property|name)="{re.escape(key)}"'
                  rf'[^>]+content="([^"]*)"', page) or re.search(
        rf'<meta[^>]+content="([^"]*)"[^>]+(?:property|name)='
        rf'"{re.escape(key)}"', page)
    return _html.unescape(m.group(1)).strip() if m else ""


def _capcut_duration(value):
    """JSON-LD duration: milliseconds int, seconds, or ISO-8601 PT.."""
    if value is None:
        return None
    if isinstance(value, str):
        m = re.fullmatch(r"PT(?:(\d+)H)?(?:(\d+)M)?([\d.]+)?S?", value.strip())
        if m:
            secs = (int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60
                    + float(m.group(3) or 0))
            return secs or None
        value = re.sub(r"[^\d.]", "", value)
        if not value:
            return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num > 1000:  # CapCut JSON-LD reports milliseconds
        num /= 1000.0
    return num if num > 0 else None


def _capcut_video_score(u: str) -> int:
    low = u.lower()
    score = 0
    if "mime_type=video_mp4" in low:
        score += 4
    if any(k in low for k in ("h264", "avc1", "avc")):
        score += 6
    if any(k in low for k in ("hevc", "h265", "bytevc", "av1", "vp9")):
        score -= 6
    for res, pts in (("1080", 3), ("720", 2), ("540", 1), ("360", 0)):
        if res in low:
            score += pts
            break
    return score


def _capcut_embedded_videos(page: str) -> list:
    """Fallback: capcutcdn video URLs inside embedded JSON/page text.
    Only used when JSON-LD + og:video are missing, since a template
    page also mentions related templates."""
    text = (page.replace("\\u0026", "&").replace("\\/", "/")
            .replace("&amp;", "&"))
    found = []
    for u in re.findall(r'https?://[^\s"\'<>\\]+', text):
        u = u.rstrip(").,;]")
        host = _host_of(u)
        if "capcutcdn" not in host:
            continue
        if "mime_type=video" in u or "/video/" in u:
            if u not in found:
                found.append(u)
    return sorted(found, key=_capcut_video_score, reverse=True)


def _find_video_object(node):
    if isinstance(node, dict):
        if node.get("@type") == "VideoObject" and node.get("contentUrl"):
            return node
        for v in node.values():
            hit = _find_video_object(v)
            if hit:
                return hit
    elif isinstance(node, list):
        for v in node:
            hit = _find_video_object(v)
            if hit:
                return hit
    return None


def _capcut_probe_page(url: str) -> dict:
    """One page fetch + parse. Raises DownloadError on any failure."""
    final, page = _capcut_page(url)
    info = {"platform": "CapCut", "title": "", "uploader": "",
            "duration": None, "thumbnail": None, "stream": None,
            "width": None, "height": None, "page_url": final}
    # 1) JSON-LD VideoObject — authoritative for this template.
    for block in re.findall(
            r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>',
            page, re.S):
        try:
            video = _find_video_object(_json.loads(block.strip()))
        except Exception:
            video = None
        if not video:
            continue
        info["stream"] = str(video.get("contentUrl") or "") or None
        info["title"] = _clean_music(video.get("name"))
        thumb = video.get("thumbnailUrl") or video.get("thumbnail")
        if isinstance(thumb, list):
            thumb = thumb[0] if thumb else None
        info["thumbnail"] = thumb or None
        info["duration"] = _capcut_duration(video.get("duration"))
        info["width"] = video.get("width")
        info["height"] = video.get("height")
        creator = video.get("creator") or video.get("author") or {}
        if isinstance(creator, dict):
            info["uploader"] = _clean_music(creator.get("name"))
        break
    # 1b) Embedded VideoObject JSON (the ld+json tag itself is a stub;
    # the full object with contentUrl/duration/creator sits in page JSON).
    if not info["stream"] or not info["duration"]:
        m = re.search(r'"contentUrl"\s*:\s*"([^"]+)"', page)
        if m:
            seg = page[max(0, m.start() - 2000):m.start() + 2000]
            if not info["stream"]:
                try:
                    info["stream"] = _json.loads(f'"{m.group(1)}"')
                except Exception:
                    info["stream"] = m.group(1).replace("\\/", "/")
            if not info["duration"]:
                dm = re.search(r'"duration"\s*:\s*(\d+)', seg)
                if dm:
                    info["duration"] = _capcut_duration(dm.group(1))
            for key in ("width", "height"):
                if not info[key]:
                    km = re.search(rf'"{key}"\s*:\s*(\d+)', seg)
                    if km:
                        info[key] = int(km.group(1))
            if not info["uploader"]:
                cm = re.search(r'"creator"\s*:\s*\{\s*"name"\s*:\s*"([^"]*)"',
                               seg)
                if cm:
                    try:
                        info["uploader"] = _clean_music(
                            _json.loads(f'"{cm.group(1)}"'))
                    except Exception:
                        info["uploader"] = _clean_music(cm.group(1))
    # 2) OpenGraph / Twitter player.
    if not info["stream"]:
        info["stream"] = (_meta_content(page, "og:video:url")
                          or _meta_content(page, "og:video")
                          or _meta_content(page, "og:video:secure_url")
                          or _meta_content(page, "twitter:player:stream")
                          or None)
    if not info["title"]:
        info["title"] = _clean_music(_meta_content(page, "og:title")
                                     or _meta_content(page, "twitter:title"))
    if not info["thumbnail"]:
        info["thumbnail"] = (_meta_content(page, "og:image")
                             or _meta_content(page, "twitter:image") or None)
    if not info["duration"]:
        info["duration"] = _capcut_duration(
            _meta_content(page, "og:video:duration"))
    if not info["uploader"]:
        desc = _meta_content(page, "og:description")
        m = re.search(r"Check out (.+?)(?:’s|'s) template", desc)
        if m:
            info["uploader"] = _clean_music(m.group(1))
    # 3) Embedded JSON scan, then yt-dlp's CapCut extractor as last resort.
    if not info["stream"]:
        embedded = _capcut_embedded_videos(page)
        if embedded:
            info["stream"] = embedded[0]
    if not info["stream"]:
        try:
            yinfo = _capcut_ytdlp_probe(final)
            info["stream"] = yinfo.get("stream")
            info["title"] = info["title"] or yinfo.get("title", "")
            info["thumbnail"] = info["thumbnail"] or yinfo.get("thumbnail")
            info["duration"] = info["duration"] or yinfo.get("duration")
            info["width"] = info["width"] or yinfo.get("width")
            info["height"] = info["height"] or yinfo.get("height")
        except Exception as e:
            print(f"[capcut] yt-dlp fallback failed "
                  f"err={type(e).__name__}", flush=True)
    if not info["stream"] or not str(info["stream"]).startswith(
            ("http://", "https://")):
        raise DownloadError(_CAPCUT_FAIL)
    downloader.validate_public_url(info["stream"])
    title = re.sub(r"^CapCut template:\s*", "", info["title"] or "",
                   flags=re.I)
    title = re.sub(r"\s*\(\d+\)\s*$", "", title).strip()
    info["title"] = title or "CapCut template"
    if info["duration"] and info["duration"] > MAX_DURATION_SEC:
        raise DownloadError(
            f"Too long — max {MAX_DURATION_SEC // 60} minutes.")
    return info


def _capcut_ytdlp_probe(url: str) -> dict:
    """yt-dlp CapCut extractor fallback. Its stream lives in
    formats[].url (ext=unknown_video, codecs None) — info["url"] is
    not the stream, which is why this fallback never saved live."""
    yinfo = downloader.probe(url)
    cands = []
    for f in yinfo.get("formats") or []:
        u = f.get("url")
        if u and _capcut_host_ok(u, _CAPCUT_STREAM_HOSTS):
            cands.append(((_capcut_video_score(u)
                            + (2 if f.get("ext") == "mp4" else 0)
                            + min(3, (f.get("height") or 0) // 360)), f))
    top = yinfo.get("url")
    # info["url"] is usually the template page itself — only trust it
    # as a stream when it is on a CDN host, not capcut.com.
    if top and _capcut_host_ok(top, ("capcutcdn.com", "capcutcdn-us.com",
                                     "ibyteimg.com")):
        cands.append((_capcut_video_score(top), yinfo))
    if not cands:
        raise DownloadError(_CAPCUT_FAIL)
    best = max(cands, key=lambda c: c[0])[1]
    return {"platform": "CapCut", "stream": best.get("url"),
            "title": _clean_music(yinfo.get("title")),
            "uploader": _clean_music(yinfo.get("uploader")),
            "thumbnail": yinfo.get("thumbnail"),
            "duration": yinfo.get("duration"),
            "width": best.get("width") or yinfo.get("width"),
            "height": best.get("height") or yinfo.get("height"),
            "page_url": url}


def capcut_probe(url: str, fresh: bool = False) -> dict:
    """Cached probe first; page -> alt-locale page -> yt-dlp.
    Every fallback runs even when the page fetch itself is blocked."""
    if not fresh:
        hit = _capcut_cache_get(url)
        if hit:
            hit["_cached"] = True
            return hit
    errors = []
    for candidate in [url, _capcut_alt_locale(url)]:
        if not candidate:
            continue
        try:
            info = _capcut_probe_page(candidate)
            break
        except DownloadError as e:
            if str(e).startswith("Too long"):
                raise
            errors.append(f"page:{candidate == url}")
            print(f"[capcut] probe page failed alt={candidate != url} "
                  f"err={e}", flush=True)
    else:
        info = None
    if info is None:
        try:
            info = _capcut_ytdlp_probe(url)
            if not info.get("stream"):
                raise DownloadError(_CAPCUT_FAIL)
            downloader.validate_public_url(info["stream"])
            info["title"] = info.get("title") or "CapCut template"
            if info.get("duration") and \
                    info["duration"] > MAX_DURATION_SEC:
                raise DownloadError(
                    f"Too long — max {MAX_DURATION_SEC // 60} minutes.")
        except DownloadError as e:
            if str(e).startswith("Too long"):
                raise
            print(f"[capcut] all probe fallbacks failed {errors} "
                  f"ytdlp={e}", flush=True)
            raise DownloadError(_CAPCUT_FAIL)
    info.pop("_cached", None)
    _capcut_cache_put(url, info)
    return dict(info)


def _capcut_options(info: dict) -> list:
    label = "⚡ MP4"
    w, h = info.get("width"), info.get("height")
    if w and h:
        label += f" · {w}×{h}"
    return [{"value": "best", "label": label},
            {"value": "audio", "label": "🎧 MP3 audio"}]


def _mp4_magic(path: Path) -> tuple:
    """(is_mp4_container, brand, head_hex). ISO-BMFF: size(4) 'ftyp'
    brand(4) at offset 4. Brands: isom/iso2/avc1/mp41/mp42/M4V /dash…
    QuickTime 'qt  ' is MOV, not MP4 — excluded. This is the ground
    truth when ffmpeg probing fails on Railway: downloaded CapCut
    bytes that are really MP4 must never be thrown away."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except Exception:
        return (False, "", "")
    brand = head[8:12].decode("latin1", "replace") if len(head) >= 12 else ""
    ok = len(head) >= 12 and head[4:8] == b"ftyp" and brand != "qt  "
    return (ok, brand, head.hex())


def _parse_ffmpeg_stderr(err: str, out: dict) -> dict:
    """Parse `ffmpeg -hide_banner -i` stderr variants across builds
    (system vs imageio-ffmpeg static): stream lines may carry codec
    tags, language, color metadata between pix_fmt and dimensions,
    e.g. Stream #0:0[0x1](und): Video: h264 (High) (avc1 / 0x31637661),
    yuv420p(progressive), tv, bt709, 720x1280, 1000 kb/s, 30 fps."""
    m = re.search(r"Input #0, ([^,]+(?:,[^,]+)*), from", err or "")
    if m:
        out["format"] = m.group(1)
    m = re.search(r"Duration: (\d+):(\d+):([\d.]+)", err or "")
    if m:
        out["duration"] = (int(m.group(1)) * 3600 + int(m.group(2)) * 60
                           + float(m.group(3)))
    for line in (err or "").splitlines():
        if "Video:" in line and not out["vcodec"]:
            vm = re.search(r"Video:\s*([A-Za-z0-9_]+)", line)
            if vm:
                out["vcodec"] = vm.group(1).lower()
                rest = line[vm.end():]
                # pix_fmt = first bare token after codec parentheticals
                pm = re.search(r",\s*([a-z][a-z0-9_]*)(?:\([^)]*\))?\s*,",
                               rest)
                if pm:
                    out["pix_fmt"] = pm.group(1)
                dm = re.search(r"\b(\d{2,5})x(\d{2,5})\b", rest)
                if dm:
                    out["width"] = int(dm.group(1))
                    out["height"] = int(dm.group(2))
        elif "Audio:" in line and not out["acodec"]:
            am = re.search(r"Audio:\s*([A-Za-z0-9_]+)", line)
            if am:
                out["acodec"] = am.group(1).lower()
    return out


def _probe_streams(path: Path) -> dict:
    """Container/codecs via ffprobe if present, else parse ffmpeg -i
    (Railway image bundles ffmpeg only, no ffprobe)."""
    import subprocess
    import media_tools
    out = {"format": "", "vcodec": None, "acodec": None, "pix_fmt": "",
           "duration": None, "width": None, "height": None}
    probe = media_tools.ffprobe_path()
    if probe:
        try:
            r = subprocess.run(
                [probe, "-v", "error", "-show_entries",
                 "stream=codec_type,codec_name,pix_fmt,width,height",
                 "-show_entries", "format=format_name,duration",
                 "-of", "json", str(path)],
                capture_output=True, text=True, timeout=30)
            data = _json.loads(r.stdout or "{}")
            fmt = data.get("format") or {}
            out["format"] = fmt.get("format_name") or ""
            if fmt.get("duration"):
                out["duration"] = float(fmt["duration"])
            for s in data.get("streams") or []:
                if s.get("codec_type") == "video" and not out["vcodec"]:
                    out.update(vcodec=s.get("codec_name"),
                               pix_fmt=s.get("pix_fmt") or "",
                               width=s.get("width"), height=s.get("height"))
                elif s.get("codec_type") == "audio" and not out["acodec"]:
                    out["acodec"] = s.get("codec_name")
            if out["vcodec"] or out["acodec"]:
                return out
        except Exception:
            pass
    ffmpeg = media_tools.ffmpeg_path()
    if not ffmpeg:
        return out
    try:
        err = subprocess.run([ffmpeg, "-hide_banner", "-i", str(path)],
                             capture_output=True, text=True,
                             timeout=30).stderr
    except Exception as e:
        print(f"[probe] ffmpeg -i failed {type(e).__name__}: {e}",
              flush=True)
        return out
    return _parse_ffmpeg_stderr(err, out)


def _run_ffmpeg(cmd: list, state: dict, duration=None,
                stage: str = "Converting to MP4") -> bool:
    """ffmpeg with progress % (time= vs duration) + cancel support."""
    import subprocess
    state.update(stage=stage, pct=None)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True)
    except Exception:
        return False
    deadline = time.time() + max(600, int((duration or 60) * 20))
    tail = ""
    try:
        while True:
            line = proc.stderr.readline()
            if not line:
                break
            tail = (tail + line)[-2000:]
            if state.get("cancelled"):
                proc.kill()
                raise DownloadCancelled()
            if time.time() > deadline:
                proc.kill()
                return False
            m = re.search(r"time=(\d+):(\d+):([\d.]+)", line)
            if m and duration:
                done = (int(m.group(1)) * 3600 + int(m.group(2)) * 60
                        + float(m.group(3)))
                state.update(pct=min(99.0, done / duration * 100))
    finally:
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
    state["_ffmpeg_tail"] = tail[-500:]
    return proc.returncode == 0


def _deliver_as_mp4(path: Path, final: Path) -> Path:
    if final == path:
        return path
    final.unlink(missing_ok=True)
    path.replace(final)
    return final


def _ensure_mp4(path: Path, out_dir: Path, title: str, state: dict) -> Path:
    """Guarantee a real H.264+AAC MP4 (faststart) named <title>.mp4.
    Already-good files are remuxed (copy); HEVC/VP9/AV1/webm/mov/mkv
    or odd pixel formats are transcoded. Returns the MP4 path, or the
    original path when it is not a video at all.

    NEVER fail after bytes are downloaded when the file is actually
    an MP4 container (ftyp magic): probe misses and remux/transcode
    failures on Railway deliver the source renamed <title>.mp4."""
    import media_tools
    safe = re.sub(r'[\\/:*?"<>|]+', " ", title or path.stem)
    safe = re.sub(r"\s+", " ", safe).strip(" .-")[:100].strip(" .-")
    final = out_dir / f"{safe or 'video'}.mp4"
    is_mp4, brand, head_hex = _mp4_magic(path)
    info = _probe_streams(path)
    if not info["vcodec"]:
        if is_mp4:
            print(f"[ensure_mp4] probe saw no vcodec but ftyp brand="
                  f"{brand!r} head={head_hex} probe={info} "
                  f"ffmpeg={media_tools.ffmpeg_path()!r} "
                  f"exists={bool(media_tools.ffmpeg_path() and Path(media_tools.ffmpeg_path()).exists())}; "
                  "delivering source as .mp4", flush=True)
            return _deliver_as_mp4(path, final)
        return path
    if (final == path and info["vcodec"] == "h264"
            and info["pix_fmt"] in ("yuv420p", "yuvj420p", "")
            and info["acodec"] in ("aac", "mp3", None)):
        return path
    ffmpeg = media_tools.ffmpeg_path()
    if not ffmpeg:
        # No converter: at least name an MP4-container file .mp4.
        if is_mp4 or "mp4" in info["format"]:
            return _deliver_as_mp4(path, final)
        return path
    tmp = out_dir / "_ensure_mp4_tmp.mp4"
    tmp.unlink(missing_ok=True)
    good_video = (info["vcodec"] == "h264"
                  and info["pix_fmt"] in ("yuv420p", "yuvj420p", ""))
    good_audio = info["acodec"] in ("aac", "mp3", None)
    attempts = []
    if good_video and good_audio:
        attempts.append(["-map", "0:v:0", "-map", "0:a:0?",
                         "-c", "copy"])
    elif good_video:
        attempts.append(["-map", "0:v:0", "-map", "0:a:0?",
                         "-c:v", "copy", "-c:a", "aac", "-b:a", "160k"])
    attempts.append(["-map", "0:v:0", "-map", "0:a:0?",
                     "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2",
                     "-c:v", "libx264", "-preset", "veryfast",
                     "-crf", "20", "-pix_fmt", "yuv420p",
                     "-c:a", "aac", "-b:a", "160k"])
    for args in attempts:
        cmd = [ffmpeg, "-y", "-fflags", "+genpts", "-i", str(path),
               *args, "-movflags", "+faststart", str(tmp)]
        if (_run_ffmpeg(cmd, state, info["duration"])
                and tmp.exists() and tmp.stat().st_size > 1000):
            check = _probe_streams(tmp)
            tmp_mp4, tmp_brand, _ = _mp4_magic(tmp)
            # Accept verified H.264, or an MP4-container output whose
            # probe came back empty (broken probe must not discard a
            # successful remux). Reject only a positively-wrong codec.
            if tmp_mp4 and (check["vcodec"] in ("h264", None)
                            and check["acodec"] in ("aac", "mp3", None)):
                if not check["vcodec"]:
                    print(f"[ensure_mp4] remux ok, probe empty, ftyp "
                          f"brand={tmp_brand!r}; delivering", flush=True)
                if final.exists() and final != path:
                    final.unlink()
                tmp.replace(final)
                if path != final:
                    path.unlink(missing_ok=True)
                return final
            print(f"[ensure_mp4] attempt output rejected "
                  f"check={check} ftyp={tmp_mp4}", flush=True)
        tmp.unlink(missing_ok=True)
        if state.get("cancelled"):
            raise DownloadCancelled()
    if is_mp4:
        print(f"[ensure_mp4] conversion failed but source is MP4 "
              f"brand={brand!r} head={head_hex} probe={info} "
              f"ffmpeg_tail={state.get('_ffmpeg_tail', '')[-300:]!r}; "
              "delivering source as .mp4", flush=True)
        return _deliver_as_mp4(path, final)
    raise DownloadError("Couldn't convert that video to MP4 — try again 🎬")


def _capcut_stream_download(stream: str, dest: Path, state: dict,
                            referer: str = "") -> Path:
    """Chunked stream fetch with progress, resume-on-drop, size cap.
    Stale signed URL (401/403/404/410) raises _CapcutStreamStale so
    the caller re-probes once instead of retrying a dead URL."""
    downloader.validate_public_url(stream)
    if not _capcut_host_ok(stream, _CAPCUT_STREAM_HOSTS):
        raise DownloadError(_CAPCUT_FAIL)
    cap = MAX_FILE_MB * 1024 * 1024
    headers = dict(_MUSIC_UA)
    headers.update({
        "Referer": referer if _capcut_host_ok(referer or "",
                                              _CAPCUT_PAGE_HOSTS)
        else "https://www.capcut.com/",
        "Accept": "video/mp4,video/*;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "identity",
        "Sec-Fetch-Dest": "video", "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Site": "cross-site",
    })
    state.update(stage="Downloading", pct=None, downloaded=0, total=0,
                 speed=0, eta=None)
    last_err = None
    for _attempt in range(3):
        done = dest.stat().st_size if dest.exists() else 0
        req_headers = dict(headers)
        if done:
            req_headers["Range"] = f"bytes={done}-"
        req = urllib.request.Request(stream, headers=req_headers)
        handler = _CapcutRedirect()
        handler.hosts = _CAPCUT_STREAM_HOSTS
        opener = urllib.request.build_opener(handler)
        try:
            with opener.open(req, timeout=30) as r:
                if done and r.status != 206:
                    done = 0  # server ignored Range; start over
                total = 0
                crange = r.headers.get("Content-Range") or ""
                m = re.search(r"/(\d+)\s*$", crange)
                if m:
                    total = int(m.group(1))
                elif r.headers.get("Content-Length"):
                    total = done + int(r.headers["Content-Length"])
                if total > cap:
                    raise DownloadError(
                        f"File is over {MAX_FILE_MB} MB — pick a lower "
                        "quality.")
                started, start_done = time.time(), done
                with open(dest, "ab" if done else "wb") as fh:
                    while True:
                        if state.get("cancelled"):
                            raise DownloadCancelled()
                        chunk = r.read(256 * 1024)
                        if not chunk:
                            break
                        fh.write(chunk)
                        done += len(chunk)
                        if done > cap:
                            raise DownloadError(
                                f"File is over {MAX_FILE_MB} MB — pick a "
                                "lower quality.")
                        elapsed = max(0.1, time.time() - started)
                        speed = (done - start_done) / elapsed
                        state.update(
                            stage="Downloading", downloaded=done,
                            total=total, speed=speed,
                            pct=(done / total * 100) if total else None,
                            eta=((total - done) / speed
                                 if total and speed else None))
            if total and done < total:
                last_err = DownloadError("incomplete")
                continue  # resume with Range
            if done > 1000:
                return dest
            last_err = DownloadError("empty")
        except (DownloadCancelled, DownloadError):
            raise
        except urllib.error.HTTPError as e:
            print(f"[capcut] stream HTTP {e.code} "
                  f"host={_host_of(stream)} done={done}", flush=True)
            if e.code in (401, 403, 404, 410):
                raise _CapcutStreamStale(_CAPCUT_FAIL)
            if e.code == 416 and done:
                # Range past end: already complete, or restart clean.
                crange = (e.headers.get("Content-Range") or "") \
                    if e.headers else ""
                m = re.search(r"\*/(\d+)", crange)
                if m and done >= int(m.group(1)) > 1000:
                    return dest
                dest.unlink(missing_ok=True)
                last_err = e
                continue
            last_err = e  # 429/5xx: retry with resume
            if state.get("cancelled"):
                raise DownloadCancelled()
            time.sleep(1.5)
        except Exception as e:  # network drop: resume, then give up
            last_err = e
            if state.get("cancelled"):
                raise DownloadCancelled()
    raise DownloadError(
        "Couldn't download that CapCut video — try again in a minute 🎬")


def capcut_download(url: str, quality: str, out_dir: Path,
                    state: dict) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    state.update(stage="Reading CapCut template", pct=None)
    # Cached probe first: re-fetching the page seconds after a good
    # probe is what CapCut blocks live. Fresh probe only if the
    # cached stream itself is rejected / download fails.
    info = capcut_probe(url)
    if state.get("cancelled"):
        raise DownloadCancelled()
    raw = out_dir / "_capcut_source.bin"
    try:
        _capcut_stream_download(info["stream"], raw, state,
                                referer=info.get("page_url", ""))
    except DownloadError as e:
        if state.get("cancelled"):
            raise DownloadCancelled()
        print(f"[capcut] stream failed cached={bool(info.get('_cached'))} "
              f"stale={isinstance(e, _CapcutStreamStale)} "
              f"err={type(e).__name__}: {e}; fresh probe retry",
              flush=True)
        try:
            info = capcut_probe(url, fresh=True)
        except DownloadError as pe:
            # Stream already failed once; a blocked re-probe is a
            # download failure, not "template unreadable" confusion.
            print(f"[capcut] fresh probe failed "
                  f"{type(pe).__name__}: {pe}", flush=True)
            raise DownloadError(
                "Couldn't download that CapCut video — try again "
                "in a minute 🎬")
        raw.unlink(missing_ok=True)
        _capcut_stream_download(info["stream"], raw, state,
                                referer=info.get("page_url", ""))
    # Bytes are complete from here: NEVER surface the template-read
    # error again. Conversion/probe problems fall back to delivering
    # the downloaded MP4 container as-is.
    print(f"[capcut] stream complete bytes="
          f"{raw.stat().st_size if raw.exists() else 0} "
          f"magic={_mp4_magic(raw)}", flush=True)
    if quality == "audio":
        import media_tools
        streams = _probe_streams(raw)
        if not streams["acodec"] and not _mp4_magic(raw)[0]:
            raw.unlink(missing_ok=True)
            raise DownloadError("That CapCut template has no audio 🎬")
        # Probe-empty but MP4 container: still try ffmpeg extraction;
        # only a real conversion failure errors (below).
        safe = re.sub(r'[\\/:*?"<>|]+', " ", info["title"])
        safe = re.sub(r"\s+", " ", safe).strip(" .-")[:100].strip(" .-")
        final = out_dir / f"{safe or 'CapCut template'}.mp3"
        tmp = out_dir / "_capcut_audio_tmp.mp3"
        cmd = [media_tools.require_ffmpeg(), "-y", "-i", str(raw),
               "-vn", "-codec:a", "libmp3lame", "-b:a", "320k", str(tmp)]
        ok = _run_ffmpeg(cmd, state, streams["duration"],
                         stage="Converting to MP3")
        raw.unlink(missing_ok=True)
        if not ok or not tmp.exists() or tmp.stat().st_size <= 1000:
            tmp.unlink(missing_ok=True)
            raise DownloadError("Couldn't make MP3 from that template 🎬")
        tmp.replace(final)
        state.update(stage="Done", pct=100)
        return final
    try:
        path = _ensure_mp4(raw, out_dir, info["title"], state)
    except DownloadCancelled:
        raise
    except Exception as e:
        print(f"[capcut] ensure_mp4 failed after download "
              f"{type(e).__name__}: {e} magic={_mp4_magic(raw)}",
              flush=True)
        if raw.exists() and raw.stat().st_size > 1000 \
                and _mp4_magic(raw)[0]:
            safe = re.sub(r'[\\/:*?"<>|]+', " ", info["title"])
            safe = re.sub(r"\s+", " ", safe).strip(" .-")[:100]
            path = _deliver_as_mp4(
                raw, out_dir / f"{safe or 'CapCut template'}.mp4")
        else:
            raise DownloadError(
                "Couldn't convert that CapCut video to MP4 — "
                "try again 🎬")
    if path == raw:
        # Only reachable when bytes are NOT an MP4 container and no
        # video stream was probed: genuinely not a template video.
        print(f"[capcut] downloaded bytes not MP4/video "
              f"magic={_mp4_magic(raw)}", flush=True)
        raw.unlink(missing_ok=True)
        raise DownloadError(
            "That CapCut link didn't give a video file — paste a "
            "public CapCut template link 🎬")
    state.update(stage="Done", pct=100)
    return path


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
                                "Batman Google account, or set sharing to "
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
                            "Batman Google account, or set sharing to "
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
                            "Batman Google account, or set sharing to "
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
    blocked = miniapp_gate(request, data)
    if blocked is not None:
        return blocked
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
    if is_music_url(url):
        try:
            downloader.validate_public_url(url)
            minfo = await asyncio.wait_for(
                asyncio.to_thread(music_probe, url), timeout=60)
        except DownloadError as e:
            return web.json_response({"error": str(e)}, status=400)
        except asyncio.TimeoutError:
            return web.json_response({"error": "That link took too long to read. Try again."}, status=504)
        mdur = minfo.get("duration")
        if mdur and mdur > MAX_DURATION_SEC:
            return web.json_response(
                {"error": f"Too long — max {MAX_DURATION_SEC // 60} minutes."}, status=400)
        minfo["_url"] = url
        return web.json_response({
            "url": url, "platform": minfo["platform"],
            "title": minfo["title"], "uploader": minfo["uploader"],
            "duration": mdur, "thumbnail": minfo.get("thumbnail"),
            "options": _music_options(minfo)})
    if is_capcut_url(url):
        try:
            downloader.validate_public_url(url)
            cinfo = await asyncio.wait_for(
                asyncio.to_thread(capcut_probe, url), timeout=60)
        except DownloadError as e:
            return web.json_response({"error": str(e)}, status=400)
        except asyncio.TimeoutError:
            return web.json_response({"error": "That link took too long to read. Try again."}, status=504)
        return web.json_response({
            "url": url, "platform": "CapCut",
            "title": cinfo["title"], "uploader": cinfo["uploader"],
            "duration": cinfo["duration"],
            "thumbnail": cinfo.get("thumbnail"),
            "options": _capcut_options(cinfo)})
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
                if is_music_url(url) and quality in ("mmp3", "mart", "mzip"):
                    path = await asyncio.to_thread(music_download, url, quality, out_dir, state)
                elif is_capcut_url(url):
                    path = await asyncio.to_thread(capcut_download, url, quality, out_dir, state)
                elif parse_google(url):
                    path = await asyncio.to_thread(google_download, url, quality, out_dir, state)
                else:
                    path = await asyncio.to_thread(downloader.download, url, quality, out_dir, state)
                    if quality != "audio" and path.suffix.lower() not in (
                            ".mp3", ".jpg", ".jpeg",
                            ".png", ".webp", ".gif", ".zip"):
                        # .webm/.mov/.unknown_video, or HEVC inside .mp4:
                        # save as real H.264 MP4 (no-op when already good)
                        path = await asyncio.to_thread(
                            _ensure_mp4, path, out_dir, path.stem, state)
            except DownloadError:
                if is_music_url(url) or is_capcut_url(url) or not downloader.gallery_candidate(url):
                    raise
                files = await asyncio.to_thread(downloader.gallery_download, url, out_dir, state)
                path = files[0]
                if len(files) > 1:
                    import zipfile
                    zpath = out_dir / "batman-media.zip"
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
    blocked = miniapp_gate(request, data)
    if blocked is not None:
        return blocked
    url = downloader.extract_url((data.get("url") or "").strip())
    quality = data.get("quality") or "best"
    if quality not in ("mmp3", "mart", "mzip", "best", "2160p", "1440p", "1080p", "720p", "480p", "360p", "audio",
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


def _safe_download_name(requested: str | None, original: str) -> str:
    """User-edited save name (?name=): basename only, original extension
    always kept, no path traversal / header injection. Falls back to the
    original filename when the edit is empty or all-unsafe."""
    orig = Path(str(original or "download")).name
    stem, dot, ext = orig.rpartition(".")
    if not dot or not ext.isalnum() or len(ext) > 10:
        stem, ext = orig, ""
    base = str(requested or "").replace("\\", "/").split("/")[-1]
    if ext and base.lower().endswith("." + ext.lower()):
        base = base[: -(len(ext) + 1)]
    base = re.sub(r'[\x00-\x1f\x7f/\\:*?"<>|]', "", base)
    base = re.sub(r"\s+", " ", base).strip(" .")[:120].strip(" .")
    if not base:
        base = re.sub(r'[\x00-\x1f\x7f/\\:*?"<>|]', "", stem).strip(" .") or "download"
    if base.upper() in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(COM|LPT)[1-9]", base.upper()):
        base = "_" + base
    return base + ("." + ext if ext else "")


async def api_file(request: web.Request) -> web.StreamResponse:
    job = JOBS.get(request.match_info["job"])
    if not job or job["status"] != "done" or not Path(job["file"]).exists():
        return web.json_response({"error": "File not ready or expired."}, status=404)
    name = _safe_download_name(request.query.get("name"), job["filename"])
    ascii_name = name.encode("ascii", "ignore").decode().replace('"', "") or "download"
    return web.FileResponse(job["file"], headers={
        "Content-Disposition": (
            f'attachment; filename="{ascii_name}"; '
            f"filename*=UTF-8''{urllib.parse.quote(name)}")})


async def cleanup_loop() -> None:
    while True:
        await asyncio.sleep(300)
        now = time.time()
        for job_id, job in list(JOBS.items()):
            if job.get("finished") and now - job["finished"] > FILE_TTL_SEC:
                shutil.rmtree(DOWNLOADS / job_id, ignore_errors=True)
                JOBS.pop(job_id, None)


FEEDBACK_LAST: dict[str, float] = {}
FEEDBACK_QUEUE: list[dict] = []
_FEEDBACK_SECRET_HASH = "b9c25c52b0da895997b83fbe89320f42ba5b997ce5133c39fd8d2a8153f8ac8b"

async def api_feedback(request: web.Request) -> web.Response:
    """Website feedback -> Batman Feedback group via the bot.
    Needs BOT_TOKEN + FEEDBACK_CHAT_ID secrets in Railway env."""
    ip = request.remote or "?"
    now = time.time()
    if now - FEEDBACK_LAST.get(ip, 0) < 300:
        wait = int(300 - (now - FEEDBACK_LAST[ip]))
        return web.json_response({"error": f"One feedback every 5 minutes — try again in {wait // 60}:{wait % 60:02d}.", "retry_after": wait}, status=429)
    try:
        data = await request.json()
    except Exception:
        data = {}
    name = str(data.get("name", "")).strip()[:80]
    msg = str(data.get("message", "")).strip()[:2000]
    if len(msg) < 3:
        return web.json_response({"error": "Write a little more first."}, status=400)
    FEEDBACK_QUEUE.append({"id": secrets.token_hex(8), "name": name, "message": msg, "time": now})
    del FEEDBACK_QUEUE[:-100]
    FEEDBACK_LAST[ip] = now
    return web.json_response({"ok": True})



def _feedback_authorized(request: web.Request) -> bool:
    import hashlib as _hl
    given = request.headers.get("X-Feedback-Secret", "")
    return bool(given) and _hl.sha256(given.encode()).hexdigest() == _FEEDBACK_SECRET_HASH

async def api_feedback_queue(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.json_response({"items": FEEDBACK_QUEUE})

async def api_feedback_ack(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        ids = set((await request.json()).get("ids", []))
    except Exception:
        ids = set()
    FEEDBACK_QUEUE[:] = [i for i in FEEDBACK_QUEUE if i["id"] not in ids]
    return web.json_response({"ok": True, "left": len(FEEDBACK_QUEUE)})

SUPPORT_REQS: dict[str, dict] = {}
SUPPORT_LAST: dict[str, list] = {}

async def api_support_invoice(request: web.Request) -> web.Response:
    """Custom Stars amount -> invoice link created by the bot-server relay
    (bot token stays off Railway, same pattern as website feedback)."""
    ip = request.remote or "?"
    now = time.time()
    hits = [t for t in SUPPORT_LAST.get(ip, []) if now - t < 60]
    if len(hits) >= 10:
        return web.json_response({"error": "Too many requests — wait a minute."}, status=429)
    hits.append(now)
    SUPPORT_LAST[ip] = hits
    try:
        amount = int((await request.json()).get("amount", 0))
    except Exception:
        amount = 0
    if not 1 <= amount <= 100000:
        return web.json_response({"error": "Enter a Stars amount between 1 and 100,000."}, status=400)
    rid = secrets.token_hex(8)
    SUPPORT_REQS[rid] = {"id": rid, "amount": amount, "link": "", "time": now}
    for _ in range(100):  # wait up to ~20s for the relay
        await asyncio.sleep(0.2)
        link = SUPPORT_REQS.get(rid, {}).get("link", "")
        if link:
            SUPPORT_REQS.pop(rid, None)
            return web.json_response({"ok": True, "link": link, "amount": amount})
    SUPPORT_REQS.pop(rid, None)
    return web.json_response({"error": "Support is busy — try again in a moment."}, status=503)


async def api_support_queue(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    now = time.time()
    items = [r for r in SUPPORT_REQS.values() if not r["link"] and now - r["time"] < 60]
    return web.json_response({"items": items})


async def api_support_ack(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        data = await request.json()
    except Exception:
        data = {}
    rid = str(data.get("id", ""))
    link = str(data.get("link", ""))
    if rid in SUPPORT_REQS and link.startswith("https://t.me/$"):
        SUPPORT_REQS[rid]["link"] = link
    return web.json_response({"ok": True})


GAME_REQS: dict[str, dict] = {}
GAME_LAST: dict[str, list] = {}

async def api_game_submit(request: web.Request) -> web.Response:
    """Game score submit from the game page. Queued for the bot,
    which validates the one-time token and answers with the
    leaderboard result (bot token stays off Railway)."""
    ip = request.remote or "?"
    now = time.time()
    hits = [t for t in GAME_LAST.get(ip, []) if now - t < 60]
    if len(hits) >= 30:
        return web.json_response({"error": "Too many submits — wait a minute."}, status=429)
    hits.append(now)
    GAME_LAST[ip] = hits
    try:
        data = await request.json()
    except Exception:
        data = {}
    nonce = str(data.get("nonce", "")).strip()[:64]
    try:
        score = int(data.get("score", 0))
    except Exception:
        score = 0
    if not nonce:
        return web.json_response({"error": "Play from the bot so your score counts."}, status=400)
    rid = secrets.token_hex(8)
    GAME_REQS[rid] = {"id": rid, "nonce": nonce, "score": score,
                      "result": None, "time": now}
    for _ in range(125):  # wait up to ~25s for the bot
        await asyncio.sleep(0.2)
        result = GAME_REQS.get(rid, {}).get("result")
        if result:
            GAME_REQS.pop(rid, None)
            return web.json_response({"ok": True, **result})
    GAME_REQS.pop(rid, None)
    return web.json_response({"error": "Bot is busy — tap Submit again."}, status=503)


async def api_game_queue(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    now = time.time()
    items = [r for r in GAME_REQS.values()
             if not r["result"] and now - r["time"] < 60]
    return web.json_response({"items": items})


async def api_game_ack(request: web.Request) -> web.Response:
    if not _feedback_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        data = await request.json()
    except Exception:
        data = {}
    rid = str(data.get("id", ""))
    result = data.get("result")
    if rid in GAME_REQS and isinstance(result, dict):
        GAME_REQS[rid]["result"] = result
    return web.json_response({"ok": True})


async def on_startup(app: web.Application) -> None:
    asyncio.create_task(cleanup_loop())


# Embedded ad page (2026-12-27): /ad must work even if static/ad.html
# is missing from a deploy. Keep in sync with static/ad.html.
AD_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>📱 Watch Ad — Batman</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<!-- AD NETWORKS (ish 2026-12-27): OnClicka primary
     (Spot 6157602, TMA Rewarded, ready instantly),
     AdsGram fallback (block 68390, in moderation).
     Monetag fix ho to transfer = swap showOnClickaAd().
     Used by bot web_app sheet + website overlay iframe. -->
<script src="https://js.onclckmn.com/static/onclicka.js" data-admpid="6157602"></script>
<script src="https://sad.adsgram.ai/js/sad.min.js"></script>
<style>
/* 📱 Telegraph Instant-View style (ish 2026-12-27 21:33):
   clean article page inside the chat sheet — no Mini App
   UI/home/nav/branding. (Real Telegraph IV cannot run
   ad JS; this web_app sheet is the closest Telegram
   allows.) */
*{box-sizing:border-box;margin:0}
body{background:#0e0e0e;color:#f4efe6;
 font:17px/1.65 Georgia,'Times New Roman',serif;
 min-height:100dvh;padding:28px 22px 110px}
.card{max-width:640px;margin:0 auto;text-align:left}
.kicker{font:600 13px/1.4 system-ui,sans-serif;letter-spacing:.08em;
 text-transform:uppercase;color:#c9a86a;margin-bottom:14px}
h2{font-size:30px;line-height:1.25;margin-bottom:14px;font-weight:700}
p{color:#b8b0a0;margin-bottom:18px}
.rule{border:0;border-top:1px solid #2a2a2a;margin:22px 0}
button{position:fixed;left:22px;right:22px;bottom:calc(18px + env(safe-area-inset-bottom));
 max-width:596px;margin:0 auto;padding:16px;border:0;border-radius:12px;
 font:700 17px system-ui,sans-serif;background:#e9d6ae;color:#000;cursor:pointer;
 z-index:9999}
button:disabled{opacity:.55}
a#rewarded-ad-btn{position:fixed;left:22px;right:22px;bottom:calc(18px + env(safe-area-inset-bottom));max-width:596px;margin:0 auto;padding:16px;border-radius:12px;font:700 17px system-ui,sans-serif;background:#e9d6ae;color:#000;text-align:center;text-decoration:none;z-index:9999}
#adDebug{display:none;font:11px system-ui,sans-serif;opacity:.65;
 margin-top:14px;word-break:break-word}
</style></head><body>
<article class="card">
  <div class="kicker">📱 iBatman</div>
  <h2 id="adTitle">📱 1-Day Pass</h2>
  <p id="adMsg">Watch one short ad — 1 day all downloaders unlocked 📱</p>
  <hr class="rule">
  <p id="adDebug"></p>
</article>
<button id="rewarded-ad-btn">📱 Watch Ad</button>
<script>
const tg = window.Telegram && Telegram.WebApp;
if (tg){ tg.ready(); tg.expand();
  try{ tg.setHeaderColor("#000000"); tg.setBackgroundColor("#000000");
       tg.disableVerticalSwipes && tg.disableVerticalSwipes(); }catch(e){} }
const $ = id => document.getElementById(id);
const Q = new URLSearchParams(location.search);
const PASS = Q.get("pass") || "";
/* surface: bot (web_app sheet in bot chat) | website
   (overlay iframe on the site) | miniapp. Ad opens on the
   SAME surface the user is on — never redirects away. */
const SURFACE = Q.get("surface") || (tg && tg.initData ? "bot" : "website");
const ADTEST = Q.get("adtest") || "";
const TG_UID = (tg && tg.initDataUnsafe && tg.initDataUnsafe.user
  && tg.initDataUnsafe.user.id) || null;
let adBusy = false, adController = null, adNoFill = false;

async function adpassApi(path){
  const r = await fetch(path,{method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({pass:PASS,tg_user_id:TG_UID})});
  return r.json();
}
function adDebug(text){
  if(!ADTEST) return;               /* owner-only exact status */
  const d = $("adDebug"); d.style.display = "block";
  d.textContent = "🔧 " + text;
}
function adErrorText(e){
  /* Clean user message only — never raw network error.
     OnClicka primary; AdsGram block 68390 in moderation
     = "Block is not active" until AdsGram activates it. */
  const desc = String((e && (e.description || e.message)) || e || "");
  adDebug("Ad status: " + (desc || "unknown error")
    + " · OnClicka Spot 6157602 · AdsGram block 68390 · surface " + SURFACE);
  if(/skip|close/i.test(desc) && !/OnClicka:/.test(desc))
    return "Ad was skipped — watch it fully to activate your 1-day pass 👇";
  if(adNoFill || /no banner|not found|no ad|no fill|OnClicka:/i.test(desc))
    return "No ad available right now — tap Watch Ad to try again 👇";
  if(/not active|moderation|not approved|inactive/i.test(desc))
    return "📱 Ad is being activated — please try again in a little while 👇";
  if(/not loaded|adsgram|onclicka|network|fetch/i.test(desc))
    return "Ad could not load — check connection, tap Watch Ad again 👇";
  return "Ad did not finish — tap Watch Ad to activate your 1-day pass 👇";
}

/* 🦇 Back to Bot (ish 2026-12-27 21:30 "button kam nhi
   krta"): close the web_app sheet; if close() is a no-op
   (browser / direct link), fall back to the bot link.
   Native MainButton too, so a tap always lands. */
function backToBot(){
  adDebug("Back to Bot tapped");
  try{ tg && tg.HapticFeedback.impactOccurred("light"); }catch(e){}
  let closed = false;
  try{ if(tg && tg.close){ tg.close(); closed = true; } }catch(e){}
  setTimeout(() => {
    if(document.visibilityState === "visible"){
      try{ if(tg && tg.openTelegramLink){
        tg.openTelegramLink("https://t.me/idoctorhub_bot");
        return; } }catch(e){}
      location.href = "https://t.me/idoctorhub_bot";
    }
  }, closed ? 600 : 50);
}
function bindBackToBot(b){
  /* ish 2026-12-27 21:43: plain anchor href so Back to
     Bot works even if JS/tg.close fails. JS close is a
     bonus attempt, never the only path. */
  b.disabled = false;
  b.style.pointerEvents = "auto";
  b.style.zIndex = "9999";
  if(b.tagName !== "A"){
    const a = document.createElement("a");
    a.href = "https://t.me/idoctorhub_bot";
    a.id = b.id; a.className = b.className;
    a.textContent = b.textContent;
    a.style.cssText = b.style.cssText;
    a.style.display = "block"; a.style.textAlign = "center";
    a.style.textDecoration = "none";
    b.replaceWith(a); b = a;
  }else{
    b.href = "https://t.me/idoctorhub_bot";
  }
  b.onclick = function(ev){
    try{ if(tg && tg.close){ ev.preventDefault();
      tg.close();
      setTimeout(()=>{ if(document.visibilityState==="visible")
        location.href="https://t.me/idoctorhub_bot"; },600);
      return false; } }catch(e){}
    /* no tg: anchor href navigates normally */
  };
  try{
    if(tg && tg.MainButton){
      tg.MainButton.setText("🦇 Back to Bot");
      try{ tg.MainButton.offClick(backToBot); }catch(e){}
      tg.MainButton.onClick(backToBot);
      tg.MainButton.show();
    }
  }catch(e){}
}
function doneCard(title, msg, btnText, onBtn){
  $("adTitle").textContent = title;
  $("adMsg").textContent = msg;
  const b = $("rewarded-ad-btn");
  b.disabled = false; b.textContent = btnText;
  if(onBtn === backToBot) bindBackToBot(b);
  else b.onclick = onBtn;
}
function finish(){
  /* reward done: return to the SAME surface */
  try{ localStorage.setItem("batman-adpass-exp",
    String(Date.now() + 24*3600*1000)); }catch(e){}
  try{ tg && tg.HapticFeedback.notificationOccurred("success"); }catch(e){}
  if(SURFACE === "website"){
    if(window.parent !== window){
      parent.postMessage("batman-ad-done", location.origin);
      doneCard("✅ Pass Active",
        "1-day pass active 📱 Continue on the website 👇",
        "🦇 Continue", () =>
          parent.postMessage("batman-ad-done", location.origin));
    }else{
      doneCard("✅ Pass Active",
        "1-day pass active 📱 Continue on the website 👇",
        "🦇 Continue", () => location.href = "/");
    }
  }else if(SURFACE === "miniapp"){
    doneCard("✅ Pass Active",
      "1-day pass active 📱 Continue in the Mini App 👇",
      "📱 Continue", () =>
        location.href = "/app" + (PASS ? "?pass=" + PASS : ""));
  }else{                              /* bot sheet */
    doneCard("✅ Pass Active",
      "1-day pass active 📱 Go back to the iBatman bot 👇",
      "🦇 Back to Bot", backToBot);
  }
}
/* === ad networks (ish 2026-12-27): OnClicka primary
   (Spot 6157602, TMA Rewarded, no moderation), AdsGram
   fallback (block 68390, still in moderation). Monetag
   later = swap showOnClickaAd() only. === */
let ocShow = null, ocInit = null;
async function initOnClicka(){
  if(typeof window.show_6157602 === "function")
    return window.show_6157602;
  if(ocShow) return ocShow;
  for(let i=0; i<80 && typeof window.initCdTma !== "function"; i++)
    await new Promise(r=>setTimeout(r,100));
  if(typeof window.initCdTma !== "function")
    throw new Error("OnClicka script not loaded");
  if(!ocInit){
    ocInit = Promise.resolve(window.initCdTma({id:"6157602"}))
      .then(show=>{
        if(typeof show === "function") window.show_6157602 = show;
        return show;
      });
  }
  const show = await ocInit;
  ocShow = (typeof show === "function") ? show
    : (typeof window.show_6157602 === "function"
       ? window.show_6157602 : null);
  if(!ocShow) throw new Error("OnClicka show not ready");
  return ocShow;
}
async function showOnClickaAd(){
  const show = await initOnClicka();   /* show_6157602 */
  adDebug("OnClicka: showing Spot 6157602…");
  const res = await show();            /* resolve = rewarded */
  if(res === false || (res && res.done === false))
    throw new Error("OnClicka ad closed early");
  adDebug("OnClicka: reward OK · Spot 6157602");
}
async function showAdsGramAd(){
  for(let i=0; i<60 && !window.Adsgram; i++)
    await new Promise(r=>setTimeout(r,100));
  if(!window.Adsgram) throw new Error("Adsgram script not loaded");
  if(!adController){
    adController = window.Adsgram.init(
      {blockId:"68390", debug: ADTEST === "debug"});
    try{ adController.addEventListener("onBannerNotFound",
      ()=>{ adNoFill = true; }); }catch(e){}
  }
  const res = await adController.show();
  if(res && res.done === false) throw res;
  adDebug("AdsGram: reward OK · block 68390");
}
async function showNetworkAd(){
  try{ tg && tg.expand && tg.expand();
    tg && tg.requestFullscreen && tg.requestFullscreen(); }catch(e){}
  const _alert = window.alert;      /* no raw SDK popup */
  window.alert = m => adDebug("Ad SDK: " + String(m).slice(0,120));
  try{
    if(ADTEST === "debug"){ await showAdsGramAd(); return; }
    try{ await showOnClickaAd(); return; }
    catch(e1){
      const d1 = String((e1 && (e1.description || e1.message)) || e1);
      adDebug("OnClicka failed: " + d1
        + " · Spot 6157602 — trying AdsGram fallback…");
      try{ await showAdsGramAd(); }
      catch(e2){
        const d2 = String((e2 && (e2.description || e2.message)) || e2);
        throw new Error("OnClicka: " + d1 + " | AdsGram: " + d2);
      }
    }
  }finally{ window.alert = _alert;
    try{ tg && tg.exitFullscreen && tg.exitFullscreen(); }catch(e){} }
}
async function showAd(){
  if(adBusy) return;
  adBusy = true; adNoFill = false;
  $("rewarded-ad-btn").disabled = true;
  $("adMsg").textContent = "Loading ad…";
  try{
    await showNetworkAd();
    if(ADTEST === "debug"){         /* test ad: no pass */
      doneCard("✅ Test Ad OK",
        "Test ad worked 📱 Real ads use the same button.",
        "🦇 Back to Bot", backToBot);
      adBusy = false; return;
    }
    if(PASS || TG_UID){             /* bot/miniapp: server pass */
      const d = await adpassApi("/api/adpass/reward");
      if(!d.active) throw new Error("reward");
    }                               /* website: local 1-day pass */
    finish();
  }catch(e){
    const b = $("rewarded-ad-btn");
    b.disabled = false; b.textContent = "📱 Watch Ad";
    b.onclick = showAd;
    $("adMsg").textContent = adErrorText(e);
  }
  adBusy = false;
}
$("rewarded-ad-btn").onclick = showAd;
(async function start(){
  if(ADTEST){
    $("adTitle").textContent = ADTEST === "debug"
      ? "📱 Test Ad" : "📱 Preview Ad";
    $("adMsg").textContent = ADTEST === "debug"
      ? "Owner test mode — test ad 👇"
      : "Owner preview — you are exempt, this is the real ad users see 👇";
    showAd(); return;
  }
  if(PASS || TG_UID){
    let st = null;
    try{ st = await adpassApi("/api/adpass/status"); }catch(e){}
    if(st && st.active && !st.exempt){ finish(); return; }
    if(st && st.exempt && SURFACE !== "website"){
      doneCard("✅ Pass Active",
        "You are exempt 📱 Go back to the iBatman bot 👇",
        "🦇 Back to Bot", backToBot);
      return;
    }
  }else if(SURFACE === "website"){
    try{
      if(Number(localStorage.getItem("batman-adpass-exp")||0)
          > Date.now()){ finish(); return; }
    }catch(e){}
  }
  showAd();                         /* ad auto-shows, same surface */
})();
</script></body></html>
"""

def main() -> None:
    app = web.Application(client_max_size=1024 * 1024)
    app.on_startup.append(on_startup)
    import base64 as _b64
    _manifest = {"name": "Batman Downloader", "short_name": "Batman",
        "id": "/", "lang": "en", "dir": "ltr",
        "description": "Paste a link. Download anything.",
        "start_url": "/?app=1", "scope": "/", "display": "standalone",
        "display_override": ["standalone", "minimal-ui", "browser"],
        "orientation": "portrait-primary",
        "categories": ["utilities", "entertainment", "productivity"],
        "background_color": "#0A0A0B", "theme_color": "#0A0A0B",
        "prefer_related_applications": False,
        "launch_handler": {"client_mode": ["focus-existing", "auto"]},
         "icons": [{"src": "/static/batman-icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                  {"src": "/static/batman-icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                  {"src": "/static/batman-icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}],
        "shortcuts": [
            {"name": "Download", "short_name": "Download", "description": "Paste a link and download",
             "url": "/?app=1#download",
             "icons": [{"src": "/static/batman-icon-192.png", "sizes": "192x192", "type": "image/png"}]},
            {"name": "Platforms", "short_name": "Platforms", "description": "Every supported platform",
             "url": "/?app=1#platforms",
             "icons": [{"src": "/static/batman-icon-192.png", "sizes": "192x192", "type": "image/png"}]},
            {"name": "Feedback", "short_name": "Feedback", "description": "Send feedback",
             "url": "/?app=1#contact",
             "icons": [{"src": "/static/batman-icon-192.png", "sizes": "192x192", "type": "image/png"}]}],
        "share_target": {"action": "/?app=1", "method": "GET", "enctype": "application/x-www-form-urlencoded",
                         "params": {"title": "title", "text": "text", "url": "url"}}}
    _offline = ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1,viewport-fit=cover'>"
        "<title>Batman — Offline</title><style>"
        "body{margin:0;min-height:100dvh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;"
        "background:#0A0A0B;color:#F2EFE9;font-family:Inter,system-ui,sans-serif;text-align:center;padding:24px}"
        "img{width:84px;height:84px;border-radius:20px}"
        "b{font-family:Oswald,system-ui,sans-serif;letter-spacing:.22em;font-size:20px}"
        "p{color:#9a958c;margin:0;font-size:14px}"
        "button{background:#FF3B30;color:#fff;border:0;border-radius:999px;padding:13px 30px;font:inherit;font-weight:600;cursor:pointer}"
        "</style></head><body><img src='/static/batman-logo.png' alt=''>"
        "<b>BATMAN</b><p>You are offline. Check your connection and try again.</p>"
        "<button onclick='location.reload()'>Retry</button></body></html>")
    _sw = ("const C='batman-v2',SHELL=['/','/static/batman-logo.png','/static/batman-icon-192.png','/static/batman-icon-512.png','/static/batman-icon-maskable-512.png','/manifest.json'];"
           "const OFFLINE=" + repr(_offline) + ";"
           "const SKIP=p=>p.startsWith('/api/')||p==='/app'||p.startsWith('/app/')||p==='/sw.js'||p==='/static/game.html'||p==='/static/miniapp.html';"
           "self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>Promise.allSettled(SHELL.map(u=>c.add(u))))));"
           "self.addEventListener('message',e=>{if(e.data&&e.data.type==='SKIP_WAITING')self.skipWaiting()});"
           "self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))).then(()=>clients.claim())));"
           "self.addEventListener('fetch',e=>{const u=new URL(e.request.url);"
           "if(e.request.method!=='GET'||u.origin!==location.origin||SKIP(u.pathname)||e.request.headers.has('range'))return;"
           "if(e.request.mode==='navigate'){"
           "if(u.pathname!=='/')return;"
           "e.respondWith(fetch(e.request).then(r=>{"
           "if(r&&r.ok&&!r.redirected){const cp=r.clone();caches.open(C).then(c=>c.put('/',cp))}return r})"
           ".catch(()=>caches.match('/').then(m=>m||new Response(OFFLINE,{headers:{'Content-Type':'text/html'}}))));return;}"
           "e.respondWith(caches.match(e.request,{ignoreSearch:false}).then(m=>{const net=fetch(e.request).then(r=>{"
           "if(r&&r.ok&&r.type==='basic'&&!r.redirected){const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp))}return r}).catch(()=>m||new Response('',{status:504}));"
           "return m||net}))});")
    app.router.add_get("/manifest.json", lambda r: web.json_response(_manifest, content_type="application/manifest+json"))
    app.router.add_get("/sw.js", lambda r: web.Response(text=_sw, content_type="application/javascript", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/icon-192.jpg", lambda r: web.FileResponse(BASE / "static" / "batman-icon-192.png"))
    app.router.add_get("/icon-512.jpg", lambda r: web.FileResponse(BASE / "static" / "batman-icon-512.png"))
    app.router.add_get("/icon-maskable-512.jpg", lambda r: web.FileResponse(BASE / "static" / "batman-icon-maskable-512.png", headers={"Cache-Control": "public, max-age=604800"}))
    app.router.add_get("/favicon.ico", lambda r: web.FileResponse(BASE / "static" / "favicon.ico"))
    app.router.add_get("/health", lambda r: web.json_response({"ok": True, "service": "Batman Downloader"}))
    app.router.add_get("/app", miniapp_page)
    # Direct static path gets the same maintenance gate
    # during the disable window (route added before
    # add_static below, so it wins).
    app.router.add_get("/static/miniapp.html", miniapp_page)
    # Ad-only page (ish 2026-12-27 20:38): bot web_app sheet,
    # website overlay and Mini App all open THIS page, so the
    # ad plays on the surface the user is already on.
    app.router.add_get("/ad", lambda r: web.Response(text=AD_HTML, content_type="text/html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/", lambda r: web.Response(text=INDEX_HTML, content_type="text/html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/static/logo.jpg", lambda r: web.FileResponse(BASE / "static" / "batman-icon-192.png"))
    app.router.add_get("/static/logo.svg", lambda r: web.FileResponse(BASE / "static" / "batman-logo.png"))
    if (BASE / "static").exists():
        app.router.add_static("/static", BASE / "static")
    app.router.add_post("/api/adpass/status", api_adpass_status)
    app.router.add_post("/api/adpass/reward", api_adpass_reward)
    app.router.add_post("/api/probe", api_probe)
    app.router.add_post("/api/feedback", api_feedback)
    app.router.add_get("/api/feedback/queue", api_feedback_queue)
    app.router.add_post("/api/feedback/ack", api_feedback_ack)
    app.router.add_post("/api/support/invoice", api_support_invoice)
    app.router.add_get("/api/support/queue", api_support_queue)
    app.router.add_post("/api/support/ack", api_support_ack)
    app.router.add_post("/api/game/submit", api_game_submit)
    app.router.add_get("/api/game/queue", api_game_queue)
    app.router.add_post("/api/game/ack", api_game_ack)
    app.router.add_post("/api/download", api_download)
    app.router.add_get("/api/job/{job}", api_job)
    app.router.add_post("/api/job/{job}/cancel", api_cancel)
    app.router.add_get("/api/file/{job}", api_file)
    web.run_app(app, host="0.0.0.0", port=int(os.getenv("PORT", "8080")))


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Batman — Downloader & Telegram Bot</title>
<meta name="description" content="Batman downloader and Telegram bot. YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive and Google Docs — public or shared private files. Free for everyone.">
<link rel="icon" type="image/png" sizes="32x32" href="/static/batman-icon-32.png"><link rel="icon" href="/favicon.ico" sizes="any">
<link rel="manifest" href="/manifest.json">
<script>(function(){try{var q=new URLSearchParams(location.search);
var st=window.matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
if(q.get('app')==='0'){try{localStorage.removeItem('batman-app')}catch(e){}}
else if(q.get('app')==='1'){try{localStorage.setItem('batman-app','1')}catch(e){}}
var saved=false;try{saved=localStorage.getItem('batman-app')==='1'}catch(e){}
if(st||q.get('app')==='1'||saved)document.documentElement.classList.add('app-mode');
if(st)document.documentElement.classList.add('standalone');
}catch(e){}})();</script>
<meta name="theme-color" content="#0A0A0B">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="Batman">
<link rel="apple-touch-icon" sizes="180x180" href="/static/batman-icon-180.png">
<meta property="og:title" content="Batman — Downloader & Telegram Bot">
<meta property="og:description" content="Paste a link. Download anything. Developed for Pakistan.">
<meta property="og:image" content="/static/batman-icon-512.png">
<meta name="twitter:card" content="summary">
<meta name="twitter:image" content="/static/batman-icon-512.png">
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

/* App mode (installed PWA / APK): native app vibe */
#appbar,#appnav{display:none}
body.app-mode header,body.app-mode .tabbar,body.app-mode footer,body.app-mode .hero{display:none!important}
body.app-mode{padding-top:64px;padding-bottom:86px}
body.app-mode #appbar{display:flex;position:fixed;top:0;left:0;right:0;z-index:60;align-items:center;gap:10px;
 padding:12px 16px;padding-top:calc(12px + env(safe-area-inset-top));background:rgba(10,10,11,.94);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
#appbar img{width:34px;height:34px;border-radius:9px}
#appbar b{font-family:var(--display);letter-spacing:.18em;font-size:16px}
#appbar span{color:var(--muted);font-size:12px;display:block;letter-spacing:.08em}
body.app-mode #appnav{display:flex;position:fixed;bottom:0;left:0;right:0;z-index:60;background:rgba(10,10,11,.96);
 backdrop-filter:blur(14px);border-top:1px solid var(--line);padding:8px 6px calc(8px + env(safe-area-inset-bottom))}
#appnav button{flex:1;background:none;border:0;color:var(--muted);font:inherit;font-size:11px;letter-spacing:.06em;
 display:flex;flex-direction:column;align-items:center;gap:3px;padding:6px 0;border-radius:12px;cursor:pointer}
#appnav button svg{width:22px;height:22px}
#appnav button.on{color:#FF3B30}
#appnav button:active{transform:scale(.94)}
body.app-mode section.door{padding-top:26px}
body.app-mode .title{font-size:42px}
body.app-mode .box{border-radius:20px}
/* PWA vibes */
html{-webkit-tap-highlight-color:transparent}
body{overscroll-behavior-y:none}
body.app-mode #appbar{background:rgba(10,10,11,.72);-webkit-backdrop-filter:blur(18px) saturate(1.4);backdrop-filter:blur(18px) saturate(1.4)}
body.app-mode #appnav{background:rgba(10,10,11,.72);-webkit-backdrop-filter:blur(18px) saturate(1.4);backdrop-filter:blur(18px) saturate(1.4)}
#appnav button{min-height:52px;position:relative;transition:color .25s}
#appnav button::before{content:"";position:absolute;inset:2px 10px;border-radius:14px;background:rgba(255,59,48,.14);
 opacity:0;transform:scale(.8);transition:opacity .25s,transform .25s cubic-bezier(.34,1.56,.64,1)}
#appnav button.on::before{opacity:1;transform:scale(1)}
#appnav button svg,#appnav button span{position:relative}
#splash{position:fixed;inset:0;z-index:200;background:#0A0A0B;display:none;flex-direction:column;align-items:center;
 justify-content:center;gap:16px;transition:opacity .45s}
#splash.show{display:flex}
#splash.gone{opacity:0;pointer-events:none}
#splash img{width:92px;height:92px;border-radius:22px;animation:splashIn .7s cubic-bezier(.22,1,.36,1) both}
#splash b{font-family:var(--display);letter-spacing:.3em;font-size:19px;color:#F2EFE9;animation:splashIn .7s .08s cubic-bezier(.22,1,.36,1) both}
#splash .sline{width:120px;height:2px;background:rgba(242,239,233,.14);border-radius:2px;overflow:hidden}
#splash .sline i{display:block;height:100%;width:0;background:#FF3B30;animation:splashBar .85s .1s ease forwards}
@keyframes splashIn{from{opacity:0;transform:translateY(14px) scale(.94)}to{opacity:1;transform:none}}
@keyframes splashBar{to{width:100%}}
#installPill{position:fixed;left:50%;transform:translate(-50%,140%);bottom:calc(18px + env(safe-area-inset-bottom));z-index:80;
 display:flex;align-items:center;gap:10px;background:rgba(18,17,16,.88);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);
 border:1px solid rgba(242,239,233,.16);border-radius:999px;padding:8px 8px 8px 14px;color:#F2EFE9;
 box-shadow:0 18px 44px rgba(0,0,0,.55);transition:transform .5s cubic-bezier(.22,1,.36,1);max-width:calc(100vw - 28px)}
#installPill.show{transform:translate(-50%,0)}
body.app-mode #installPill{bottom:calc(92px + env(safe-area-inset-bottom))}
html.app-mode header,html.app-mode .tabbar,html.app-mode footer,html.app-mode .hero,html.app-mode #loader{display:none!important}
html.app-mode body{padding-top:64px;padding-bottom:86px}
html.app-mode #appbar{display:flex;position:fixed;top:0;left:0;right:0;z-index:60;align-items:center;gap:10px;padding:12px 16px;padding-top:calc(12px + env(safe-area-inset-top));border-bottom:1px solid var(--line)}
html.app-mode #appnav{display:flex;position:fixed;bottom:0;left:0;right:0;z-index:60;border-top:1px solid var(--line);padding:8px 6px calc(8px + env(safe-area-inset-bottom))}
html.standalone #splash{display:flex;animation:splashKill .4s ease 1.7s forwards}
@keyframes splashKill{to{opacity:0;visibility:hidden;pointer-events:none}}
#appExit{margin-left:auto;background:rgba(242,239,233,.07);border:1px solid rgba(242,239,233,.18);color:#c9c4ba;border-radius:999px;padding:7px 13px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;display:none}
body.app-mode #appExit.show{display:block}
body.kb-open #appnav,body.kb-open #installPill{display:none!important}
body.app-mode #installPill{display:none!important}
#installPill img{width:30px;height:30px;border-radius:8px}
#installPill .ipt{font-size:13px;line-height:1.25;white-space:nowrap}
#installPill .ipt b{display:block;font-size:13px}
#installPill .ipt span{color:#9a958c;font-size:11px}
#installGo{background:#FF3B30;color:#fff;border:0;border-radius:999px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer;min-height:42px}
#installX{background:none;border:0;color:#9a958c;font-size:16px;cursor:pointer;padding:8px;min-width:38px;min-height:42px}
#iosSheet{position:fixed;inset:0;z-index:90;background:rgba(0,0,0,.6);display:none;align-items:flex-end}
#iosSheet.show{display:flex}
#iosSheet .sheet{background:#141312;border-top:1px solid rgba(242,239,233,.14);border-radius:24px 24px 0 0;width:100%;
 padding:22px 22px calc(22px + env(safe-area-inset-bottom));color:#F2EFE9;animation:sheetUp .4s cubic-bezier(.22,1,.36,1)}
@keyframes sheetUp{from{transform:translateY(60px);opacity:0}to{transform:none;opacity:1}}
#iosSheet h3{font-family:var(--display);letter-spacing:.12em;margin:0 0 12px}
#iosSheet ol{margin:0 0 16px;padding-left:20px;color:#c9c4ba;line-height:1.9;font-size:14px}
#iosSheet button{width:100%;background:#FF3B30;color:#fff;border:0;border-radius:999px;padding:13px;font:inherit;font-weight:600;cursor:pointer}
#pwaToast{position:fixed;left:50%;transform:translate(-50%,-160%);top:calc(14px + env(safe-area-inset-top));z-index:110;
 display:flex;align-items:center;gap:12px;background:rgba(18,17,16,.92);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);
 border:1px solid rgba(242,239,233,.16);border-radius:999px;padding:9px 10px 9px 18px;color:#F2EFE9;font-size:13px;
 box-shadow:0 14px 36px rgba(0,0,0,.5);transition:transform .45s cubic-bezier(.22,1,.36,1);max-width:calc(100vw - 28px);white-space:nowrap}
#pwaToast.show{transform:translate(-50%,0)}
#pwaToast button{background:#FF3B30;color:#fff;border:0;border-radius:999px;padding:8px 16px;font:inherit;font-weight:600;cursor:pointer;display:none}
#clipChip{display:none;margin-top:12px}
body.app-mode #clipChip{display:block}
#clipChip button{display:inline-flex;align-items:center;gap:8px;background:rgba(255,59,48,.12);color:#F2EFE9;
 border:1px solid rgba(255,59,48,.45);border-radius:999px;padding:10px 18px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;min-height:44px}
#clipChip button:active{transform:scale(.96)}
/* save card */
#saveCard{display:none;margin-top:18px;background:rgba(18,17,16,.78);-webkit-backdrop-filter:blur(16px) saturate(1.3);
 backdrop-filter:blur(16px) saturate(1.3);border:1px solid rgba(255,59,48,.38);border-radius:20px;
 padding:18px 18px calc(18px + env(safe-area-inset-bottom));box-shadow:0 22px 54px rgba(0,0,0,.55);
 animation:saveIn .5s cubic-bezier(.22,1,.36,1) both;text-align:left}
#saveCard.show{display:block}
@keyframes saveIn{from{opacity:0;transform:translateY(14px) scale(.985)}to{opacity:1;transform:none}}
.save-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.save-ready{font-family:var(--display);letter-spacing:.18em;font-size:16px;color:#F2EFE9}
.save-badge{font-family:var(--mono);font-size:11px;letter-spacing:.14em;color:#FF3B30;
 border:1px solid rgba(255,59,48,.55);background:rgba(255,59,48,.10);border-radius:999px;padding:5px 11px;white-space:nowrap}
.save-name-row{display:flex;align-items:stretch;gap:0}
#saveName{flex:1;min-width:0;background:rgba(8,8,7,.85);color:#F2EFE9;border:1px solid rgba(242,239,233,.18);
 border-right:0;border-radius:13px 0 0 13px;padding:13px 14px;font:inherit;font-size:16px;outline:none}
#saveName:focus{border-color:rgba(255,59,48,.7)}
.save-ext{display:flex;align-items:center;background:rgba(242,239,233,.07);color:#9A978F;
 border:1px solid rgba(242,239,233,.18);border-radius:0 13px 13px 0;padding:0 13px;
 font-family:var(--mono);font-size:13px;white-space:nowrap}
.save-meta{display:flex;flex-wrap:wrap;gap:6px 14px;margin:11px 2px 15px;font-family:var(--mono);
 font-size:12px;color:#9A978F;letter-spacing:.04em}
#saveMain{width:100%;min-height:56px;border:0;border-radius:16px;background:linear-gradient(180deg,#FF5147,#E82E24);
 color:#fff;font-family:var(--sans);font-size:16.5px;font-weight:700;letter-spacing:.02em;cursor:pointer;
 box-shadow:0 12px 30px rgba(255,59,48,.32);transition:transform .15s,opacity .2s,background .3s;
 display:flex;align-items:center;justify-content:center;gap:9px;padding:14px 18px}
#saveMain:active{transform:scale(.985)}
#saveMain:disabled{opacity:.68;cursor:wait}
#saveMain.done{background:linear-gradient(180deg,#27AE60,#1E8A4C);box-shadow:0 12px 30px rgba(39,174,96,.30)}
#saveMain.pulse{animation:savePulse 1.6s ease-in-out 3}
@keyframes savePulse{0%,100%{box-shadow:0 12px 30px rgba(255,59,48,.32),0 0 0 0 rgba(255,59,48,.45)}
 50%{box-shadow:0 12px 30px rgba(255,59,48,.32),0 0 0 12px rgba(255,59,48,0)}}
.save-sub{display:flex;gap:8px;margin-top:10px}
.save-sub button{flex:1;min-height:48px;background:rgba(242,239,233,.06);border:1px solid rgba(242,239,233,.16);
 color:#F2EFE9;border-radius:14px;font-family:var(--sans);font-size:13.5px;font-weight:600;cursor:pointer;
 padding:10px 6px;transition:transform .15s,opacity .2s}
.save-sub button:active{transform:scale(.97)}
.save-sub button:disabled{opacity:.5;cursor:wait}
#saveAgain{display:none}
#saveAgain.show{display:block}
.spin{display:inline-block;width:17px;height:17px;border-radius:50%;flex:0 0 auto;
 border:2.5px solid rgba(255,255,255,.35);border-top-color:#fff;animation:saveSpin .7s linear infinite}
@keyframes saveSpin{to{transform:rotate(360deg)}}
@media(max-width:420px){.save-sub button{font-size:12.5px;padding:10px 2px}#saveCard{padding:15px}}
@media(prefers-reduced-motion:reduce){#splash img,#splash b,#splash .sline i,#iosSheet .sheet{animation:none}
 #installPill,#pwaToast,#splash{transition:none}#saveCard,#saveMain.pulse{animation:none}}
</style></head><body>
<a class="skip" href="#download">Skip to downloader</a>
<div id="loader" role="status" aria-label="Loading Batman">
  <div class="loader-in">
    <div class="loader-top">
      <b>Batman</b>
      <span>Est. 2026 — Pakistan</span>
    </div>
    <div class="loader-mid"><img class="loader-logo" src="/static/batman-logo.png" alt="Batman logo">
      <p class="eyebrow">Cinematic Darkroom</p>
      <div class="loader-name">Bat<span class="outline">man</span></div>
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
  <img class="logo" src="/static/batman-logo.png" alt="Batman logo">
  <div><b>Batman</b><span>Downloader · Bot</span></div>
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
<div id="appbar"><img src="/static/batman-logo.png" alt=""><div><b>BATMAN</b><span>Downloader</span></div><button id="appExit" type="button">Website ↗</button></div>
<nav id="appnav" aria-label="App">
 <button type="button" data-app-tab="download" class="on"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0l-4.5-4.5M12 15l4.5-4.5M4 20h16"/></svg>Download</button>
 <button type="button" data-app-tab="platforms"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg>Platforms</button>
 <button type="button" data-app-tab="projects"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M10 9.5l5 2.5-5 2.5z" fill="currentColor" stroke="none"/></svg>Projects</button>
 <button type="button" data-app-tab="contact"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.6A8.5 8.5 0 1 1 21 11.5z"/></svg>Feedback</button>
</nav>
<div id="splash" aria-hidden="true"><img src="/static/batman-logo.png" alt=""><b>BATMAN</b><div class="sline"><i></i></div></div>
<div id="installPill" role="dialog" aria-label="Install Batman app">
 <img src="/static/batman-logo.png" alt=""><div class="ipt"><b>Install Batman</b><span>Full-screen app, one tap away</span></div>
 <button id="installGo" type="button">Install</button><button id="installX" type="button" aria-label="Dismiss">✕</button>
</div>
<div id="iosSheet" role="dialog" aria-label="Add to Home Screen"><div class="sheet">
 <h3>ADD TO HOME SCREEN</h3>
 <ol><li>Tap the <b>Share</b> button in Safari</li><li>Choose <b>Add to Home Screen</b></li><li>Tap <b>Add</b> — Batman lands on your home screen</li></ol>
 <button id="iosOk" type="button">Got it</button>
</div></div>
<div id="pwaToast" role="status"><span id="pwaToastText"></span><button id="pwaToastBtn" type="button">Refresh</button></div>

<section class="hero panel" id="top"><img class="hero-ghost" src="/static/batman-logo.png" alt="" aria-hidden="true">
  <img class="logo-big" src="/static/batman-logo.png" alt="Batman logo">
  <h1>Paste a link.<br><em>Download anything.</em></h1>
  <p class="lede">The Batman universe — a quiet, fast downloader for video, audio, Google Drive files and Google Docs, public or shared private. Free for everyone.</p>
  <div class="cta">
    <a class="btn gold" href="#download">Start downloading</a>
    <a class="btn line" href="https://t.me/idoctorhub_bot">Open Telegram bot</a>
    <button class="btn line" id="installApp" type="button" style="display:none">📲 Install app</button>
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
    <div id="clipChip"><button id="clipPaste" type="button">📋 Paste from clipboard</button></div>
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
      <div id="saveCard" role="region" aria-label="Save your file">
        <div class="save-head"><span class="save-ready">✅ READY</span><span class="save-badge" id="saveBadge">FILE</span></div>
        <div class="save-name-row">
          <input id="saveName" type="text" maxlength="120" autocomplete="off" spellcheck="false" aria-label="File name">
          <span class="save-ext" id="saveExt"></span>
        </div>
        <div class="save-meta"><span id="saveSize"></span><span>⏳ Server copy expires in 1 hour</span></div>
        <button id="saveMain" type="button">⬇ Save to device</button>
        <div class="save-sub">
          <button id="saveShare" type="button">↗ Share</button>
          <button id="saveCopy" type="button">⧉ Copy file link</button>
          <button id="saveAgain" type="button">↻ Save again</button>
        </div>
      </div>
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
  <p class="about reveal" style="margin-top:22px"><b>Batman</b> began as a Telegram downloader bot and grew into a family of tools — bot, website, news and feedback channels — sharing one engine and one promise: paste a link, choose a format, save the file. No accounts, no noise, files deleted from the server within the hour.</p>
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
  <h2 class="title reveal">Batman <em>Projects</em></h2>
  <p class="sub reveal">One hub for every downloader — bot, website and channels.</p>
  <div class="grid">
    <a class="card tilt reveal" href="https://t.me/idoctorhub_bot"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 7V4"/><circle cx="12" cy="3" r="1.1" fill="currentColor" stroke="none"/><rect x="4.5" y="7" width="15" height="12" rx="3.5"/><path d="M4.5 12H2.8M21.2 12h-1.7"/><circle cx="9" cy="11.5" r="1.15" fill="currentColor" stroke="none"/><circle cx="15" cy="11.5" r="1.15" fill="currentColor" stroke="none"/><path d="M9.8 15.2c.7.6 1.4.9 2.2.9s1.5-.3 2.2-.9"/></svg></span><b>iBatman Telegram Bot</b>
      <p>Send any link in Telegram, pick quality, watch live progress. Social media, Drive and more.</p><span class="tag">Open @idoctorhub_bot →</span></a>
    <a class="card tilt reveal" href="#download"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18"/><path d="M5.2 6.5h13.6M5.2 17.5h13.6"/></svg></span><b>Downloader Website</b>
      <p>This site — video, MP3, Google Drive files and Google Docs exports, public or shared private.</p><span class="tag">You are here ↓</span></a>
    <a class="card tilt reveal" href="https://t.me/iBatmanNews"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5.5A1.5 1.5 0 0 1 5.5 4H17v15H6a2 2 0 0 1-2-2z"/><path d="M17 8h2.5A1.5 1.5 0 0 1 21 9.5V17a2 2 0 0 1-2 2"/><rect x="7" y="7" width="4" height="4" rx=".8"/><path d="M13.5 8h2M13.5 10.5h2M7 14h8.5M7 16.8h5.5"/></svg></span><b>Batman News</b>
      <p>New downloaders, updates, milestones and launches — announced the moment they happen.</p><span class="tag">Join @iBatmanNews →</span></a>
    <a class="card tilt reveal" href="#contact"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.6A8.5 8.5 0 1 1 21 11.5z"/><circle cx="8.2" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="12" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="15.8" cy="11.5" r="1.05" fill="currentColor" stroke="none"/></svg></span><b>Batman Feedback</b>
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
  <div class="box tilt reveal" style="max-width:640px;margin:0 auto;text-align:left">
    <input id="fbName" type="text" placeholder="Your name (optional)" maxlength="80" style="width:100%;margin-bottom:10px">
    <textarea id="fbMsg" rows="4" maxlength="2000" placeholder="Write your feedback, idea or downloader request…" style="width:100%;background:rgba(8,8,7,.8);color:var(--text);border:1px solid var(--line,#333);border-radius:12px;padding:14px;font:inherit;resize:vertical"></textarea>
    <button id="fbSend" type="button" style="width:100%;margin-top:12px">Send feedback</button>
    <div id="fbStatus" role="alert" style="margin-top:10px;font-family:var(--mono);font-size:13px"></div>
  </div>
</section>

<footer>
  <div class="foot-brand"><img src="/static/batman-logo.png" alt="Batman logo">
  <b style="color:var(--text);font-family:var(--display);letter-spacing:.22em;font-size:18px">BATMAN</b></div>
  <div class="clock" id="clock" aria-label="Current time in Islamabad, Pakistan">--:-- PKT</div>
  <div>Prefer Telegram? <a href="https://t.me/idoctorhub_bot">@idoctorhub_bot</a> · <a href="https://t.me/iBatmanNews">News</a> · <a href="https://t.me/iBatmanFeedback">Feedback</a></div>
  <div style="margin-top:8px">Only download content you have the right to save. Files are deleted from the server within 1 hour.</div>
  <div style="margin-top:18px;font-size:14px">© 2026 Batman. All rights reserved.</div>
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
const fmtBytes=b=>!b?"":b<1024?b+" B":b<1048576?(b/1024).toFixed(1)+" KB":
  b<1073741824?(b/1048576).toFixed(1)+" MB":(b/1073741824).toFixed(2)+" GB";
/* ---- premium save card ---- */
let saveState={job:null,filename:"",ext:"",size:0,busy:false,saved:false,blob:null,blobPromise:null};
const SAVE_BLOB_MAX=200*1024*1024;
const isIOS=()=>/iPad|iPhone|iPod/.test(navigator.userAgent)||
  (navigator.platform==="MacIntel"&&navigator.maxTouchPoints>1);
const isStandalone=()=>window.matchMedia("(display-mode: standalone)").matches||
  navigator.standalone===true||document.body.classList.contains("app-mode");
function saveMime(ext){return {mp4:"video/mp4",webm:"video/webm",mov:"video/quicktime",mkv:"video/x-matroska",
  mp3:"audio/mpeg",m4a:"audio/mp4",wav:"audio/wav",ogg:"audio/ogg",jpg:"image/jpeg",jpeg:"image/jpeg",
  png:"image/png",gif:"image/gif",webp:"image/webp",zip:"application/zip",pdf:"application/pdf",
  docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  pptx:"application/vnd.openxmlformats-officedocument.presentationml.presentation"}[ext]||"application/octet-stream"}
function cleanSaveBase(v){return String(v||"").replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g,"")
  .replace(/\s+/g," ").trim().replace(/^\.+|\.+$/g,"").slice(0,120).trim()}
function editedSaveName(){let base=cleanSaveBase($("saveName").value);
  if(saveState.ext&&base.toLowerCase().endsWith("."+saveState.ext.toLowerCase()))
    base=base.slice(0,-(saveState.ext.length+1)).trim();
  if(!base)base=cleanSaveBase(saveState.filename.replace(/\.[^.]*$/,""))||"download";
  return base+(saveState.ext?"."+saveState.ext:"")}
function saveFileUrl(){return location.origin+"/api/file/"+saveState.job+
  "?name="+encodeURIComponent(editedSaveName())}
function saveToast(t,btn,fn){if(window.showPwaToast)window.showPwaToast(t,btn,fn);else showMsg(t)}
function buzzSave(p){try{if(navigator.vibrate)navigator.vibrate(p)}catch(e){}}
function saveMainLabel(){$("saveMain").textContent=saveState.saved?"Saved ✓":"⬇ Save to device";
  $("saveMain").classList.toggle("done",saveState.saved);
  $("saveAgain").classList.toggle("show",saveState.saved)}
function setSaveBusy(busy,label){saveState.busy=busy;
  ["saveMain","saveShare","saveCopy","saveAgain"].forEach(id=>{if($(id))$(id).disabled=busy});
  if(label)$("saveMain").innerHTML='<span class="spin"></span>'+label}
function markSaved(msg){saveState.saved=true;setSaveBusy(false);saveMainLabel();buzzSave(20);
  if(msg)saveToast(msg)}
function resetSaveCard(){saveState={job:null,filename:"",ext:"",size:0,busy:false,saved:false,blob:null,blobPromise:null};
  const c=$("saveCard");if(c)c.classList.remove("show");
  ["saveMain","saveShare","saveCopy","saveAgain"].forEach(id=>{if($(id))$(id).disabled=false});
  if($("saveMain")){$("saveMain").classList.remove("done","pulse");
    $("saveMain").textContent="⬇ Save to device"}
  if($("saveAgain"))$("saveAgain").classList.remove("show")}
function showSaveCard(d){const filename=d.filename||"download";
  const m=filename.match(/\.([A-Za-z0-9]{1,10})$/),ext=m?m[1].toLowerCase():"";
  saveState={job:jobId,filename,ext,size:d.size||0,busy:false,saved:false,blob:null,blobPromise:null};
  $("saveName").value=ext?filename.slice(0,-(ext.length+1)):filename;
  $("saveExt").textContent=ext?"."+ext:"";
  $("saveBadge").textContent=(ext||"file").toUpperCase();
  $("saveSize").textContent=fmtBytes(saveState.size);
  saveMainLabel();$("saveCard").classList.add("show");
  setTimeout(()=>$("saveCard").scrollIntoView({behavior:
    window.matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth",block:"center"}),60);
  if(!isIOS()&&!isStandalone()){
    const a=document.createElement("a");a.href=saveFileUrl();a.download=editedSaveName();
    document.body.appendChild(a);a.click();a.remove();
    markSaved("⬇ Saving to your device…");
  }else{
    $("saveMain").classList.add("pulse");buzzSave([15,40,15]);
    if(isIOS()&&saveState.size>0&&saveState.size<=SAVE_BLOB_MAX){
      const jid=saveState.job;
      saveState.blobPromise=fetchSaveBlob().then(b=>{if(saveState.job===jid)saveState.blob=b;return b}).catch(()=>null);
    }
    if(isIOS()&&saveState.size>SAVE_BLOB_MAX)
      saveToast("📦 Big file — Save opens the direct download");
  }}
async function fetchSaveBlob(onPct){if(saveState.blob){if(onPct)onPct(100);return saveState.blob}
  if(saveState.blobPromise){const b=await saveState.blobPromise;
    if(b){if(onPct)onPct(100);return b} saveState.blobPromise=null;}
  const res=await fetch(saveFileUrl());
  if(!res.ok)throw new Error("File not ready or expired.");
  const total=+res.headers.get("content-length")||saveState.size;
  const type=res.headers.get("content-type")||saveMime(saveState.ext);
  if(!res.body||!res.body.getReader)return await res.blob();
  const reader=res.body.getReader(),chunks=[];let received=0;
  for(;;){const{done,value}=await reader.read();if(done)break;
    chunks.push(value);received+=value.byteLength;
    if(total&&onPct)onPct(Math.min(99,Math.floor(received/total*100)))}
  if(onPct)onPct(100);
  return new Blob(chunks,{type})}
function anchorSave(){const a=document.createElement("a");a.href=saveFileUrl();
  a.download=editedSaveName();document.body.appendChild(a);a.click();a.remove()}
async function saveToDevice(){
  if(!saveState.job||saveState.busy)return;saveState.busy=true;
  const name=editedSaveName();
  $("saveName").value=saveState.ext?name.slice(0,-(saveState.ext.length+1)):name;
  $("saveMain").classList.remove("pulse");
  if(window.showSaveFilePicker){
    try{
      const opts={suggestedName:name};
      if(saveState.ext){const accept={};accept[saveMime(saveState.ext)]=["."+saveState.ext];
        opts.types=[{description:saveState.ext.toUpperCase()+" file",accept}]}
      const handle=await window.showSaveFilePicker(opts);
      setSaveBusy(true,"Saving… 0%");
      const res=await fetch(saveFileUrl());
      if(!res.ok)throw new Error("File not ready or expired.");
      const writable=await handle.createWritable();
      const total=+res.headers.get("content-length")||saveState.size;
      if(res.body&&res.body.pipeTo&&window.TransformStream){
        let received=0;
        const ts=new TransformStream({transform(chunk,ctrl){received+=chunk.byteLength;
          if(total)setSaveBusy(true,"Saving… "+Math.min(99,Math.floor(received/total*100))+"%");
          ctrl.enqueue(chunk)}});
        await res.body.pipeThrough(ts).pipeTo(writable);
      }else if(res.body&&res.body.pipeTo){await res.body.pipeTo(writable)}
      else{await writable.write(await res.blob());await writable.close()}
      markSaved("✅ Saved to your device");
    }catch(e){setSaveBusy(false);saveMainLabel();
      if(e&&e.name==="AbortError")return;
      saveToast("⚠ Could not save there","Retry",()=>saveToDevice())}
    return;
  }
  if(isIOS()){
    if(saveState.size>SAVE_BLOB_MAX){
      saveToast("📦 Big file — opening direct download");
      window.open(saveFileUrl(),"_blank");
      saveState.saved=true;setSaveBusy(false);saveMainLabel();return;
    }
    try{
      setSaveBusy(true,"Preparing… 0%");
      const blob=await fetchSaveBlob(p=>setSaveBusy(true,"Preparing… "+p+"%"));
      const file=new File([blob],name,{type:blob.type||saveMime(saveState.ext)});
      setSaveBusy(false);saveMainLabel();
      if(navigator.canShare&&navigator.canShare({files:[file]})){
        await navigator.share({files:[file],title:name});
        markSaved("✅ Saved — check Photos / Files");
      }else{
        window.open(saveFileUrl(),"_blank");
        saveState.saved=true;setSaveBusy(false);saveMainLabel();
        saveToast("↗ Tap Share in the viewer to save it");
      }
    }catch(e){setSaveBusy(false);saveMainLabel();
      if(e&&e.name==="AbortError")return;
      window.open(saveFileUrl(),"_blank");
      saveToast("↗ Opening file — tap Share to save it")}
    return;
  }
  anchorSave();markSaved("⬇ Saving to your device…");
}
async function shareSave(){
  if(!saveState.job||saveState.busy)return;saveState.busy=true;
  const name=editedSaveName();
  try{
    if(saveState.size<=SAVE_BLOB_MAX&&navigator.canShare){
      setSaveBusy(true,"Preparing… 0%");
      const blob=await fetchSaveBlob(p=>setSaveBusy(true,"Preparing… "+p+"%"));
      const file=new File([blob],name,{type:blob.type||saveMime(saveState.ext)});
      setSaveBusy(false);saveMainLabel();
      if(navigator.canShare({files:[file]})){
        await navigator.share({files:[file],title:name});setSaveBusy(false);saveMainLabel();buzzSave(15);return;
      }
    }
    if(navigator.share){await navigator.share({title:name,url:saveFileUrl()});setSaveBusy(false);saveMainLabel();buzzSave(15)}
    else{setSaveBusy(false);saveMainLabel();await copySaveLink();}
  }catch(e){setSaveBusy(false);saveMainLabel();
    if(e&&e.name==="AbortError")return;
    saveToast("⚠ Share failed","Copy link",()=>copySaveLink())}
}
async function copySaveLink(){
  if(!saveState.job)return;
  const url=saveFileUrl();
  let ok=false;
  try{await navigator.clipboard.writeText(url);ok=true}
  catch(e){const t=document.createElement("textarea");t.value=url;t.style.position="fixed";t.style.opacity="0";
    document.body.appendChild(t);t.select();
    try{ok=document.execCommand("copy")}catch(_){} t.remove()}
  buzzSave(15);saveToast(ok?"⧉ File link copied":"⚠ Copy failed — long-press the link instead");
}
$("saveMain").onclick=()=>saveToDevice();
$("saveShare").onclick=()=>shareSave();
$("saveCopy").onclick=()=>copySaveLink();
$("saveAgain").onclick=()=>{saveState.saved=false;saveMainLabel();saveToDevice()};
$("saveName").addEventListener("blur",()=>{const n=editedSaveName();
  $("saveName").value=saveState.ext?n.slice(0,-(saveState.ext.length+1)):n});
$("saveName").addEventListener("keydown",e=>{if(e.key==="Enter")saveToDevice()});
function showMsg(t){$("msg").textContent=t;$("msg").style.display=t?"block":"none"}
$("paste").onclick=async()=>{try{$("url").value=await navigator.clipboard.readText();syncClear();fetchInfo()}catch(e){$("url").focus()}};
$("url").addEventListener("keydown",e=>{if(e.key==="Enter")fetchInfo()});
function syncClear(){$("clear").style.display=$("url").value?"block":"none"}
$("clear").onclick=()=>{$("url").value="";syncClear();resetSaveCard();$("result").style.display="none";showMsg("");$("url").focus()};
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
  showMsg("");resetSaveCard();$("result").style.display="none";$("progress").style.display="none";
  $("fetch").disabled=true;$("fetch").textContent="Fetching…";
  try{
    const r=await fetch("/api/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
    const d=await r.json();if(!r.ok)throw new Error(d.error||"Could not read that link.");
    currentUrl=d.url;$("platform").textContent=d.platform;$("title").textContent=d.title;
    $("meta").textContent=[d.uploader,fmtDur(d.duration)].filter(Boolean).join(" · ");
    $("thumb").src=d.thumbnail||"/static/batman-icon-192.png";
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
  showMsg("");resetSaveCard();$("progress").style.display="block";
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
    $("cancel").style.display="none";showSaveCard(d);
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

  /* 3D logo object: the Batman mark as minimal line geometry,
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
<script>
var fbBtn=document.getElementById('fbSend');
if(fbBtn)fbBtn.onclick=async function(){var st=document.getElementById('fbStatus');var msg=document.getElementById('fbMsg').value.trim();
if(msg.length<3){st.textContent='Write a little more first.';return;}
fbBtn.disabled=true;fbBtn.textContent='Sending…';st.textContent='';
try{var r=await fetch('/api/feedback',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:document.getElementById('fbName').value.trim(),message:msg})});
var d=await r.json();
var wait=d.retry_after||0;
if(r.ok){st.textContent='✅ Feedback sent. Thank you!';document.getElementById('fbMsg').value='';}
else st.textContent=d.error||'Could not send. Try again.';
if(wait>0){var end=Date.now()+wait*1000;fbBtn.disabled=true;
var iv=setInterval(function(){var left=Math.ceil((end-Date.now())/1000);
if(left<=0){clearInterval(iv);fbBtn.disabled=false;fbBtn.textContent='Send feedback';st.textContent='';}
else fbBtn.textContent='⏳ Next feedback in '+Math.floor(left/60)+':'+String(left%60).padStart(2,'0');},250);}
else{fbBtn.disabled=false;fbBtn.textContent='Send feedback';}}
catch(e){st.textContent='Could not send. Try again.';fbBtn.disabled=false;fbBtn.textContent='Send feedback';}};

(function(){
 var params=new URLSearchParams(location.search);
 var lsGet=function(k){try{return localStorage.getItem(k)}catch(e){return null}};
 var lsSet=function(k,v){try{localStorage.setItem(k,v)}catch(e){}};
 var lsDel=function(k){try{localStorage.removeItem(k)}catch(e){}};
 var standalone=window.matchMedia('(display-mode: standalone)').matches||window.navigator.standalone===true;
 if(params.get('app')==='0'&&!standalone)lsDel('batman-app');
 var appMode=standalone||params.get('app')==='1'||(params.get('app')!=='0'&&lsGet('batman-app')==='1');
 if(params.get('app')==='1')lsSet('batman-app','1');
 if(!appMode)document.documentElement.classList.remove('app-mode');
 function buzz(){try{if(navigator.vibrate)navigator.vibrate(10)}catch(e){}}
 /* splash on standalone launch */
 if(standalone){
   var sp=document.getElementById('splash');
   if(sp){sp.classList.add('show');
     var reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
     setTimeout(function(){sp.classList.add('gone');
       setTimeout(function(){sp.classList.remove('show','gone')},reduced?0:500);},reduced?150:900);}
 }
 if(appMode){
   document.body.classList.add('app-mode');
   function go(tab){
     var btn=document.querySelector('.tab[data-tab="'+tab+'"]');
     if(btn)btn.click();
     document.querySelectorAll('#appnav button').forEach(function(b){b.classList.toggle('on',b.dataset.appTab===tab);});
     window.scrollTo({top:0});
   }
   document.querySelectorAll('#appnav button').forEach(function(b){
     b.addEventListener('click',function(){buzz();go(b.dataset.appTab);
       try{history.pushState(null,'','#'+b.dataset.appTab)}catch(e){}});
   });
   window.addEventListener('hashchange',function(){
     var t=(location.hash||'').replace('#','');
     document.querySelectorAll('#appnav button').forEach(function(b){
       b.classList.toggle('on',b.dataset.appTab===t);});});
   var exitBtn=document.getElementById('appExit');
   if(exitBtn&&!standalone){exitBtn.classList.add('show');
     exitBtn.addEventListener('click',function(){buzz();lsDel('batman-app');
       location.href='/?app=0#top';});}
   if(window.visualViewport){var vvH=window.visualViewport.height;
     window.visualViewport.addEventListener('resize',function(){
       document.body.classList.toggle('kb-open',
         window.visualViewport.height<vvH-150);
       if(window.visualViewport.height>vvH)vvH=window.visualViewport.height;});}
   var hashTab=(location.hash||'').replace('#','');
   var startTab=['download','platforms','projects','contact'].indexOf(hashTab)>-1?hashTab:'download';
   setTimeout(function(){go(startTab);},350);
   /* clipboard chip (app-mode only, CSS-gated) */
   var chip=document.getElementById('clipPaste');
   if(chip){
     if(!(navigator.clipboard&&navigator.clipboard.readText))chip.parentElement.style.display='none';
     chip.addEventListener('click',async function(){
       buzz();
       try{var t=(await navigator.clipboard.readText()).trim();
         if(t){var u=document.getElementById('url');u.value=t;
           if(window.syncClear)syncClear(); if(window.fetchInfo)fetchInfo();}
         else if(window.showPwaToast)showPwaToast('📋 Clipboard is empty');
       }catch(e){document.getElementById('url').focus();
         if(window.showPwaToast)showPwaToast('📋 Allow paste, or long-press the bar');}
     });
   }
 }
 /* shared link (share_target): prefill + auto-fetch */
 var shared='';
 [params.get('url'),params.get('text'),params.get('title')].forEach(function(v){
   if(shared||!v)return;
   var m=String(v).match(/https?:\/\/[^\s<>"']+/);
   if(m)shared=m[0].replace(/[)\].,;:!?]+$/,'');});
 if(shared){
   try{var clean=new URL(location.href);
     ['url','text','title'].forEach(function(k){clean.searchParams.delete(k)});
     clean.hash='#download';history.replaceState(null,'',clean.pathname+clean.search+clean.hash);}catch(e){}
   setTimeout(function(){var u=document.getElementById('url');if(!u)return;
     if(window.showTab)showTab('download');
     document.querySelectorAll('#appnav button').forEach(function(b){
       b.classList.toggle('on',b.dataset.appTab==='download');});
     u.value=shared; if(window.syncClear)syncClear(); if(window.fetchInfo)fetchInfo();},appMode?550:150);
 }
 /* haptic on download start */
 document.addEventListener('click',function(e){
   if(e.target&&e.target.closest&&e.target.closest('.q'))buzz();
 });
 /* toast helper */
 var toast=document.getElementById('pwaToast'),toastText=document.getElementById('pwaToastText'),
     toastBtn=document.getElementById('pwaToastBtn'),toastTimer=null;
 function showToast(text,btnLabel,onBtn,sticky){
   if(!toast)return;
   toastText.textContent=text;
   if(btnLabel){toastBtn.textContent=btnLabel;toastBtn.style.display='block';
     toastBtn.onclick=function(){buzz();if(onBtn)onBtn();};}
   else toastBtn.style.display='none';
   toast.classList.add('show');
   clearTimeout(toastTimer);
   if(!sticky)toastTimer=setTimeout(function(){toast.classList.remove('show');},3500);
 }
 window.showPwaToast=showToast;
 window.addEventListener('offline',function(){showToast('📴 You are offline',null,null,true);});
 window.addEventListener('online',function(){showToast('✅ Back online');});
 if(!navigator.onLine)showToast('📴 You are offline',null,null,true);
 /* service worker + update flow */
 if('serviceWorker' in navigator){
   var refreshing=false,hadController=!!navigator.serviceWorker.controller;
   navigator.serviceWorker.addEventListener('controllerchange',function(){
     if(!hadController){hadController=true;return;}
     if(refreshing)return;refreshing=true;location.reload();});
   navigator.serviceWorker.register('/sw.js').then(function(reg){
     function watch(w){if(!w)return;
       w.addEventListener('statechange',function(){
         if(w.state==='installed'&&navigator.serviceWorker.controller){
           showToast('📱 Update ready','Refresh',function(){
             if(reg.waiting)reg.waiting.postMessage({type:'SKIP_WAITING'});},true);
         }});}
     if(reg.waiting&&navigator.serviceWorker.controller){
       showToast('📱 Update ready','Refresh',function(){
         reg.waiting.postMessage({type:'SKIP_WAITING'});},true);}
     reg.addEventListener('updatefound',function(){watch(reg.installing);});
     var lastCheck=Date.now();
     function checkUpdate(){if(Date.now()-lastCheck<60000)return;lastCheck=Date.now();
       reg.update().catch(function(){});}
     document.addEventListener('visibilitychange',function(){
       if(!document.hidden)checkUpdate();});
     window.addEventListener('focus',checkUpdate);
     setInterval(checkUpdate,60*60*1000);
   }).catch(function(){});
 }
 /* install vibes */
 var pill=document.getElementById('installPill'),installPrompt=null;
 var dismissedAt=parseInt(lsGet('batman-install-dismissed')||'0',10)||0;
 var snoozed=Date.now()-dismissedAt<14*24*60*60*1000;
 function maybeShowPill(){if(pill&&!standalone&&!appMode&&!snoozed)pill.classList.add('show');}
 function hidePill(){if(pill)pill.classList.remove('show');}
 window.addEventListener('beforeinstallprompt',function(e){
   e.preventDefault();installPrompt=e;
   var b=document.getElementById('installApp');if(b)b.style.display='';
   maybeShowPill();
 });
 var isIOS=(/iphone|ipad|ipod/i.test(navigator.userAgent)&&!window.MSStream)||
   (navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
 var inApp=/instagram|fban|fbav|fb_iab|telegram|line\/|twitter|micromessenger/i.test(navigator.userAgent);
 var isSafari=/safari/i.test(navigator.userAgent)&&!/crios|fxios|edgios|opios/i.test(navigator.userAgent);
 if(isIOS&&(isSafari||inApp)&&!standalone)setTimeout(maybeShowPill,1600);
 function doInstall(){
   buzz();
   if(installPrompt){installPrompt.prompt();
     installPrompt.userChoice.then(function(){installPrompt=null;hidePill();
       var b=document.getElementById('installApp');if(b)b.style.display='none';});}
   else if(isIOS){hidePill();
     if(inApp){var ol=document.querySelector('#iosSheet ol');
       if(ol)ol.innerHTML='<li>Tap <b>•••</b> or the share icon in this app</li>'+
         '<li>Choose <b>Open in Safari</b></li>'+
         '<li>In Safari tap <b>Share → Add to Home Screen</b></li>';}
     document.getElementById('iosSheet').classList.add('show');}
 }
 var goBtn=document.getElementById('installGo');
 if(goBtn)goBtn.addEventListener('click',doInstall);
 var xBtn=document.getElementById('installX');
 if(xBtn)xBtn.addEventListener('click',function(){
   lsSet('batman-install-dismissed',String(Date.now()));snoozed=true;hidePill();});
 var iosSheet=document.getElementById('iosSheet');
 if(iosSheet)iosSheet.addEventListener('click',function(e){
   if(e.target===iosSheet)iosSheet.classList.remove('show');});
 var iosOk=document.getElementById('iosOk');
 if(iosOk)iosOk.addEventListener('click',function(){
   document.getElementById('iosSheet').classList.remove('show');
   lsSet('batman-install-dismissed',String(Date.now()));snoozed=true;});
 document.addEventListener('click',function(e){
   if(e.target&&e.target.id==='installApp')doInstall();});
 window.addEventListener('appinstalled',function(){
   hidePill();installPrompt=null;
   var b=document.getElementById('installApp');if(b)b.style.display='none';
   showToast('🎉 Batman installed');});
})();
</script>
<!-- 📱 Website ad gate (ish 2026-12-27 20:38): ad opens ON
     the website itself, same /ad page as bot + Mini App.
     Download action without a valid 1-day pass shows the
     ad overlay here; reward sets the local 1-day pass and
     the download continues. Close = back to site, gate
     returns on next download attempt. -->
<style>
#adOverlay{position:fixed;inset:0;z-index:120;display:none;background:#000}
#adOverlay.show{display:block}
#adOverlay iframe{width:100%;height:100%;border:0}
#adOverlayClose{position:absolute;top:14px;right:14px;z-index:121;width:42px;height:42px;
 border-radius:50%;border:1px solid rgba(255,255,255,.35);background:rgba(0,0,0,.6);
 color:#fff;font-size:18px;cursor:pointer}
</style>
<div id="adOverlay"><button id="adOverlayClose" aria-label="Close">✕</button>
<iframe id="adFrame" title="📱 Watch Ad" allow="autoplay; fullscreen"></iframe></div>
<script>
(function(){
  var pending=null;
  function passOk(){
    if(new URLSearchParams(location.search).get("adtest"))return false;
    try{return Number(localStorage.getItem("batman-adpass-exp")||0)>Date.now()}
    catch(e){return false}
  }
  function openGate(resume){
    pending=resume;
    var adtest=new URLSearchParams(location.search).get("adtest")||"";
    document.getElementById("adFrame").src=
      "/ad?surface=website"+(adtest?"&adtest="+encodeURIComponent(adtest):"");
    document.getElementById("adOverlay").classList.add("show");
  }
  function closeGate(done){
    document.getElementById("adOverlay").classList.remove("show");
    document.getElementById("adFrame").src="about:blank";
    var r=pending;pending=null;
    if(done&&r)r();
  }
  document.getElementById("adOverlayClose").onclick=function(){closeGate(false)};
  window.addEventListener("message",function(e){
    if(e.origin===location.origin&&e.data==="batman-ad-done")closeGate(true);
  });
  /* gate the download action: Fetch/probe first */
  var origFetch=window.fetchInfo;
  if(typeof origFetch==="function"){
    window.fetchInfo=function(){
      if(passOk())return origFetch();
      var url=document.getElementById("url");
      if(!url||!/https?:\/\/\S+\./.test(url.value))return origFetch();
      openGate(function(){origFetch()});
    };
    var fb=document.getElementById("fetch");
    if(fb)fb.onclick=function(){window.fetchInfo()};
  }
})();
</script>
</body></html>

"""

if __name__ == "__main__":
    main()
