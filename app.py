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
# of both channels (1-hour expiry). Only the PUBLIC key lives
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
    if verify_miniapp_pass(token, data.get("tg_user_id")) is None:
        return web.json_response(
            {"error": "Join both channels, then open the Mini App "
                      "from the iDoctor bot.",
             "join_required": True}, status=403)
    return None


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
    """Website feedback -> iDoctor Feedback group via the bot.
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


def main() -> None:
    app = web.Application(client_max_size=1024 * 1024)
    app.on_startup.append(on_startup)
    import base64 as _b64
    _icons = {'192': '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', '512': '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', 'mask': '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAIAAgADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5iooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiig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PBFqp+Zv98joPYV7LZ20NpbRwW8axxRrtVFGABXhQ/aj8FD/AJhfiL/wHg/+PUv/AA1J4Kx/yC/Ef/gPB/8AHq8+pVlUfvH1WDwNLBxtTXzPe68F/bN/5Jfpf/YZi/8ARE9H/DUngr/oF+I//AeD/wCPV5l+0B8Z/D3xF8G2ek6JZ6tBcw36XTNdxRqhQRyKQCsjHOXHb1rM7TwCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKAP/9k='}
    _manifest = {"name": "idoctorhub Downloader", "short_name": "idoctorhub",
        "id": "/", "lang": "en", "dir": "ltr",
        "description": "Paste a link. Download anything.",
        "start_url": "/?app=1", "scope": "/", "display": "standalone",
        "display_override": ["standalone", "minimal-ui", "browser"],
        "orientation": "portrait-primary",
        "categories": ["utilities", "entertainment", "productivity"],
        "background_color": "#0A0A0B", "theme_color": "#0A0A0B",
        "prefer_related_applications": False,
        "launch_handler": {"client_mode": ["focus-existing", "auto"]},
         "icons": [{"src": "/icon-192.jpg", "sizes": "192x192", "type": "image/jpeg", "purpose": "any"},
                  {"src": "/icon-512.jpg", "sizes": "512x512", "type": "image/jpeg", "purpose": "any"},
                  {"src": "/icon-maskable-512.jpg", "sizes": "512x512", "type": "image/jpeg", "purpose": "maskable"}],
        "shortcuts": [
            {"name": "Download", "short_name": "Download", "description": "Paste a link and download",
             "url": "/?app=1#download",
             "icons": [{"src": "/icon-192.jpg", "sizes": "192x192", "type": "image/jpeg"}]},
            {"name": "Platforms", "short_name": "Platforms", "description": "Every supported platform",
             "url": "/?app=1#platforms",
             "icons": [{"src": "/icon-192.jpg", "sizes": "192x192", "type": "image/jpeg"}]},
            {"name": "Feedback", "short_name": "Feedback", "description": "Send feedback",
             "url": "/?app=1#contact",
             "icons": [{"src": "/icon-192.jpg", "sizes": "192x192", "type": "image/jpeg"}]}],
        "share_target": {"action": "/?app=1", "method": "GET", "enctype": "application/x-www-form-urlencoded",
                         "params": {"title": "title", "text": "text", "url": "url"}}}
    _offline = ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1,viewport-fit=cover'>"
        "<title>idoctorhub — Offline</title><style>"
        "body{margin:0;min-height:100dvh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;"
        "background:#0A0A0B;color:#F2EFE9;font-family:Inter,system-ui,sans-serif;text-align:center;padding:24px}"
        "img{width:84px;height:84px;border-radius:20px}"
        "b{font-family:Oswald,system-ui,sans-serif;letter-spacing:.22em;font-size:20px}"
        "p{color:#9a958c;margin:0;font-size:14px}"
        "button{background:#FF3B30;color:#fff;border:0;border-radius:999px;padding:13px 30px;font:inherit;font-weight:600;cursor:pointer}"
        "</style></head><body><img src='/static/logo.svg' alt=''>"
        "<b>IDOCTORHUB</b><p>You are offline. Check your connection and try again.</p>"
        "<button onclick='location.reload()'>Retry</button></body></html>")
    _sw = ("const C='idoctor-v3',SHELL=['/','/static/logo.svg','/icon-192.jpg','/icon-512.jpg','/icon-maskable-512.jpg','/manifest.json'];"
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
    app.router.add_get("/icon-192.jpg", lambda r: web.Response(body=_b64.b64decode(_icons["192"]), content_type="image/jpeg"))
    app.router.add_get("/icon-512.jpg", lambda r: web.Response(body=_b64.b64decode(_icons["512"]), content_type="image/jpeg"))
    app.router.add_get("/icon-maskable-512.jpg", lambda r: web.Response(body=_b64.b64decode(_icons["mask"]), content_type="image/jpeg", headers={"Cache-Control": "public, max-age=604800"}))
    app.router.add_get("/health", lambda r: web.json_response({"ok": True, "service": "iDoctor Downloader"}))
    app.router.add_get("/app", lambda r: web.FileResponse(BASE / "static" / "miniapp.html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/", lambda r: web.Response(text=INDEX_HTML, content_type="text/html", headers={"Cache-Control": "no-cache"}))
    app.router.add_get("/static/logo.jpg", lambda r: web.FileResponse(BASE / "logo.jpg"))
    app.router.add_get("/static/logo.svg", lambda r: web.FileResponse(BASE / "logo.svg"))
    if (BASE / "static").exists():
        app.router.add_static("/static", BASE / "static")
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
<title>idoctorhub — Downloader & Telegram Bot</title>
<meta name="description" content="idoctorhub downloader and Telegram bot. YouTube, TikTok, Instagram, X, Facebook, Reddit, Google Drive and Google Docs — public or shared private files. Free for everyone.">
<link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<link rel="manifest" href="/manifest.json">
<script>(function(){try{var q=new URLSearchParams(location.search);
var st=window.matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
if(q.get('app')==='0'){try{localStorage.removeItem('idoctor-app')}catch(e){}}
else if(q.get('app')==='1'){try{localStorage.setItem('idoctor-app','1')}catch(e){}}
var saved=false;try{saved=localStorage.getItem('idoctor-app')==='1'}catch(e){}
if(st||q.get('app')==='1'||saved)document.documentElement.classList.add('app-mode');
if(st)document.documentElement.classList.add('standalone');
}catch(e){}})();</script>
<meta name="theme-color" content="#0A0A0B">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="idoctorhub">
<link rel="apple-touch-icon" href="/icon-512.jpg">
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
<div id="appbar"><img src="/static/logo.svg" alt=""><div><b>IDOCTORHUB</b><span>Downloader</span></div><button id="appExit" type="button">Website ↗</button></div>
<nav id="appnav" aria-label="App">
 <button type="button" data-app-tab="download" class="on"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0l-4.5-4.5M12 15l4.5-4.5M4 20h16"/></svg>Download</button>
 <button type="button" data-app-tab="platforms"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg>Platforms</button>
 <button type="button" data-app-tab="projects"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M10 9.5l5 2.5-5 2.5z" fill="currentColor" stroke="none"/></svg>Projects</button>
 <button type="button" data-app-tab="contact"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.6A8.5 8.5 0 1 1 21 11.5z"/></svg>Feedback</button>
</nav>
<div id="splash" aria-hidden="true"><img src="/static/logo.svg" alt=""><b>IDOCTORHUB</b><div class="sline"><i></i></div></div>
<div id="installPill" role="dialog" aria-label="Install idoctorhub app">
 <img src="/static/logo.svg" alt=""><div class="ipt"><b>Install idoctorhub</b><span>Full-screen app, one tap away</span></div>
 <button id="installGo" type="button">Install</button><button id="installX" type="button" aria-label="Dismiss">✕</button>
</div>
<div id="iosSheet" role="dialog" aria-label="Add to Home Screen"><div class="sheet">
 <h3>ADD TO HOME SCREEN</h3>
 <ol><li>Tap the <b>Share</b> button in Safari</li><li>Choose <b>Add to Home Screen</b></li><li>Tap <b>Add</b> — idoctorhub lands on your home screen</li></ol>
 <button id="iosOk" type="button">Got it</button>
</div></div>
<div id="pwaToast" role="status"><span id="pwaToastText"></span><button id="pwaToastBtn" type="button">Refresh</button></div>

<section class="hero panel" id="top"><img class="hero-ghost" src="/static/logo.svg" alt="" aria-hidden="true">
  <img class="logo-big" src="/static/logo.svg" alt="idoctorhub logo">
  <h1>Paste a link.<br><em>Download anything.</em></h1>
  <p class="lede">The idoctorhub universe — a quiet, fast downloader for video, audio, Google Drive files and Google Docs, public or shared private. Free for everyone.</p>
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
    <a class="card tilt reveal" href="#contact"><span class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.6A8.5 8.5 0 1 1 21 11.5z"/><circle cx="8.2" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="12" cy="11.5" r="1.05" fill="currentColor" stroke="none"/><circle cx="15.8" cy="11.5" r="1.05" fill="currentColor" stroke="none"/></svg></span><b>iDoctor Feedback</b>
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
 if(params.get('app')==='0'&&!standalone)lsDel('idoctor-app');
 var appMode=standalone||params.get('app')==='1'||(params.get('app')!=='0'&&lsGet('idoctor-app')==='1');
 if(params.get('app')==='1')lsSet('idoctor-app','1');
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
     exitBtn.addEventListener('click',function(){buzz();lsDel('idoctor-app');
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
           showToast('✨ Update ready','Refresh',function(){
             if(reg.waiting)reg.waiting.postMessage({type:'SKIP_WAITING'});},true);
         }});}
     if(reg.waiting&&navigator.serviceWorker.controller){
       showToast('✨ Update ready','Refresh',function(){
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
 var dismissedAt=parseInt(lsGet('idoctor-install-dismissed')||'0',10)||0;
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
   lsSet('idoctor-install-dismissed',String(Date.now()));snoozed=true;hidePill();});
 var iosSheet=document.getElementById('iosSheet');
 if(iosSheet)iosSheet.addEventListener('click',function(e){
   if(e.target===iosSheet)iosSheet.classList.remove('show');});
 var iosOk=document.getElementById('iosOk');
 if(iosOk)iosOk.addEventListener('click',function(){
   document.getElementById('iosSheet').classList.remove('show');
   lsSet('idoctor-install-dismissed',String(Date.now()));snoozed=true;});
 document.addEventListener('click',function(e){
   if(e.target&&e.target.id==='installApp')doInstall();});
 window.addEventListener('appinstalled',function(){
   hidePill();installPrompt=null;
   var b=document.getElementById('installApp');if(b)b.style.display='none';
   showToast('🎉 idoctorhub installed');});
})();
</script>
</body></html>
"""

if __name__ == "__main__":
    main()
