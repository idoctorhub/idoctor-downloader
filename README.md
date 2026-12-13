# idoctorhub — Downloader & 3D Portfolio Website

Live: https://idoctor-downloader-production.up.railway.app
Repo: https://github.com/idoctorhub/idoctor-downloader

Dark-luxury corridor portfolio with a working downloader: scrolling
flies the camera forward through glowing gold doorways floating in a
digital universe. Each doorway opens a section — Downloader, About,
Skills, Projects, Experience, Services, Contact.

Stack (live site, no build step): Three.js corridor scene + custom
GLSL nebula shader, GSAP ScrollTrigger reveals, Lenis smooth scroll,
cinematic portfolio loader, mouse parallax, hover-tilt project cards,
menu to jump to any section, live-clock (PKT) footer. Black and deep
graphite with soft gold accents, minimal geometry, subtle particles,
no heavy neon. Responsive/mobile layout, readable HTML text, ~60fps
(pixel-ratio capped, pauses when tab hidden), 2D CSS fallback without
WebGL, reduced-motion support, lazy CDN libraries.

## Downloader
Paste a link → Fetch → pick format → live progress → save file.
- Video: Best / 1080p / 720p / 480p / 360p, or MP3 (320 kbps)
- Google Drive: original file
- Google Docs: PDF / DOCX / TXT · Sheets: XLSX / CSV / PDF · Slides: PDF / PPTX
- Public Google files work for everyone. Private Google files work when
  they are shared with the idoctorhub Google account whose session is
  configured via the `COOKIES_TXT` secret (see below).
- No Telegram downloads on the website — use @idoctorhub_bot.

## Structure
```
idoctor-website/
├── app.py            # aiohttp server + full page (HTML/CSS/JS, Three.js/GLSL/GSAP/Lenis via CDN)
├── downloader.py     # yt-dlp download engine (shared with the Telegram bot)
├── media_tools.py    # ffmpeg helpers
├── logo.jpg          # idoctorhub logo (raster)
├── logo.svg          # idoctorhub logo (minimal SVG, used on site)
├── static/
│   └── logo.jpg      # logo served at /static/logo.jpg
├── downloads/        # runtime job files (auto-deleted after 1 hour)
├── requirements.txt
├── Dockerfile
├── render.yaml       # optional Render blueprint
└── README.md
```

## Run locally
```bash
pip install -r requirements.txt
python app.py          # http://localhost:8080
```

## Deploy
Docker host (Railway in production; Render/Fly/VPS also work):
```bash
docker build -t idoctor-web .
docker run -p 8080:8080 idoctor-web
```
Pushes to `main` on GitHub auto-deploy on Railway.

## Settings (env)
| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | Port |
| `MAX_DURATION_MIN` | 60 | Longest video accepted |
| `MAX_FILE_MB` | 500 (300 on Railway) | Largest file served |
| `CONCURRENT_DOWNLOADS` | 2 | Parallel downloads |
| `COOKIES_TXT` | — | Secret: Netscape cookies.txt contents. Written to a private file at boot. Enables YouTube (cloud-IP bot check) and private Google Docs/Drive files shared with that account. Use a spare account, never commit it. |

Built-in: SSRF guard, per-IP rate limit, finished files auto-deleted
after 1 hour. Only download content you have the right to save.
