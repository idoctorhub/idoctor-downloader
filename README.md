# iDoctor Downloader — Website

Website version of the @idoctorhub_bot Telegram bot. Same download engine
(`downloader.py`), same quality picker (Best / 1080p / 720p / 480p / 360p / MP3),
live progress bar, cancel button.

**Public links only.** No cookies, no private Telegram, no Google Drive account,
no X bookmarks — those stay owner-only in the bot.

## Run locally
```bash
pip install -r requirements.txt
python app.py          # http://localhost:8080
```

## Deploy (any Docker host: Railway, Render, Fly.io, a VPS)
```bash
docker build -t idoctor-web .
docker run -p 8080:8080 idoctor-web
```
Point your domain at the host and enable HTTPS there.

## Settings (env)
| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | Port |
| `MAX_DURATION_MIN` | 60 | Longest video accepted |
| `MAX_FILE_MB` | 500 | Largest file served |
| `CONCURRENT_DOWNLOADS` | 3 | Parallel downloads |

Built-in: SSRF guard, per-IP rate limit (20 requests / 10 min),
finished files auto-deleted after 1 hour.
