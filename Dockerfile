FROM node:22-slim AS node
FROM python:3.12-slim
WORKDIR /app
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && git clone --depth 1 --branch 2.0.2 https://github.com/Brainicism/bgutil-ytdlp-pot-provider.git /opt/bgutil \
 && cd /opt/bgutil/server && npm ci --ignore-scripts && npx tsc && npm prune --omit=dev \
 && apt-get purge -y git && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /root/.npm
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py downloader.py media_tools.py logo.jpg logo.svg ./
COPY static/miniapp.html static/
COPY static/game.html static/
RUN mkdir -p downloads static
ENV PORT=8080
EXPOSE 8080
CMD ["python", "app.py"]
