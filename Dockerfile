FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py downloader.py media_tools.py logo.jpg logo.svg ./
RUN mkdir -p downloads static
ENV PORT=8080
EXPOSE 8080
CMD ["python", "app.py"]
