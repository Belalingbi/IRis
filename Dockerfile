FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IRIS_HOST=0.0.0.0 \
    IRIS_PORT=8420

RUN groupadd --system iris && useradd --system --gid iris --no-create-home iris

WORKDIR /app
COPY iris/ ./iris/
COPY web/ ./web/
COPY pyproject.toml README.md LICENSE ./

RUN mkdir -p /app/logs && chown -R iris:iris /app/logs

USER iris
EXPOSE 8420

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8420/api/health', timeout=3)"

CMD ["python", "-m", "iris", "serve"]
