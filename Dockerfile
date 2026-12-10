FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Utilisateur sans privilèges ; instance/ (historique SQLite) lui appartient.
RUN useradd --create-home --uid 10001 shield
COPY --chown=shield:shield . .
RUN mkdir -p instance && chown shield:shield instance
USER shield

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:5000/health', timeout=4)" || exit 1

CMD ["waitress-serve", "--listen=0.0.0.0:5000", "app:app"]
