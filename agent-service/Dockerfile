FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser

COPY pyproject.toml ./
RUN pip install --no-cache-dir .

COPY app ./app
COPY kb ./kb

# Build offline/BM25+hash KB index at container build time with zero secrets baked in.
# If running live with GEMINI_API_KEY, rebuild or refresh index at startup with `python -m app.rag.build_index`.
RUN python -m app.rag.build_index --fake-embeddings --manifest-out ""

RUN chown -R appuser:appgroup /app

USER appuser

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
