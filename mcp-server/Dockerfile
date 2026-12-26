FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir .

RUN useradd --create-home --uid 10001 mcpuser && chown -R mcpuser:mcpuser /app
USER mcpuser

EXPOSE 8002
CMD ["python", "-m", "app.server"]
