FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY sentinelguard ./sentinelguard
COPY scripts ./scripts
COPY migrations ./migrations
COPY alembic.ini ./
RUN mkdir -p data && pip install --no-cache-dir -e .
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python scripts/seed_demo.py && uvicorn sentinelguard.app.main:app --host 0.0.0.0 --port 8000"]
