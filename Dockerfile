FROM node:20-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN addgroup --system sentinelx && adduser --system --ingroup sentinelx sentinelx

COPY pyproject.toml README.md ./
COPY src ./src
COPY data ./data
COPY --from=frontend-builder /frontend/dist ./frontend/dist

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    mkdir -p /app/artifacts/models && \
    chown -R sentinelx:sentinelx /app

USER sentinelx

EXPOSE 8000

CMD ["uvicorn", "sentinelx.main:app", "--host", "0.0.0.0", "--port", "8000"]
