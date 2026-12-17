FROM python:3.12-slim

WORKDIR /app

ENV HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p /data

COPY exposure /app/exposure

EXPOSE 8080

CMD ["python3", "-m", "exposure"]
