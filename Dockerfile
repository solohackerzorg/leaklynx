# syntax=docker/dockerfile:1
FROM python:3.12-alpine

ARG VERSION=2.2.0
LABEL org.opencontainers.image.title="leaklynx" \
      org.opencontainers.image.description="Secret leak scanner for API keys, tokens, passwords and private keys" \
      org.opencontainers.image.source="https://github.com/solohackerzorg/leaklynx" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apk add --no-cache ca-certificates git \
    && git config --system --add safe.directory '*' \
    && addgroup -S app && adduser -S -G app app

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY leaklynx ./leaklynx
RUN pip install --no-cache-dir . \
    && rm -rf /app/leaklynx /app/pyproject.toml /app/README.md /app/LICENSE

USER app
ENTRYPOINT ["leaklynx"]
CMD ["--help"]
