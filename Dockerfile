# CI resolves the base tag to a digest and records the exact reference.
ARG BASE_IMAGE=python:3.12-alpine
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CG_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt .
RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -m pip uninstall -y pip setuptools wheel \
    && addgroup -g 10001 chainguard \
    && adduser -D -H -u 10001 -G chainguard -s /sbin/nologin chainguard \
    && mkdir -p /data && chown 10001:10001 /data
COPY --chown=10001:10001 chainguard ./chainguard
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "chainguard.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
