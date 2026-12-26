# CI resolves this build argument to the exact approved base image digest.
ARG BASE_IMAGE=python:3.12-alpine
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt requirements-cloud.txt ./
RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir --only-binary=:all: -r requirements-cloud.txt \
    && python -m pip uninstall -y pip setuptools wheel \
    && addgroup -g 10001 chainguard \
    && adduser -D -H -u 10001 -G chainguard -s /sbin/nologin chainguard
COPY --chown=10001:10001 chainguard ./chainguard
USER 10001:10001
EXPOSE 8002
CMD ["python", "-m", "uvicorn", "chainguard.cloud.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8002", "--no-access-log"]
