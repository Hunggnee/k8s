# Override BASE_IMAGE with a verified digest to freeze the base for experiments.
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="lab-app" \
      org.opencontainers.image.description="Intentional old-dependency fixture for Kubernetes scanning"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

COPY requirements.txt requirements.lock.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.lock.txt \
    && python -m pip check

COPY app.py ./app.py
USER 10001:10001
EXPOSE 8080
CMD ["python", "app.py"]
