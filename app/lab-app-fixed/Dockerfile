# Stage C: keep the baseline OS/Python, replace Python dependencies.
ARG BASE_IMAGE=hunggne/lab-app:deps-old-v1
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="lab-app" \
      org.opencontainers.image.description="Patched Python runtime dependencies; same OS/Python as deps-old-v1"

USER 0:0
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt requirements.lock.txt ./
RUN python -m pip install --upgrade --no-cache-dir --only-binary=:all: \
        --require-hashes -r requirements.lock.txt \
    && python -m pip check \
    && python -m pip uninstall --yes pip

COPY app.py ./app.py
USER 10001:10001
EXPOSE 8080
CMD ["python", "app.py"]
