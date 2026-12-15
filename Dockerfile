# CodeGhost website: FastAPI backend + built React frontend in one container.
#   docker build -t codeghost .                       # scan + static fixes (smallest)
#   docker build -t codeghost --build-arg WITH_JAVA=1 --build-arg WITH_MODEL=1 .
#   docker run -p 8000:8000 -v codeghost-data:/data codeghost
# Built and health-checked by .github/workflows/cli-and-docker.yml on every push.

FROM node:20-slim AS frontend
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
ARG VITE_API_BASE=
ENV VITE_API_BASE=$VITE_API_BASE
RUN npm run build

FROM python:3.11-slim
ARG WITH_JAVA=0
ARG WITH_MODEL=0
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HOST=0.0.0.0 PORT=8000 \
    CODEGHOST_DATA_DIR=/data \
    CODEGHOST_MODEL_DIR=/models \
    CODEGHOST_RETENTION_HOURS=24 \
    CODEGHOST_RATE_LIMIT=30 \
    CODEGHOST_MAX_REPO_MB=500
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && if [ "$WITH_JAVA" = "1" ]; then apt-get install -y --no-install-recommends default-jdk-headless maven; fi \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-web.txt requirements-model.txt ./
RUN pip install -r requirements-web.txt
# CPU-only prebuilt llama.cpp wheel (no compiler needed); the model file itself is downloaded once into /models
RUN if [ "$WITH_MODEL" = "1" ]; then \
      pip install llama-cpp-python huggingface_hub --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu \
      && python -c "from huggingface_hub import hf_hub_download as d; d('Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF','qwen2.5-coder-1.5b-instruct-q4_k_m.gguf',local_dir='/models')"; \
    fi
COPY codeghost_core ./codeghost_core
COPY scripts ./scripts
COPY reports/risk_v2 ./reports/risk_v2
COPY --from=frontend /app/frontend/dist ./frontend/dist
RUN useradd --create-home --uid 10001 ghost && mkdir -p /data /models && chown -R ghost /data /models /app
USER ghost
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health')"
# one worker on purpose: scan and heal state live in this process's memory
CMD ["python", "-m", "codeghost_core.api"]
