# Stage 1: Build stage with all compilation dependencies
FROM python:3.14-slim AS builder

# Set work directory
WORKDIR /build

# Install build dependencies required for compiling packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    pkg-config \
    libffi-dev \
    libavcodec-dev \
    libavdevice-dev \
    libavfilter-dev \
    libavformat-dev \
    libavutil-dev \
    libswresample-dev \
    libswscale-dev \
    libxml2-dev \
    libxslt-dev \
    zlib1g-dev \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Add Rust to PATH
ENV PATH="/root/.cargo/bin:$PATH"

# Install uv without relying on a platform-specific external stage
RUN pip install --no-cache-dir uv

# Copy only requirements to cache them in docker layer
COPY pyproject.toml uv.lock* /build/

# Install dependencies into a virtual environment
RUN uv sync --frozen --no-install-project --no-dev

# Stage 2: Runtime stage (minimal image)
FROM python:3.14-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE="1"
ENV PYTHONUNBUFFERED="1"
ENV PORT="8888" \
    GUNICORN_WORKERS="4" \
    GUNICORN_WORKER_CLASS="uvicorn.workers.UvicornWorker" \
    GUNICORN_TIMEOUT="120" \
    GUNICORN_MAX_REQUESTS="500" \
    GUNICORN_MAX_REQUESTS_JITTER="200" \
    GUNICORN_ACCESS_LOGFILE="-" \
    GUNICORN_ERROR_LOGFILE="-" \
    GUNICORN_LOG_LEVEL="info"

# Install only runtime dependencies (no dev packages)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    libffi8 \
    libxml2 \
    libxslt1.1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Optional Intel media driver for the amd64 VAAPI image.
ARG INSTALL_INTEL_MEDIA_DRIVER=0
RUN if [ "$INSTALL_INTEL_MEDIA_DRIVER" = 1 ]; then \
      sed -i 's/^Components: main$/Components: main contrib non-free non-free-firmware/' /etc/apt/sources.list.d/debian.sources && \
      apt-get update && apt-get install -y --no-install-recommends intel-media-va-driver-non-free vainfo && \
      test -f /usr/lib/x86_64-linux-gnu/dri/iHD_drv_video.so && \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Create a non-root user
RUN useradd -m -u 1000 mediaflow_proxy

# Set work directory
WORKDIR /mediaflow_proxy

# Copy virtual environment from builder stage
COPY --from=builder /build/.venv /mediaflow_proxy/.venv

# Copy project files
COPY --chown=mediaflow_proxy:mediaflow_proxy . /mediaflow_proxy

# Set ownership
RUN chown -R mediaflow_proxy:mediaflow_proxy /mediaflow_proxy

# Switch to non-root user
USER mediaflow_proxy

# Set up the PATH to include the virtual environment
ENV PATH="/mediaflow_proxy/.venv/bin:$PATH"

# Expose the port the app runs on
EXPOSE 8888

# Run the application with Gunicorn (use python -m to avoid venv path issues)
CMD ["sh", "-c", "exec python -m gunicorn mediaflow_proxy.main:app -w \"${WEB_CONCURRENCY:-${GUNICORN_WORKERS:-4}}\" -k \"${GUNICORN_WORKER_CLASS:-uvicorn.workers.UvicornWorker}\" --bind \"${GUNICORN_BIND:-0.0.0.0:${PORT:-8888}}\" --timeout \"${GUNICORN_TIMEOUT:-120}\" --max-requests \"${GUNICORN_MAX_REQUESTS:-500}\" --max-requests-jitter \"${GUNICORN_MAX_REQUESTS_JITTER:-200}\" --access-logfile \"${GUNICORN_ACCESS_LOGFILE:--}\" --error-logfile \"${GUNICORN_ERROR_LOGFILE:--}\" --log-level \"${GUNICORN_LOG_LEVEL:-info}\" --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
