# Builds the frontend, then installs the app without the build tools.
FROM node:22-slim AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json frontend/
RUN cd frontend && npm ci
COPY examples examples
COPY frontend frontend
RUN cd frontend && npm run build

FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src src
RUN pip install --no-cache-dir ".[web]"
COPY --from=frontend /build/frontend/dist frontend
ENV FRONTEND_DIR=/app/frontend PYTHONUNBUFFERED=1
RUN useradd app
USER app
CMD ["securereview-web", "--host", "0.0.0.0"]
