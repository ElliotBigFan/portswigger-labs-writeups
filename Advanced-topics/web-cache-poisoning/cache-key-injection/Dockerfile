# syntax=docker/dockerfile:1
FROM python:3.13-alpine

WORKDIR /app

# stdlib only — no third-party packages needed.
COPY server.py secure_server.py ./
COPY tests ./tests

ENV PYTHONUNBUFFERED=1 \
    LAB_PORT=6900

EXPOSE 6900

CMD ["python", "server.py"]
