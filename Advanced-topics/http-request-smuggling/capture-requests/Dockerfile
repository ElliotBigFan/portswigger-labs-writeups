# White-box PortSwigger lab reimplementation
# Lab: Exploiting HTTP request smuggling to capture other users' requests
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# No third-party runtime deps — socket-level HTTP servers.
COPY . .

EXPOSE 3000

# Default entrypoint is the *front-end* proxy.
# The `backend` compose service overrides this.
CMD ["python", "frontend.py"]