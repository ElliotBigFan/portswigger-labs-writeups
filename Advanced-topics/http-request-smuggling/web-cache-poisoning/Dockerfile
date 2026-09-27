# White-box PortSwigger lab reimplementation
# Lab: Exploiting HTTP request smuggling to perform web cache poisoning (EXPERT)
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Install dependencies (aiohttp, for the exploit server)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application source
#   frontend.py          = CL-only reverse proxy + URL-keyed cache (default)
#   backend.py           = TE(chunked)-aware origin with vulnerable redirect
#   exploit_server.py    = attacker infra serving /post
COPY . .

EXPOSE 3000

# Default entrypoint is the *front-end* proxy.
# The `backend` and `exploit-server` compose services override this.
CMD ["python", "frontend.py"]