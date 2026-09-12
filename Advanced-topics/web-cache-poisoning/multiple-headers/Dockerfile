# White-box PortSwigger lab reimplementation
# Lab: Web cache poisoning with multiple headers  (PRACTITIONER)
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Self-signed TLS cert for the exploit server (https://localhost:9443),
# so the poisoned https:// redirect works locally.
RUN apk add --no-cache openssl \
    && mkdir -p /certs \
    && openssl req -x509 -newkey rsa:2048 -keyout /certs/key.pem -out /certs/cert.pem \
       -days 3650 -nodes -subj "/CN=localhost" \
    && chmod 644 /certs/*.pem

# Install dependencies (aiohttp)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application source
#   server.py          = vulnerable (default)
#   secure_server.py   = fixed variant
#   exploit_server.py  = attacker infra (http editor + https payload)
COPY . .

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` and `exploit-server` compose services override this.
CMD ["python", "server.py"]