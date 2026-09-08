# White-box PortSwigger lab reimplementation
# Lab: SameSite Strict bypass via sibling domain
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Install dependencies (aiohttp)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application source
#   server.py           = vulnerable (default)
#   secure_server.py    = fixed variant
#   exploit_server.py   = attacker infrastructure
COPY . .

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` and `exploit-server` compose services override this.
CMD ["python", "server.py"]
