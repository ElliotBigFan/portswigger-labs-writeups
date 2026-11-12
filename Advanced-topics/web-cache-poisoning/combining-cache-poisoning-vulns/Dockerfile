# White-box PortSwigger lab reimplementation
# Lab: Combining web cache poisoning vulnerabilities  (EXPERT)
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application source
#   server.py          = vulnerable (default)
#   secure_server.py   = fixed variant
#   exploit_server.py  = attacker infra (malicious translations JSON host)
COPY . .

EXPOSE 6800

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` and `exploit-server` compose services override this.
CMD ["python", "server.py"]
