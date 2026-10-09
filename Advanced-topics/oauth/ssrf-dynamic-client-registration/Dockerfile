# White-box PortSwigger lab reimplementation
# Lab: SSRF via OpenID dynamic client registration
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py ./

EXPOSE 4000

CMD ["python", "server.py"]