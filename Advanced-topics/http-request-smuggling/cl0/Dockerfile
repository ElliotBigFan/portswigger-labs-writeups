# White-box PortSwigger lab reimplementation
# Lab: CL.0 request smuggling
FROM python:3.13-alpine

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY . .

EXPOSE 3000

CMD ["python", "frontend.py"]