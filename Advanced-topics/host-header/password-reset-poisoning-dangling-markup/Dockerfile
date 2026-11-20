FROM python:3.12-alpine

WORKDIR /app

# The lab is pure standard library -- nothing to install.
COPY server.py secure_server.py exploit_server.py ./

ENV PYTHONUNBUFFERED=1

# Overridden per-service in docker-compose.yml.
ENV PORT=6920
EXPOSE 6920 6921 6922

CMD ["python", "server.py"]
