FROM python:3.12-alpine

RUN pip install --no-cache-dir h2 hpack

WORKDIR /app
COPY frontend.py secure-frontend.py backend.py http_io.py ./

EXPOSE 5400 5401 5410 5411
