FROM python:3.12-alpine
RUN pip install --no-cache-dir h2 hpack
WORKDIR /app
COPY frontend.py secure-frontend.py backend.py http_io.py ./
EXPOSE 6420 6421 6430 6431
CMD ["python", "frontend.py"]
