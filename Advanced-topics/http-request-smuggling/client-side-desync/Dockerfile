FROM python:3.12-alpine
WORKDIR /app
COPY server.py secure-server.py http_io.py ./
EXPOSE 6500 6501
# Default: run the vulnerable server. Use docker-compose to run both.
CMD ["python", "server.py"]
