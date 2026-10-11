FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY clickjacking_app.py .

EXPOSE 3000
CMD ["python", "clickjacking_app.py"]
