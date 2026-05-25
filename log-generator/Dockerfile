FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY generate_logs.py .

RUN mkdir -p /app/logs

CMD ["python", "generate_logs.py", "--rate", "3", "--outdir", "/app/logs"]
