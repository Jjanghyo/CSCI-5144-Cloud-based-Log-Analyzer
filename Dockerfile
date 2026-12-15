FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home app

COPY requirements.txt requirements-lsa.txt ./

RUN pip install --no-cache-dir \
    -r requirements.txt \
    -r requirements-lsa.txt

COPY --chown=app:app . .

USER app

CMD ["python", "log_collector.py"]