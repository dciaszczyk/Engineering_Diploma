FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY app/ ./app/

RUN useradd --create-home appuser
USER appuser

EXPOSE 8080

CMD ["python", "-m", "app.relay_list"]