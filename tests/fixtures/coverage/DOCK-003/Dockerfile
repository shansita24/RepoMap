FROM python:3.12-slim
RUN useradd -r app
COPY . /app
USER app
CMD ["python", "/app/main.py"]
