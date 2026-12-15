FROM python:3.12-slim
WORKDIR /app
COPY detector.py main.py ./
RUN useradd -u 10001 sentinel && mkdir data && chown sentinel data
USER sentinel
CMD ["python", "-u", "main.py"]
