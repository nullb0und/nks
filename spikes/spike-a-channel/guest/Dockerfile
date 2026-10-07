# Spike A throwaway guest image: Python + websockets + iproute2, nothing else.
FROM python:3.12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir websockets
COPY client.py /client.py
ENTRYPOINT ["python", "/client.py"]
