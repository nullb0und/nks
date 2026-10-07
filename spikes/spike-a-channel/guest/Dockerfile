# Spike A throwaway guest image: Python + websockets, nothing else.
FROM python:3.12-slim
RUN pip install --no-cache-dir websockets
COPY client.py /client.py
ENTRYPOINT ["python", "/client.py"]
