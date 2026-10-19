# Spike C throwaway guest image: Python + websockets, nothing else.
# workspace/ holds two dummy files so the `ls` tool has something to list.
FROM python:3.12-slim
RUN pip install --no-cache-dir websockets
COPY agent.py /agent.py
COPY workspace/ /workspace/
WORKDIR /workspace
ENTRYPOINT ["python", "/agent.py"]
