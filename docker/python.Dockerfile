# One Python image used by: setup (one-shot), relay, Alice's agent, members' agent.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt websockets
COPY backend backend
COPY client client
COPY agent agent
COPY scripts scripts
