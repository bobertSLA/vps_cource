FROM python:3.12-slim
WORKDIR /app
COPY control control
COPY agent agent
COPY web web
CMD ["python", "-m", "control.http"]