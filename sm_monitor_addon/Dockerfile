ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.12-alpine3.20
FROM $BUILD_FROM

RUN apk add --no-cache ffmpeg

COPY run.py /run.py
RUN chmod a+x /run.py

CMD ["python3", "/run.py"]
