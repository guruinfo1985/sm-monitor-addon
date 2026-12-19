ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.12-alpine3.20
FROM $BUILD_FROM

COPY run.py /run.py
RUN chmod a+x /run.py

CMD ["python3", "/run.py"]
