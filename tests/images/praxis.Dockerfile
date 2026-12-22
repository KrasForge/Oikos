# Throwaway image for tests/cluster/app-*.sh. The context is a checkout of KrasForge/Praxis; the
# published image comes from that repository.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
COPY . /src
RUN pip install --no-cache-dir /src uvicorn==0.34.3
RUN useradd --uid 10002 praxis
USER 10002
