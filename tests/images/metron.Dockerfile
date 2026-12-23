# Throwaway image for tests/cluster/app-metron.sh. The context is a checkout of KrasForge/Metron; the
# published image comes from that repository.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
COPY . /src
RUN pip install --no-cache-dir '/src[s3,nats,server]' && mkdir -p /opt/metron && cp -r /src/assets /src/consumers /opt/metron/
ENV METRON_DUCKDB_EXTENSIONS=/opt/metron/extensions
RUN python -c "from metron import ducklake; ducklake.connect()"
RUN useradd --uid 1000 metron
USER 1000
