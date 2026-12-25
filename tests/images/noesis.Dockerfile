# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Throwaway image for tests/cluster/app-*.sh. The context is a checkout of KrasForge/Noesis; the
# published image comes from that repository. Without the local models (torch), which no test needs.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
WORKDIR /app
COPY deploy/oci/requirements.txt /tmp/requirements.txt
RUN grep -vE '^(torch|transformers|tokenizers|sentencepiece|scikit-learn|scipy|--extra-index-url)' /tmp/requirements.txt > /tmp/light.txt \
 && pip install --no-cache-dir -r /tmp/light.txt httpx==0.28.1 'bcrypt>=5' 'fastmcp>=3,<4' 'mcp>=1.28.1,<2' 'nats-py>=2.9,<3'
COPY . /app
ARG packs_ref
ADD --chown=10001:10001 https://github.com/KrasForge/noesis-packs.git#${packs_ref} /opt/noesis-packs
RUN useradd --uid 10001 noesis && chown -R noesis /app
ENV PYTHONPATH=/app
USER 10001
