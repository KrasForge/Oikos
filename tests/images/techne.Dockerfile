# Throwaway image for tests/cluster/app-*.sh. The context is a checkout of KrasForge/Techne; the
# published image comes from that repository.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN apt-get update -q && apt-get install -yq --no-install-recommends bubblewrap git && rm -rf /var/lib/apt/lists/*
RUN pip install uv==0.8.22
COPY . /src
# The locked dependencies, installed into the image's own Python: Bubblewrap mounts /usr.
RUN cd /src && uv export --locked --no-dev --no-emit-project -o /tmp/req.txt -q && uv pip install --system -r /tmp/req.txt --no-deps /src
RUN useradd --uid 1000 --create-home techne
USER 1000
