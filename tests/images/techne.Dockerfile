# Throwaway image for tests/cluster/app-*.sh. The context is a checkout of KrasForge/Techne; the
# published image comes from that repository.
# 3.13 like the published image: it checks certificate chains more strictly than 3.12.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN apt-get update -q && apt-get install -yq --no-install-recommends bubblewrap git && rm -rf /var/lib/apt/lists/*
RUN pip install uv==0.8.22
COPY . /src
# The locked dependencies, installed into the image's own Python: Bubblewrap mounts /usr.
RUN cd /src && uv export --locked --no-dev --no-emit-project -o /tmp/req.txt -q && uv pip install --system -r /tmp/req.txt --no-deps /src
# Where the published image has them.
COPY profiles /usr/share/techne/profiles
RUN useradd --uid 1000 --create-home techne
USER 1000
