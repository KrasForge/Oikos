# Throwaway image for tests/cluster/app-laplace.sh. The context is a checkout of KrasForge/Laplace;
# the published image comes from that repository.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS build
RUN apt-get update -q && apt-get install -yq --no-install-recommends build-essential nasm musl-tools
COPY . /src
RUN cd /src && make -j4 && nm build/user/heisenbug.elf > build/heisenbug.sym

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN apt-get update -q && apt-get install -yq --no-install-recommends qemu-system-x86 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/tools /opt/laplace/tools
COPY --from=build /src/build/laplace.elf /src/build/rootfs.cpio /src/build/heisenbug.sym /opt/laplace/build/
RUN useradd --uid 1000 laplace
USER 1000
