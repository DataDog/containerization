FROM ubuntu:focal

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    autoconf \
    bc \
    binutils-multiarch \
    binutils-aarch64-linux-gnu \
    bison \
    clang \
    dwarves \
    flex \
    gcc \
    xz-utils \
    gcc-aarch64-linux-gnu \
    git \
    libbpf-dev \
    libncurses-dev \
    linux-libc-dev \
    llvm \
    make \
    openssl \
    python-is-python3 \
&&  apt-get clean \
&&  rm -rf /var/lib/apt/lists/*

COPY sources.list /etc/apt/sources.list

RUN dpkg --add-architecture arm64 \
&&  apt-get update \
&&  apt-get install -y \
    libelf-dev:arm64 \
    uuid-dev:arm64 \
    libblkid-dev:arm64 \
    zlib1g-dev:arm64 \
    pkg-config \
    e2fsprogs \
    curl \
&&  apt-get clean \
&&  rm -rf /var/lib/apt/lists/*