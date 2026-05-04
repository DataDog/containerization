#!/bin/bash
# Copyright © 2026 Apple Inc. and the Containerization project authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -e

BTRFS_VERSION=6.14
BTRFS_URL="https://mirrors.edge.kernel.org/pub/linux/kernel/people/kdave/btrfs-progs/btrfs-progs-v${BTRFS_VERSION}.tar.xz"

echo "Downloading btrfs-progs v${BTRFS_VERSION}..."
mkdir -p /btrfs-build
curl -SsL "$BTRFS_URL" | tar -xJ -C /btrfs-build --strip-components=1

cd /btrfs-build

echo "Configuring btrfs-progs for arm64 static build..."
./configure \
    --host=aarch64-linux-gnu \
    --disable-documentation \
    --disable-convert \
    --disable-python \
    --disable-libudev \
    --disable-zstd \
    --disable-lzo \
    PKG_CONFIG="/bin/true" \
    BLKID_CFLAGS=" " \
    BLKID_LIBS="-lblkid" \
    BLKID_LIBS_STATIC="-lblkid" \
    UUID_CFLAGS=" " \
    UUID_LIBS="-luuid" \
    UUID_LIBS_STATIC="-luuid" \
    ZLIB_CFLAGS=" " \
    ZLIB_LIBS="-lz" \
    ZLIB_LIBS_STATIC="-lz" \
    CFLAGS="-static -I/usr/include/aarch64-linux-gnu" \
    LDFLAGS="-static -L/usr/lib/aarch64-linux-gnu"

echo "Building mkfs.btrfs..."
make -j$(($(nproc)-1)) mkfs.btrfs

cp mkfs.btrfs /kernel/mkfs.btrfs
echo "Built mkfs.btrfs successfully."
