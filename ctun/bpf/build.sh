#!/bin/bash
# Build the cgroup-connect BPF object that the ctun-agent embeds.
#
# Output: ctun/agent/internal/bpf/connect.bpf.o
#
# Requires: clang (>= 12) and Linux kernel UAPI headers reachable through the
# default include path. If your build host is macOS or otherwise lacks Linux
# headers, point KERNEL_HEADERS at a checkout that contains
# `include/uapi/linux/bpf.h` (e.g. the kernel source under `kernel/source.tar.xz`
# extracted, or a host with linux-libc-dev installed).
#
# This script is intentionally a thin wrapper. It is invoked by the Makefile
# `ctun-bpf` target; the resulting object is consumed by the Go agent via
# `go:embed`.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="${here}/connect.bpf.c"
out_dir="$(cd "${here}/../agent/internal/bpf" && pwd)"
out="${out_dir}/connect.bpf.o"

mkdir -p "${out_dir}"

CLANG="${CLANG:-clang}"
ARCH="${BPF_ARCH:-arm64}"
TARGET_BPF="${BPF_TARGET:-bpf}"

include_args=()
if [[ -n "${KERNEL_HEADERS:-}" ]]; then
	include_args+=("-I" "${KERNEL_HEADERS}/include")
	include_args+=("-I" "${KERNEL_HEADERS}/include/uapi")
fi
if [[ -n "${LIBBPF_INCLUDE:-}" ]]; then
	include_args+=("-I" "${LIBBPF_INCLUDE}")
fi

# clang with -target bpf doesn't have a default asm/ include path, so the
# linux UAPI headers fail on `#include <asm/types.h>`. Pull the multi-arch
# include dir into search path when present.
host_machine="$(uname -m)"
case "${host_machine}" in
	aarch64|arm64) gnu_triple="aarch64-linux-gnu" ;;
	x86_64)        gnu_triple="x86_64-linux-gnu" ;;
	*)             gnu_triple="" ;;
esac
if [[ -n "${gnu_triple}" && -d "/usr/include/${gnu_triple}" ]]; then
	include_args+=("-I" "/usr/include/${gnu_triple}")
fi

"${CLANG}" \
	-target "${TARGET_BPF}" \
	-D__TARGET_ARCH_${ARCH} \
	-O2 -g -Wall \
	"${include_args[@]}" \
	-c "${src}" \
	-o "${out}"

echo "wrote ${out}"
