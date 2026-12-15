#!/usr/bin/env bash
# Build the Tier VI F-chain shared library used by field_bridge.py.
#
# Why this script exists: the in-tree build/ cache can be stale or carry a
# CMakeCache from another path (e.g. the USB copy), which silently links an
# OLD libtier_vi_lib.a. A stale lib reproduces the pre-fix `S = 0` collapse
# (sparse_J huge, x_hat_norm 0, recon_rel_error 1.0) even though the source is
# patched. Always build out-of-tree and copy the fresh artifact.
set -euo pipefail

SRC="${SPORE_CODE_DIR:-/home/jg/spore/spore_code}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$HERE/build"

cmake -S "$SRC" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD" --target spore_tier_vi -j
cp "$BUILD/libspore_tier_vi.so" "$HERE/libspore_step.so"
echo "built $HERE/libspore_step.so"
