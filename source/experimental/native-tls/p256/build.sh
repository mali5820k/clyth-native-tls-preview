#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: build.sh SDK/bin/clythc OUT' >&2; exit 2; }
compiler=$(realpath "$1")
src=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$2")
mkdir -p "$out"
cd "$out"
"$compiler" build-module "$src" --name p256 -o p256.cmod
ar p p256.cmod unit.o > p256.o
for app in peer field ephemeral; do
    "$compiler" build "$src/tests/$app.clyth" --module "p256=$out/p256.cmod" -o "$app" --emit-llvm "$app.ll"
done
