#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: build.sh SDK/bin/clythc TLS_MODULE_DIR OUT' >&2; exit 2; }
compiler=$(realpath "$1")
sdk=$(dirname "$(dirname "$compiler")")
modules=$(realpath "$2")
out=$(realpath -m "$3")
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
cd "$out"
export ZIG_GLOBAL_CACHE_DIR="$out/.build/zig-global" ZIG_LOCAL_CACHE_DIR="$out/.build/zig-local"
bindings=()
objects=()
for m in sha256 tlskeys x509; do
    bindings+=(--module "$m=$modules/$m.cmod")
    ar p "$modules/$m.cmod" unit.o > "$m.o"
    objects+=("$m.o")
done
"$compiler" build-module "$src" --name rsasecret "${bindings[@]}" -o rsasecret.cmod
"$compiler" build-module "$src/osabi" --name rsaos -o rsaos.cmod
"$compiler" build "$src/tests/sign.clyth" "${bindings[@]}" --module rsasecret=rsasecret.cmod -o sign
"$compiler" build "$src/tests/verify-signature.clyth" "${bindings[@]}" -o verify-signature
"$compiler" build "$src/tests/power.clyth" "${bindings[@]}" --module rsasecret=rsasecret.cmod --emit-llvm power.ll -o power
"$compiler" build "$src/service/serve.clyth" "${bindings[@]}" --module rsasecret=rsasecret.cmod --module rsaos=rsaos.cmod     --emit-llvm service.ll -o .fallback-core
python3 -B "$src/osabi/check-contract.py" service.ll
ar p rsasecret.cmod unit.o > rsasecret.o
ar p rsaos.cmod unit.o > rsaos.o
wrap=()
for op in rsaPrivateOctet rsaKeyExtent rsaNowDecimal rsaArmDeadline; do
    wrap+=(--redefine-sym "k.result.rsaos.$op=rsaos.fallback.$op")
done
objcopy "${wrap[@]}" rsaos.o rsaos-fallback.o
"$sdk/libexec/zig-c.sh" -O2 -g0 -Wall -Wextra -Werror -c "$src/osabi/descriptor.c" -o descriptor.o
"$sdk/libexec/zig-c.sh" -O2 -g0 -Wno-override-module -c "$src/osabi/scalars.ll" -o scalars.o
"$sdk/libexec/zig-c.sh" -g0 -s -Wno-override-module -Wl,--gc-sections service.ll     "$sdk/lib/platform.o" "$sdk/lib/standard.o" "${objects[@]}" rsasecret.o rsaos-fallback.o scalars.o descriptor.o     "$sdk/lib/allocator.o" -o rsa-signer-core
cp .fallback-core.licenses.json rsa-signer-core.licenses.json
"$sdk/libexec/zig-c.sh" -O2 -g0 -s -Wall -Wextra -Werror "$src/osabi/launcher.c" "$sdk/lib/allocator.o" -o rsa-signer
python3 -B "$sdk/libexec/notices.py" "$sdk/ExternalLicenses.json" rsa-signer.licenses.json
"$sdk/libexec/audit_no_gnu_abi.sh" rsa-signer
"$sdk/libexec/audit_no_gnu_abi.sh" rsa-signer-core
