#!/usr/bin/env bash
set -euo pipefail

# Compila fuentes C a biblioteca compartida (.so) usando GCC 15 cc1 + as + ld
# con instrumentación -fsanitize=undefined (en los módulos bajo prueba)
# y vinculación contra libc.so.6 (sin requerir gcc driver ni libc6-dev).
#
# Uso: build_so.sh <salida.so> <archivo_bajo_prueba.c> [archivo2.c ...]

CC1="/usr/libexec/gcc/x86_64-linux-gnu/15/cc1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_SO="$1"
shift

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

OBJS=()

# 1. Compilar runtimes (sin -fsanitize=undefined para evitar recursión en handlers)
for rt in "$SCRIPT_DIR/ubsan_rt.c" "$SCRIPT_DIR/mem_guard_rt.c"; do
    base="$(basename "$rt" .c)"
    "$CC1" -quiet -fPIC -O2 -Wall -Wextra -I"$SCRIPT_DIR" -isystem "$SCRIPT_DIR/include" \
        "$rt" -o "$TMPDIR/${base}.s"
    as "$TMPDIR/${base}.s" -o "$TMPDIR/${base}.o"
    OBJS+=("$TMPDIR/${base}.o")
done

# 2. Compilar módulos bajo prueba con -fsanitize=undefined y -g
idx=0
for src in "$@"; do
    base="$(basename "$src" .c)_${idx}"
    "$CC1" -quiet -fPIC -O0 -g -fsanitize=undefined -Wall -Wextra \
        -I"$SCRIPT_DIR" -isystem "$SCRIPT_DIR/include" \
        "$src" -o "$TMPDIR/${base}.s"
    as "$TMPDIR/${base}.s" -o "$TMPDIR/${base}.o"
    OBJS+=("$TMPDIR/${base}.o")
    idx=$((idx + 1))
done

ld -shared -o "$OUT_SO" "${OBJS[@]}" /usr/lib/x86_64-linux-gnu/libc.so.6
echo "Built $OUT_SO successfully."
