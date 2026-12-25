#!/usr/bin/env python3
"""
Compila y ejecuta todas las suites de verificación estática y dinámica (UBSan + Guard-Page MemGuard)
sobre la versión endurecida en hardened/*.c.

Requisitos estrictos para aprobar (exit code 0):
- 0 errores y 0 warnings en GCC 15 cc1 (-Wall -Wextra -Wpedantic -Wconversion -Wformat=2
  -Wshadow -Wnull-dereference -Wuninitialized -Warray-bounds=2 -Wcast-align=strict -fanalyzer).
- 0 fallos de compilación/enlace con -fsanitize=undefined -g.
- 0 regresiones funcionales, 0 traps UBSan, 0 faults SIGSEGV/guard-page, 0 overflows y
  0 fugas de memoria/handles en las 3 suites endurecidas.
"""

import ctypes
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
HARDENED = os.path.abspath(os.path.join(ROOT, "..", "hardened"))
INC_DIR = os.path.join(ROOT, "include")
BUILD_SH = os.path.join(ROOT, "build_so.sh")
OUT_DIR = os.path.join(ROOT, "build_hardened")
CC1 = "/usr/libexec/gcc/x86_64-linux-gnu/15/cc1"

SUITES = [
    ("wing32_api",      "wing32_api.c",       "test_hardened_wing32_api.c",      "run_hardened_wing32_tests"),
    ("winmain_loop",    "winmain_and_loop.c", "test_hardened_winmain_loop.c",    "run_hardened_winmain_tests"),
    ("game_subsystems", "game_subsystems.c",  "test_hardened_game_subsystems.c", "run_hardened_subsystems_tests"),
]


def check_cc1_strict(src_path: str) -> tuple[bool, str]:
    cmd = [
        CC1, "-quiet", "-fsyntax-only", "-O2",
        "-Wall", "-Wextra", "-Wpedantic", "-Wconversion", "-Wformat=2",
        "-Wshadow", "-Wnull-dereference", "-Wuninitialized",
        "-Warray-bounds=2", "-Wcast-align=strict", "-fanalyzer",
        "-o", "/dev/null",
        "-isystem", INC_DIR,
        src_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    out = res.stderr.strip()
    ok = (res.returncode == 0 and out == "")
    return ok, out


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    only = set(sys.argv[1:]) if len(sys.argv) > 1 else None
    failed = 0

    for name, hard_file, test_file, entry_fn in SUITES:
        if only and name not in only:
            continue
        hard_path = os.path.join(HARDENED, hard_file)
        test_path = os.path.join(ROOT, test_file)
        so_path = os.path.join(OUT_DIR, f"libhardened_{name}.so")

        if not os.path.exists(hard_path):
            print(f"[SKIP/FAIL] Falta {hard_path}")
            failed += 1
            continue

        print(f"\n>>> [ESTATICO] GCC 15 cc1 estricto + -fanalyzer sobre hardened/{hard_file} ...")
        ok_static, diag = check_cc1_strict(hard_path)
        if not ok_static:
            print(f"[FAIL-STATIC] hardened/{hard_file} tiene errores o warnings:\n{diag}", file=sys.stderr)
            failed += 1
        else:
            print(f"[PASS-STATIC] hardened/{hard_file}: 0 errores, 0 warnings.")

        print(f">>> [DINAMICO] Compilando suite endurecida '{name}' con -fsanitize=undefined -g ...")
        res = subprocess.run([BUILD_SH, so_path, hard_path, test_path], capture_output=True, text=True)
        if res.stdout.strip():
            print(res.stdout.strip())
        if res.stderr.strip():
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0:
            print(f"[FAIL-BUILD] Fallo compilando suite endurecida '{name}' (rc={res.returncode})")
            failed += 1
            continue

        lib = ctypes.CDLL(so_path)
        fn = getattr(lib, entry_fn)
        fn.restype = ctypes.c_int
        rc = fn()
        if rc != 0:
            print(f"[FAIL-DYNAMIC] Suite endurecida '{name}' devolvio rc={rc}")
            failed += 1
        else:
            print(f"[PASS-DYNAMIC] Suite endurecida '{name}' paso al 100 %.")

    print(f"\n>>> Resultado global hardened: {failed} fallo(s).")
    sys.exit(failed)


if __name__ == "__main__":
    main()
