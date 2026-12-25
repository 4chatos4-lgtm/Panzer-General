#!/usr/bin/env python3
"""
Compila y ejecuta todas las suites de verificación dinámica (UBSan + Guard-Page MemGuard)
enlazando directamente contra los archivos reales de decompiled/*.c sin modificarlos.
"""

import ctypes
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DECOMPILED = os.path.abspath(os.path.join(ROOT, "..", "decompiled"))
BUILD_SH = os.path.join(ROOT, "build_so.sh")
OUT_DIR = os.path.join(ROOT, "build")

SUITES = [
    ("wing32_api",      "wing32_api.c",       "test_wing32_api.c",      "run_wing32_tests"),
    ("winmain_loop",    "winmain_and_loop.c", "test_winmain_loop.c",    "run_winmain_tests"),
    ("game_subsystems", "game_subsystems.c",  "test_game_subsystems.c", "run_subsystems_tests"),
]


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    failed = 0
    for name, decomp_file, test_file, entry_fn in SUITES:
        so_path = os.path.join(OUT_DIR, f"libtest_{name}.so")
        decomp_path = os.path.join(DECOMPILED, decomp_file)
        test_path = os.path.join(ROOT, test_file)

        print(f"\n>>> Compilando suite '{name}' ({decomp_file} + {test_file}) con -fsanitize=undefined -g ...")
        res = subprocess.run([BUILD_SH, so_path, decomp_path, test_path], capture_output=True, text=True)
        if res.stdout.strip():
            print(res.stdout.strip())
        if res.stderr.strip():
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0:
            print(f"[ERROR] Fallo compilando suite '{name}' (rc={res.returncode})")
            failed += 1
            continue

        lib = ctypes.CDLL(so_path)
        fn = getattr(lib, entry_fn)
        fn.restype = ctypes.c_int
        rc = fn()
        if rc != 0:
            failed += 1

    print(f"\n>>> Ejecución de suites finalizada (fallos de compilación/runner: {failed}).")
    sys.exit(failed)


if __name__ == "__main__":
    main()
