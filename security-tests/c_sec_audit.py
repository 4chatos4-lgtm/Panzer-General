#!/usr/bin/env python3
"""
Auditor estático defensivo (CERT C / CWE) para archivos C reconstruidos en decompiled/.
- Escanea patrones de riesgo (copias sin límite, E/S de archivos, desbordamientos de enteros,
  punteros nulos, fugas de handles GDI/WinG/archivo, variables sin inicializar, aritmética de punteros).
- Distingue entre artefactos del pseudocódigo de zword y patrones reales heredados del binario Win32 de 1996.
- Ejecuta GCC 15 cc1 con flags estrictos (-Wall -Wextra -Wpedantic -Wconversion -Wformat=2 -Wshadow)
  y -fanalyzer (análisis estático con etiquetas CWE) sobre wrappers compilables.
"""

import glob
import json
import os
import re
import subprocess
import sys

CC1 = "/usr/libexec/gcc/x86_64-linux-gnu/15/cc1"

# Reglas CERT C / CWE con clasificación de origen (win32-1996 vs zword-artifact)
RULES = [
    {
        "id": "STR-01",
        "cwe": "CWE-120 / CWE-787",
        "cert": "STR31-C / STR32-C",
        "severity": "Alta",
        "origin": "Win32-1996",
        "title": "Copia/concatenación de cadena sin límite explícito",
        "pattern": re.compile(r"\b(?:wing_imp_|pg_imp_)?(strcpy|strcat|lstrcpyA?|lstrcatA?|gets|sprintf|vsprintf|wsprintfA?)(?:_sub)?\s*\("),
    },
    {
        "id": "STR-02",
        "cwe": "CWE-120 / CWE-170",
        "cert": "STR32-C",
        "severity": "Media",
        "origin": "Win32-1996",
        "title": "Uso de strncpy/strncat (posible ausencia de terminador NUL)",
        "pattern": re.compile(r"\b(strncpy|strncat|lstrcpynA?)\s*\("),
    },
    {
        "id": "FMT-01",
        "cwe": "CWE-134",
        "cert": "FIO30-C",
        "severity": "Media",
        "origin": "Win32-1996",
        "title": "Función de formato (verificar literal de formato y longitud destino)",
        "pattern": re.compile(r"\b(?:wing_imp_|pg_imp_)?(sprintf|vsprintf|wsprintfA?|printf|fprintf|snprintf|pg_debug_printf)(?:_sub)?\s*\("),
    },
    {
        "id": "MEM-01",
        "cwe": "CWE-119 / CWE-787",
        "cert": "ARR38-C",
        "severity": "Media",
        "origin": "Win32-1996",
        "title": "Operación de bloque de memoria (memcpy/memmove/memset/RtlMoveMemory)",
        "pattern": re.compile(r"\b(memcpy|memmove|memset|CopyMemory|MoveMemory|ZeroMemory)\s*\("),
    },
    {
        "id": "ALLOC-01",
        "cwe": "CWE-476 / CWE-401",
        "cert": "MEM30-C / MEM31-C",
        "severity": "Alta",
        "origin": "Win32-1996",
        "title": "Asignación de memoria dinámica (verificar NULL, overflow de tamaño y liberación)",
        "pattern": re.compile(r"\b(?:wing_imp_|pg_imp_)?(malloc|calloc|realloc|GlobalAlloc|LocalAlloc|VirtualAlloc|HeapAlloc|pg_alloc_array)\s*\("),
    },
    {
        "id": "IO-01",
        "cwe": "CWE-20 / CWE-252",
        "cert": "FIO34-C / ERR33-C",
        "severity": "Alta",
        "origin": "Win32-1996",
        "title": "Operación de E/S o configuración externa (validar retorno, tamaño y límites)",
        "pattern": re.compile(r"\b(?:wing_imp_|pg_imp_|hcl_)?(CreateFileA?|OpenFile|_lopen|_lread|_hread|_lwrite|_llseek|ReadFile|WriteFile|fopen|fread|fwrite|GetPrivateProfileStringA?|GetPrivateProfileIntA?|file_open|file_read|GetModuleFileNameA|GetSystemDirectoryA|GetObjectA|GetPaletteEntries|GetSystemPaletteEntries)(?:_sub)?\s*\("),
    },
    {
        "id": "HANDLE-01",
        "cwe": "CWE-404",
        "cert": "FIO42-C",
        "severity": "Media",
        "origin": "Win32-1996",
        "title": "Adquisición de handle GDI/WinG/WinMM/archivo (verificar liberación en todos los caminos)",
        "pattern": re.compile(r"\b(?:wing_imp_|pg_imp_)?(WinGCreateDC|WinGCreateBitmap|CreateCompatibleDC|CreateCompatibleBitmap|CreatePalette|CreateFontA?|GetDC|BeginPaint|CreateFileA?|OpenFile|waveOutOpen|mciSendCommandA?|mciSendStringA?|CreateSolidBrush)(?:_sub)?\s*\("),
    },
    {
        "id": "INT-01",
        "cwe": "CWE-190",
        "cert": "INT30-C / INT32-C",
        "severity": "Media",
        "origin": "Win32-1996",
        "title": "Aritmética de tamaño/stride/índice potencialmente expuesta a desbordamiento entero",
        "pattern": re.compile(r"(\bbiWidth\b|\bbiHeight\b|\bwidth\b|\bheight\b|\bstride\b|\bpitch\b|\bcount\b|\bnum_?\w*\b|\braw_stride\b|\bsupp_half\b|\bsuppression\b).{0,35}(\*|<<|\+|-|\(int16_t\))"),
    },
    {
        "id": "PTR-01",
        "cwe": "CWE-704 / CWE-843",
        "cert": "EXP36-C / EXP39-C",
        "severity": "Baja/Artefacto",
        "origin": "zword-artifact",
        "title": "Aritmética de punteros por desplazamiento crudo o cast directo de dirección (artefacto típico de decompilación)",
        "pattern": re.compile(r"(\*\s*\([^)]+\*\)\s*\([^)]*\+\s*0x[0-9a-fA-F]+\)|\(\s*(uint|int|BYTE|WORD|DWORD|char|void)\w*\s*\*\s*\)\s*0x[0-9a-fA-F]{5,}|\*\(void\s*\*const\s*\*\)|\(int32_t\)\(uintptr_t\)|\(void\s*\*\)\(uintptr_t\))"),
    },
    {
        "id": "ZWORD-01",
        "cwe": "N/A (Calidad de reconstrucción)",
        "cert": "N/A",
        "severity": "Info/Artefacto",
        "origin": "zword-artifact",
        "title": "Marcador o símbolo no resuelto típico de pseudocódigo decompilado (sub_, FUN_, g_0x, TODO, UNRESOLVED, __unknown)",
        "pattern": re.compile(r"\b(sub_[0-9a-fA-F]+|FUN_[0-9a-fA-F]+|g_[0-9a-fA-F]{6,}|__unknown\w*|UNRESOLVED|FIXME|TODO)\b"),
    },
]


def strip_comments_keep_lines(text: str) -> list[str]:
    """Elimina comentarios de bloque y línea preservando el número de línea."""
    # Reemplazar comentarios /* ... */ conservando saltos de línea
    def repl(m):
        return "\n" * m.group(0).count("\n")
    no_block = re.sub(r"/\*.*?\*/", repl, text, flags=re.S)
    lines = []
    for line in no_block.splitlines():
        line = re.sub(r"//.*", "", line)
        lines.append(line)
    return lines


def scan_file(path: str) -> dict:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    raw_lines = raw.splitlines()
    code_lines = strip_comments_keep_lines(raw)

    findings = []
    for idx, code in enumerate(code_lines, start=1):
        if not code.strip():
            continue
        for rule in RULES:
            if rule["pattern"].search(code):
                findings.append({
                    "rule_id": rule["id"],
                    "cwe": rule["cwe"],
                    "cert": rule["cert"],
                    "severity": rule["severity"],
                    "origin": rule["origin"],
                    "title": rule["title"],
                    "line": idx,
                    "snippet": raw_lines[idx - 1].strip()[:140],
                })

    # Conteo de adquisiciones vs liberaciones de handles para detectar desequilibrios
    code_joined = "\n".join(code_lines)
    handle_balance = {
        "WinGCreateDC": len(re.findall(r"\bWinGCreateDC\s*\(", code_joined)),
        "WinGCreateBitmap": len(re.findall(r"\bWinGCreateBitmap\s*\(", code_joined)),
        "CreateCompatibleDC": len(re.findall(r"\bCreateCompatibleDC\s*\(", code_joined)),
        "CreatePalette": len(re.findall(r"\bCreatePalette\s*\(", code_joined)),
        "DeleteDC": len(re.findall(r"\bDeleteDC\s*\(", code_joined)),
        "DeleteObject": len(re.findall(r"\bDeleteObject\s*\(", code_joined)),
        "CreateFile_or_OpenFile": len(re.findall(r"\b(CreateFileA?|OpenFile|_lopen|fopen)\s*\(", code_joined)),
        "CloseHandle_or_lclose": len(re.findall(r"\b(CloseHandle|_lclose|fclose)\s*\(", code_joined)),
        "GlobalAlloc_or_malloc": len(re.findall(r"\b(GlobalAlloc|LocalAlloc|malloc|calloc|VirtualAlloc)\s*\(", code_joined)),
        "GlobalFree_or_free": len(re.findall(r"\b(GlobalFree|LocalFree|free|VirtualFree)\s*\(", code_joined)),
    }

    return {
        "file": os.path.basename(path),
        "path": path,
        "total_lines": len(raw_lines),
        "findings": findings,
        "handle_balance": handle_balance,
    }


def run_cc1_strict(c_path: str, include_dirs: list[str], extra_flags: list[str] | None = None) -> dict:
    """Ejecuta GCC 15 cc1 en modo solo-análisis sintáctico + warnings estrictos + -fanalyzer."""
    cmd = [
        CC1,
        "-quiet",
        "-fsyntax-only",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Wconversion",
        "-Wformat=2",
        "-Wshadow",
        "-Wnull-dereference",
        "-Wuninitialized",
        "-Warray-bounds=2",
        "-Wcast-align=strict",
        "-fanalyzer",
        "-o", "/dev/null",
    ]
    for inc in include_dirs:
        cmd.extend(["-isystem", inc])
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.append(c_path)

    proc = subprocess.run(cmd, capture_output=True, text=True)
    stderr = proc.stderr.strip()
    warnings = [l for l in stderr.splitlines() if ": warning:" in l]
    errors = [l for l in stderr.splitlines() if ": error:" in l]
    analyzer_cwe = [l for l in stderr.splitlines() if "[CWE-" in l or "[-Wanalyzer-" in l]
    return {
        "file": os.path.basename(c_path),
        "returncode": proc.returncode,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "analyzer_cwe_count": len(analyzer_cwe),
        "stderr": stderr,
    }


def main():
    args = sys.argv[1:]
    if not args:
        print("Uso: c_sec_audit.py <dir_o_archivo.c> [--cc1-check <inc_dir>] [--json]")
        sys.exit(1)

    target = args[0]
    cc1_inc = None
    as_json = "--json" in args
    if "--cc1-check" in args:
        i = args.index("--cc1-check")
        cc1_inc = args[i + 1]

    if os.path.isdir(target):
        files = sorted(glob.glob(os.path.join(target, "*.c")) + glob.glob(os.path.join(target, "*.h")))
    else:
        files = [target]

    results = []
    for f in files:
        res = scan_file(f)
        if cc1_inc is not None and f.endswith(".c"):
            res["cc1"] = run_cc1_strict(f, [cc1_inc])
        results.append(res)

    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return

    for r in results:
        print(f"=== {r['file']} ({r['total_lines']} líneas) ===")
        by_rule = {}
        for item in r["findings"]:
            by_rule.setdefault(item["rule_id"], []).append(item)
        print(f"  Total coincidencias de patrón: {len(r['findings'])}")
        for rid, items in sorted(by_rule.items()):
            sample = items[0]
            print(f"    [{rid}] ({sample['severity']} | {sample['origin']} | {sample['cwe']}): {len(items)}x - {sample['title']}")
        hb = r["handle_balance"]
        nonzero = {k: v for k, v in hb.items() if v > 0}
        if nonzero:
            print(f"  Balance de recursos: {nonzero}")
        if "cc1" in r:
            c = r["cc1"]
            print(f"  GCC 15 cc1 (-fanalyzer + strict): rc={c['returncode']} errors={c['error_count']} warnings={c['warning_count']} analyzer_cwe={c['analyzer_cwe_count']}")


if __name__ == "__main__":
    main()
