/**
 * @file ubsan_rt.c
 * @brief Runtime mínimo portable de UndefinedBehaviorSanitizer (UBSan) para GCC 15.
 *
 * @details Captura los *traps* emitidos por `cc1 -fsanitize=undefined` registrando archivo,
 * línea, columna y tipo de comportamiento indefinido sin abortar el proceso, permitiendo que
 * todas las suites defensivas completen su ejecución y reporten los hallazgos.
 */

#include "include/mini_libc.h"

/** @brief Ubicación fuente emitida por la instrumentación UBSan de GCC. */
struct ubsan_source_location {
    const char *filename;
    uint32_t    line;
    uint32_t    column;
};

/** @brief Descriptor de tipo C emitido por el compilador para diagnósticos UBSan. */
struct ubsan_type_descriptor {
    uint16_t type_kind;
    uint16_t type_info;
    char     type_name[1];
};

struct ubsan_overflow_data {
    struct ubsan_source_location loc;
    const struct ubsan_type_descriptor *type;
};

struct ubsan_shift_data {
    struct ubsan_source_location loc;
    const struct ubsan_type_descriptor *lhs_type;
    const struct ubsan_type_descriptor *rhs_type;
};

struct ubsan_oob_data {
    struct ubsan_source_location loc;
    const struct ubsan_type_descriptor *array_type;
    const struct ubsan_type_descriptor *index_type;
};

struct ubsan_type_mismatch_v1_data {
    struct ubsan_source_location loc;
    const struct ubsan_type_descriptor *type;
    unsigned char log_alignment;
    unsigned char type_check_kind;
};

struct ubsan_pointer_overflow_data {
    struct ubsan_source_location loc;
};

struct ubsan_nonnull_arg_data {
    struct ubsan_source_location loc;
    struct ubsan_source_location attr_loc;
    int arg_index;
};

struct ubsan_invalid_value_data {
    struct ubsan_source_location loc;
    const struct ubsan_type_descriptor *type;
};

static int g_ubsan_count = 0;

/**
 * @brief Devuelve el contador acumulado de eventos UBSan capturados.
 * @return Número de eventos registrados desde el último `ubsan_reset_count`.
 */
int ubsan_get_count(void) {
    return g_ubsan_count;
}

/** @brief Reinicia a cero el contador global de eventos UBSan. */
void ubsan_reset_count(void) {
    g_ubsan_count = 0;
}

/**
 * @brief Registra e imprime por `stderr` un diagnóstico UBSan con ubicación exacta.
 * @param kind Nombre del tipo de comportamiento indefinido detectado.
 * @param loc Ubicación en código fuente (archivo, línea, columna) o `NULL`.
 * @param detail Cadena con valores y contexto adicional.
 */
static void ubsan_log(const char *kind, const struct ubsan_source_location *loc, const char *detail) {
    g_ubsan_count++;
    const char *file = (loc && loc->filename) ? loc->filename : "<unknown>";
    uint32_t line = loc ? loc->line : 0;
    uint32_t col  = loc ? loc->column : 0;
    fprintf(stderr, "[UBSAN] %s:%u:%u: %s (%s)\n", file, line, col, kind, detail ? detail : "");
    fflush(stderr);
}

/** @brief Handler UBSan para desbordamiento en suma de enteros con signo. */
void __ubsan_handle_add_overflow(struct ubsan_overflow_data *data, uintptr_t lhs, uintptr_t rhs) {
    char buf[128];
    snprintf(buf, sizeof(buf), "lhs=%ld rhs=%ld type=%s", (long)lhs, (long)rhs,
             (data && data->type) ? data->type->type_name : "?");
    ubsan_log("signed-integer-add-overflow", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desbordamiento en resta de enteros con signo. */
void __ubsan_handle_sub_overflow(struct ubsan_overflow_data *data, uintptr_t lhs, uintptr_t rhs) {
    char buf[128];
    snprintf(buf, sizeof(buf), "lhs=%ld rhs=%ld type=%s", (long)lhs, (long)rhs,
             (data && data->type) ? data->type->type_name : "?");
    ubsan_log("signed-integer-sub-overflow", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desbordamiento en multiplicación de enteros con signo. */
void __ubsan_handle_mul_overflow(struct ubsan_overflow_data *data, uintptr_t lhs, uintptr_t rhs) {
    char buf[128];
    snprintf(buf, sizeof(buf), "lhs=%ld rhs=%ld type=%s", (long)lhs, (long)rhs,
             (data && data->type) ? data->type->type_name : "?");
    ubsan_log("signed-integer-mul-overflow", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desbordamiento en negación (p. ej. `-INT32_MIN`). */
void __ubsan_handle_negate_overflow(struct ubsan_overflow_data *data, uintptr_t old_val) {
    char buf[96];
    snprintf(buf, sizeof(buf), "val=%ld", (long)old_val);
    ubsan_log("negate-overflow", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para división por cero o `INT_MIN / -1`. */
void __ubsan_handle_divrem_overflow(struct ubsan_overflow_data *data, uintptr_t lhs, uintptr_t rhs) {
    char buf[96];
    snprintf(buf, sizeof(buf), "lhs=%ld rhs=%ld", (long)lhs, (long)rhs);
    ubsan_log("divrem-overflow/div-by-zero", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desplazamientos de bits fuera de rango. */
void __ubsan_handle_shift_out_of_bounds(struct ubsan_shift_data *data, uintptr_t lhs, uintptr_t rhs) {
    char buf[96];
    snprintf(buf, sizeof(buf), "lhs=0x%lx shift=%ld", (unsigned long)lhs, (long)rhs);
    ubsan_log("shift-out-of-bounds", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para accesos de índice fuera de límites de array. */
void __ubsan_handle_out_of_bounds(struct ubsan_oob_data *data, uintptr_t index) {
    char buf[128];
    snprintf(buf, sizeof(buf), "index=%ld array=%s", (long)index,
             (data && data->array_type) ? data->array_type->type_name : "?");
    ubsan_log("array-out-of-bounds", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desreferencia nula, puntero desalineado u objeto insuficiente. */
void __ubsan_handle_type_mismatch_v1(struct ubsan_type_mismatch_v1_data *data, uintptr_t ptr) {
    char buf[160];
    const char *reason = (ptr == 0) ? "null-pointer-deref" : "misaligned-or-insufficient-object";
    snprintf(buf, sizeof(buf), "%s ptr=0x%lx align=%u type=%s", reason, (unsigned long)ptr,
             data ? (1U << data->log_alignment) : 0U,
             (data && data->type) ? data->type->type_name : "?");
    ubsan_log("type-mismatch-v1", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para desbordamiento en aritmética de punteros. */
void __ubsan_handle_pointer_overflow(struct ubsan_pointer_overflow_data *data, uintptr_t base, uintptr_t result) {
    char buf[128];
    snprintf(buf, sizeof(buf), "base=0x%lx result=0x%lx", (unsigned long)base, (unsigned long)result);
    ubsan_log("pointer-overflow", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para argumento `NULL` en parámetro declarado `nonnull`. */
void __ubsan_handle_nonnull_arg(struct ubsan_nonnull_arg_data *data) {
    char buf[64];
    snprintf(buf, sizeof(buf), "arg_index=%d", data ? data->arg_index : -1);
    ubsan_log("nonnull-argument-is-null", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para carga de valores inválidos en `bool` o `enum`. */
void __ubsan_handle_load_invalid_value(struct ubsan_invalid_value_data *data, uintptr_t val) {
    char buf[64];
    snprintf(buf, sizeof(buf), "val=0x%lx", (unsigned long)val);
    ubsan_log("load-invalid-value", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para dimensión de VLA no positiva. */
void __ubsan_handle_vla_bound_not_positive(struct ubsan_overflow_data *data, uintptr_t bound) {
    char buf[64];
    snprintf(buf, sizeof(buf), "bound=%ld", (long)bound);
    ubsan_log("vla-bound-not-positive", data ? &data->loc : NULL, buf);
}

/** @brief Handler UBSan para ejecución de `__builtin_unreachable()`. */
void __ubsan_handle_builtin_unreachable(struct ubsan_pointer_overflow_data *data) {
    ubsan_log("builtin-unreachable", data ? &data->loc : NULL, "");
}
