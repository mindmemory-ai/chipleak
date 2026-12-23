#ifndef POWER_HOOK_H
#define POWER_HOOK_H

#include "power_config.h"
#include <stdint.h>

static inline int power_session_active(void) {
    return 0;
}

static inline int power_session_begin(uint8_t algo, uint8_t op, uint32_t expected) {
    (void)algo;
    (void)op;
    (void)expected;
    return 0;
}

static inline void power_set_budget(uint32_t nsamples) {
    (void)nsamples;
}

static inline void power_op_begin(int op_count, uint8_t* order) {
    (void)op_count;
    (void)order;
}

static inline void power_emit_sbox(uint8_t sbox_out) {
    (void)sbox_out;
}

static inline void power_emit_weight(int template_id, int weight) {
    (void)template_id;
    (void)weight;
}

static inline void power_emit_idle(int cycles) {
    (void)cycles;
}

static inline void power_finish(void) {
}

#endif /* POWER_HOOK_H */
