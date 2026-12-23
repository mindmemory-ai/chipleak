#include "power_internal.h"

static int pop8(uint8_t v) {
    v = (uint8_t)(v - ((v >> 1) & 0x55));
    v = (uint8_t)((v & 0x33) + ((v >> 2) & 0x33));
    return (v + (v >> 4)) & 0x0F;
}

void power_op_begin(int op_count, uint8_t* order) {
    int i;
    const PowerConfig* cfg = power_config_active();
    for (i = 0; i < op_count; i++) {
        order[i] = (uint8_t)i;
    }
    if (!power_session_active() || !(cfg->cm_flags & POWER_CM_SHUFFLE)) {
        return;
    }
    for (i = op_count - 1; i > 0; i--) {
        uint32_t r = pcg_next(power_mask_rng()) % (uint32_t)(i + 1);
        uint8_t tmp = order[i];
        order[i] = order[r];
        order[r] = tmp;
    }
}

void power_emit_sbox(uint8_t sbox_out) {
    const PowerConfig* cfg = power_config_active();
    uint8_t leaked = sbox_out;
    int weight;
    int d;

    if (!power_session_active()) {
        return;
    }
    if (cfg->cm_flags & POWER_CM_MASK) {
        for (d = 0; d < cfg->mask_order; d++) {
            leaked ^= (uint8_t)pcg_next(power_mask_rng());
        }
    }
    weight = pop8(leaked);
    if (cfg->cm_flags & POWER_CM_HIDE) {
        weight = 8;
    }
    power_emit_weight(POWER_TPL_SBOX, weight);
}
