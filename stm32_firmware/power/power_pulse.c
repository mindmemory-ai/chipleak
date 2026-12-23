#include "power_internal.h"

typedef struct {
    uint8_t rise;
    uint8_t steady;
    uint8_t fall;
    uint8_t peak;
} PulseTpl;

static const PulseTpl templates[] = {
    {2, 3, 2, 15}, /* S-box */
    {3, 5, 3, 10}, /* MixColumns */
    {3, 4, 3, 20}, /* RSA square */
    {3, 4, 3, 25}, /* RSA multiply */
    {3, 4, 3, 15}, /* RSA reduce */
    {3, 4, 3, 20}, /* ECC/SM2 double */
    {3, 4, 3, 25}, /* ECC/SM2 add */
    {3, 4, 3, 15}, /* Dilithium poly */
};

static int32_t lerp(int32_t peak, int i, int n) {
    if (n <= 1) {
        return peak;
    }
    return peak * i / (n - 1);
}

void power_emit_weight(int template_id, int weight) {
    const PulseTpl* tpl;
    int32_t peak;
    int i;
    int used;

    if (!power_session_active()) {
        return;
    }
    if (template_id < 0 || template_id > POWER_TPL_POLY) {
        return;
    }
    if (weight < 0) {
        weight = -weight;
    }
    tpl = &templates[template_id];
    peak = (int32_t)tpl->peak * (int32_t)weight * 10;
    used = 0;
    for (i = 0; i < tpl->rise; i++) {
        power_append_raw(lerp(peak, i, tpl->rise));
        used++;
    }
    for (i = 0; i < tpl->steady; i++) {
        power_append_raw(peak);
        used++;
    }
    for (i = 0; i < tpl->fall; i++) {
        power_append_raw(lerp(peak, tpl->fall - 1 - i, tpl->fall));
        used++;
    }
    while (used < POWER_SAMPLES_PER_CYCLE) {
        power_append_raw(0);
        used++;
    }
}

void power_emit_idle(int cycles) {
    int n;
    int i;
    if (!power_session_active() || cycles <= 0) {
        return;
    }
    n = cycles * POWER_SAMPLES_PER_CYCLE;
    for (i = 0; i < n; i++) {
        power_append_raw(0);
    }
}
