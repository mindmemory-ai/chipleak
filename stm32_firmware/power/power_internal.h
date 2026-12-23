#ifndef POWER_INTERNAL_H
#define POWER_INTERNAL_H

#include "power_hook.h"

typedef struct {
    uint64_t state;
    uint64_t inc;
} Pcg32;

void pcg_seed(Pcg32* rng, uint32_t seed);
uint32_t pcg_next(Pcg32* rng);
int32_t pcg_gauss_q15(Pcg32* rng);

Pcg32* power_mask_rng(void);
Pcg32* power_noise_rng(void);
void power_rng_reseed(uint32_t mask_seed, uint32_t noise_seed);

void power_append_raw(int32_t lsb);
uint16_t power_condition(int16_t* samples, uint32_t count, uint32_t index0);

#endif
