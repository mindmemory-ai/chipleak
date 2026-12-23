#include "power_internal.h"

static const int16_t SIN_Q15[256] = {
         0,    804,   1608,   2410,   3212,   4011,   4808,   5602,
      6393,   7179,   7962,   8739,   9512,  10278,  11039,  11793,
     12539,  13279,  14010,  14732,  15446,  16151,  16846,  17530,
     18204,  18868,  19519,  20159,  20787,  21403,  22005,  22594,
     23170,  23731,  24279,  24811,  25329,  25832,  26319,  26790,
     27245,  27683,  28105,  28510,  28898,  29268,  29621,  29956,
     30273,  30571,  30852,  31113,  31356,  31580,  31785,  31971,
     32137,  32285,  32412,  32521,  32609,  32678,  32728,  32757,
     32767,  32757,  32728,  32678,  32609,  32521,  32412,  32285,
     32137,  31971,  31785,  31580,  31356,  31113,  30852,  30571,
     30273,  29956,  29621,  29268,  28898,  28510,  28105,  27683,
     27245,  26790,  26319,  25832,  25329,  24811,  24279,  23731,
     23170,  22594,  22005,  21403,  20787,  20159,  19519,  18868,
     18204,  17530,  16846,  16151,  15446,  14732,  14010,  13279,
     12539,  11793,  11039,  10278,   9512,   8739,   7962,   7179,
      6393,   5602,   4808,   4011,   3212,   2410,   1608,    804,
         0,   -804,  -1608,  -2410,  -3212,  -4011,  -4808,  -5602,
     -6393,  -7179,  -7962,  -8739,  -9512, -10278, -11039, -11793,
    -12539, -13279, -14010, -14732, -15446, -16151, -16846, -17530,
    -18204, -18868, -19519, -20159, -20787, -21403, -22005, -22594,
    -23170, -23731, -24279, -24811, -25329, -25832, -26319, -26790,
    -27245, -27683, -28105, -28510, -28898, -29268, -29621, -29956,
    -30273, -30571, -30852, -31113, -31356, -31580, -31785, -31971,
    -32137, -32285, -32412, -32521, -32609, -32678, -32728, -32757,
    -32767, -32757, -32728, -32678, -32609, -32521, -32412, -32285,
    -32137, -31971, -31785, -31580, -31356, -31113, -30852, -30571,
    -30273, -29956, -29621, -29268, -28898, -28510, -28105, -27683,
    -27245, -26790, -26319, -25832, -25329, -24811, -24279, -23731,
    -23170, -22594, -22005, -21403, -20787, -20159, -19519, -18868,
    -18204, -17530, -16846, -16151, -15446, -14732, -14010, -13279,
    -12539, -11793, -11039, -10278,  -9512,  -8739,  -7962,  -7179,
     -6393,  -5602,  -4808,  -4011,  -3212,  -2410,  -1608,   -804
};

typedef struct {
    int64_t amp_lsb_q16;
    uint32_t freq_x10;
    uint32_t prob_q16;
} NoiseSrc;

static int32_t saturate(int32_t v, uint16_t* clips) {
    if (v > 32767) {
        (*clips)++;
        return 32767;
    }
    if (v < -32768) {
        (*clips)++;
        return -32768;
    }
    return v;
}

static int32_t sin_q15(uint32_t freq_x10, uint32_t t) {
    uint32_t idx;
    if (freq_x10 == 0) {
        return 32767;
    }
    idx = (uint32_t)(((uint64_t)freq_x10 * (uint64_t)t * 256ull) / 10000ull) & 255u;
    return SIN_Q15[idx];
}

static int32_t chip_delta(const NoiseSrc* src, uint32_t t) {
    int32_t s = sin_q15(src->freq_x10, t);
    int32_t g = pcg_gauss_q15(power_noise_rng());
    uint32_t toss = pcg_next(power_noise_rng());
    int32_t term;
    int64_t delta;

    /* 0.5*sin + 0.09*N(0,1). The 0.2 data-correlation term is omitted. */
    term = s / 2 + (int32_t)(((int64_t)g * 2949) / 32768);
    if (src->prob_q16 < 65536u && (toss >> 16) >= src->prob_q16) {
        return 0;
    }
    delta = src->amp_lsb_q16 * (int64_t)term;
    delta /= 65536;
    delta /= 32768;
    return (int32_t)delta;
}

static uint32_t prob_milli(uint32_t milli) {
    return (milli * 65536u) / 1000u;
}

static int64_t to_lsb_q16(int64_t mQ, int64_t combined_q) {
    return (mQ * combined_q / 1000) * 65536 / 100;
}

static void build_sources(NoiseSrc src[8]) {
    const PowerConfig* cfg = power_config_active();
    int64_t chip_q = cfg->chip_preset == 1 ? 1000 : 800;
    int64_t proc_q = 1200;
    int64_t freq_q = 720;
    int64_t volt_q = 1000;
    int64_t pow_q = 1000;
    int64_t arch_q = 1000;
    int flags = (cfg->protect_flags & 1) + ((cfg->protect_flags >> 1) & 1)
        + ((cfg->protect_flags >> 2) & 1);
    int64_t prot_q = 1000 + 200 * flags;
    int64_t prot2 = 1000;
    int64_t combined;
    int64_t v;
    int clock_on = (cfg->protect_flags & POWER_PROT_CLOCK) != 0;
    int power_on = (cfg->protect_flags & POWER_PROT_POWER) != 0;
    int dvfs_on = (cfg->protect_flags & POWER_PROT_DVFS) != 0;

    if (clock_on) prot2 = prot2 * 900 / 1000;
    if (power_on) prot2 = prot2 * 800 / 1000;
    if (dvfs_on) prot2 = prot2 * 850 / 1000;
    combined = chip_q * proc_q / 1000 * prot2 / 1000;

    v = 5000;
    v = v * proc_q / 1000 * volt_q / 1000 * volt_q / 1000 * pow_q / 1000;
    src[0].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[0].freq_x10 = 0;
    src[0].prob_q16 = 65536u;

    v = 15000;
    v = v * freq_q / 1000 * volt_q / 1000 * chip_q / 1000 * arch_q / 1000;
    src[1].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[1].freq_x10 = 720;
    src[1].prob_q16 = prob_milli(576);

    v = 8000;
    v = v * freq_q / 1000 * proc_q / 1000 * arch_q / 1000;
    src[2].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[2].freq_x10 = 360;
    src[2].prob_q16 = prob_milli(600);

    v = 12000;
    v = v * pow_q / 1000 * volt_q / 1000;
    src[3].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[3].freq_x10 = 10;
    src[3].prob_q16 = 65536u;

    v = clock_on ? -20000 : -5000;
    v = v * freq_q / 1000;
    if (clock_on) v = v * prot_q / 1000;
    src[4].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[4].freq_x10 = 72;
    src[4].prob_q16 = prob_milli(clock_on ? 600 : 200);

    v = power_on ? -35000 : -8000;
    v = v * pow_q / 1000;
    if (power_on) v = v * prot_q / 1000;
    src[5].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[5].freq_x10 = 10;
    src[5].prob_q16 = prob_milli(power_on ? 400 : 100);

    v = dvfs_on ? -25000 : -5000;
    v = v * freq_q / 1000;
    if (dvfs_on) v = v * prot_q / 1000;
    src[6].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[6].freq_x10 = 1;
    src[6].prob_q16 = prob_milli(dvfs_on ? 500 : 100);

    v = -18000;
    v = v * arch_q / 1000 * freq_q / 1000;
    src[7].amp_lsb_q16 = to_lsb_q16(v, combined);
    src[7].freq_x10 = 144;
    src[7].prob_q16 = prob_milli(250);
}

uint16_t power_condition(int16_t* samples, uint32_t count, uint32_t index0) {
    const PowerConfig* cfg = power_config_active();
    NoiseSrc src[8];
    uint16_t clips = 0;
    uint32_t i;
    int s;
    int use_chip = cfg->noise_model == POWER_NOISE_CHIP;
    int use_gauss = cfg->noise_model == POWER_NOISE_GAUSS;

    if (use_chip) {
        build_sources(src);
    }
    for (i = 0; i < count; i++) {
        int32_t v = (int32_t)samples[i] + POWER_BASE_LSB;
        if (use_gauss) {
            int32_t g = pcg_gauss_q15(power_noise_rng());
            v += (int32_t)(((int64_t)g * cfg->noise_std_x10) / 32768);
        } else if (use_chip) {
            for (s = 0; s < 8; s++) {
                v += chip_delta(&src[s], index0 + i);
            }
        }
        samples[i] = (int16_t)saturate(v, &clips);
    }
    return clips;
}
