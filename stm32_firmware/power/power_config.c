#include "power_internal.h"

static PowerConfig pending;
static PowerConfig active;
static uint32_t auto_seed = 0x51F00D11u;

static uint32_t read_u32(const uint8_t* p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

uint8_t power_config_set(const uint8_t* data, uint32_t len) {
    PowerConfig cfg;
    uint32_t mask_seed;
    uint32_t noise_seed;

    if (data == 0 || len != POWER_CFG_LEN) {
        return 0x01;
    }
    if (data[0] != POWER_CFG_VERSION) {
        return 0x03;
    }
    if (data[1] > POWER_MODE_TRACE) {
        return 0x01;
    }
    if (data[2] & (uint8_t)~(POWER_CM_MASK | POWER_CM_SHUFFLE | POWER_CM_HIDE)) {
        return 0x01;
    }
    if ((data[2] & POWER_CM_MASK) && (data[3] < 1 || data[3] > 4)) {
        return 0x01;
    }
    if (data[4] > POWER_NOISE_CHIP) {
        return 0x01;
    }
    if (data[6] > 1) {
        return 0x01;
    }
    if (data[7] & (uint8_t)~(POWER_PROT_CLOCK | POWER_PROT_POWER | POWER_PROT_DVFS)) {
        return 0x01;
    }

    cfg.version = data[0];
    cfg.mode = data[1];
    cfg.cm_flags = data[2];
    cfg.mask_order = data[3] ? data[3] : 1;
    cfg.noise_model = data[4];
    cfg.noise_std_x10 = data[5];
    cfg.chip_preset = data[6];
    cfg.protect_flags = data[7];
    mask_seed = read_u32(data + 8);
    noise_seed = read_u32(data + 12);
    if (mask_seed == 0) {
        mask_seed = auto_seed++;
        if (mask_seed == 0) {
            mask_seed = 1;
        }
    }
    if (noise_seed == 0) {
        noise_seed = auto_seed++;
        if (noise_seed == 0) {
            noise_seed = 1;
        }
    }
    cfg.mask_seed = mask_seed;
    cfg.noise_seed = noise_seed;
    pending = cfg;
    power_rng_reseed(mask_seed, noise_seed);
    return 0x00;
}

void power_config_latch(void) {
    active = pending;
}

const PowerConfig* power_config_active(void) {
    return &active;
}

uint8_t power_config_apply(const uint8_t* data, uint32_t len,
                           uint8_t* response, uint32_t* response_len) {
    uint8_t status = power_config_set(data, len);
    if (response != 0 && response_len != 0) {
        response[0] = status;
        *response_len = 1;
    }
    return status;
}
