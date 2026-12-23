#ifndef POWER_CONFIG_H
#define POWER_CONFIG_H

#include <stdint.h>

#define POWER_CMD_SET_TRACE 0x10
#define POWER_CFG_VERSION   1
#define POWER_CFG_LEN       16

#define POWER_MODE_CRYPTO 0
#define POWER_MODE_TRACE  1

#define POWER_CM_MASK    0x01
#define POWER_CM_SHUFFLE 0x02
#define POWER_CM_HIDE    0x04

#define POWER_NOISE_OFF      0
#define POWER_NOISE_GAUSS    1
#define POWER_NOISE_CHIP     2

#define POWER_PROT_CLOCK 0x01
#define POWER_PROT_POWER 0x02
#define POWER_PROT_DVFS  0x04

#define POWER_ALGO_AES        1
#define POWER_ALGO_SM4        2
#define POWER_ALGO_RSA        3
#define POWER_ALGO_ECC        4
#define POWER_ALGO_SM2        5
#define POWER_ALGO_DILITHIUM  6

#define POWER_OP_ENC 1
#define POWER_OP_DEC 2

#define POWER_SAMPLES_PER_CYCLE 13
#define POWER_BASE_LSB          500
#define POWER_BUF_SAMPLES       16384

#define POWER_AES_ENC_SAMPLES 2834
#define POWER_AES_DEC_SAMPLES 2834
#define POWER_SM4_SAMPLES     2080

#define POWER_TPL_SBOX    0
#define POWER_TPL_MIX     1
#define POWER_TPL_RSA_SQR 2
#define POWER_TPL_RSA_MUL 3
#define POWER_TPL_RSA_MOD 4
#define POWER_TPL_ECC_DBL 5
#define POWER_TPL_ECC_ADD 6
#define POWER_TPL_POLY    7

typedef struct {
    uint8_t version;
    uint8_t mode;
    uint8_t cm_flags;
    uint8_t mask_order;
    uint8_t noise_model;
    uint8_t noise_std_x10;
    uint8_t chip_preset;
    uint8_t protect_flags;
    uint32_t mask_seed;
    uint32_t noise_seed;
} PowerConfig;

#endif /* POWER_CONFIG_H */
