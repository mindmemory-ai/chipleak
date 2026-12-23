/**
 * STM32 Kyber 封装层，接口对齐 stm32f4xx_dilithium.c
 */

#include "stm32f4xx_kyber.h"
#include "kyber_impl.h"
#include "power_hook.h"
#include <string.h>

static Kyber_Context kyber_ctx;
static uint8_t kyber_initialized = 0;
static uint8_t kyber_key_set = 0;

HAL_StatusTypeDef Kyber_Init(void)
{
    Kyber_Impl_Init(&kyber_ctx);
    kyber_initialized = 1;
    kyber_key_set = 0;
    return HAL_OK;
}

HAL_StatusTypeDef Kyber_SetKey(uint8_t* key, uint32_t key_len)
{
    if (!kyber_initialized) {
        return HAL_ERROR;
    }
    if (key == NULL || key_len < KYBER_KEY_SIZE) {
        return HAL_ERROR;
    }

    Kyber_LoadKey(&kyber_ctx, key);

    kyber_key_set = 1;
    return HAL_OK;
}

HAL_StatusTypeDef Kyber_ProcessCommand(uint8_t cmd,
                                       const uint8_t* input,
                                       uint32_t input_len,
                                       uint8_t* output,
                                       uint32_t* output_len)
{
    if (cmd == KYBER_CMD_SET_TRACE) {
        uint8_t status = power_config_apply(input, input_len, output, output_len);
        return status == 0x00 ? HAL_OK : HAL_ERROR;
    }

    if (!kyber_initialized || !kyber_key_set) {
        return HAL_ERROR;
    }
    if (input == NULL || output == NULL || output_len == NULL) {
        return HAL_ERROR;
    }
    if (cmd == KYBER_CMD_ENCAPS && input_len != KYBER_SYMBYTES) {
        return HAL_ERROR;
    }
    if (cmd == KYBER_CMD_DECAPS && input_len != KYBER_CIPHERTEXTBYTES) {
        return HAL_ERROR;
    }
    if (cmd != KYBER_CMD_ENCAPS && cmd != KYBER_CMD_DECAPS) {
        return HAL_ERROR;
    }

    power_config_latch();
    {
        int tracing = power_session_begin(
            POWER_ALGO_KYBER,
            cmd == KYBER_CMD_DECAPS ? POWER_OP_DEC : POWER_OP_ENC,
            0);
        if (cmd == KYBER_CMD_ENCAPS) {
            Kyber_Encapsulate(&kyber_ctx, input, output, output + KYBER_CIPHERTEXTBYTES);
            *output_len = KYBER_CIPHERTEXTBYTES + KYBER_SSBYTES; /* 800 */
        } else {
            Kyber_Decapsulate(&kyber_ctx, input, output);
            *output_len = KYBER_SSBYTES; /* 32 */
        }
        if (tracing) {
            power_finish();
        }
    }

    return HAL_OK;
}
