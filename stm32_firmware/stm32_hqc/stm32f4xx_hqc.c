/**
 * STM32 HQC 封装层，接口对齐 stm32f4xx_kyber.c
 */

#include "stm32f4xx_hqc.h"
#include "hqc_impl.h"
#include "power_hook.h"
#include <string.h>

static HQC_Context hqc_ctx;
static uint8_t hqc_initialized = 0;
static uint8_t hqc_key_set = 0;

HAL_StatusTypeDef HQC_Init(void)
{
    HQC_Impl_Init(&hqc_ctx);
    hqc_initialized = 1;
    hqc_key_set = 0;
    return HAL_OK;
}

HAL_StatusTypeDef HQC_SetKey(uint8_t* key, uint32_t key_len)
{
    if (!hqc_initialized) {
        return HAL_ERROR;
    }
    if (key == NULL || key_len < HQC_SEEDBYTES) {
        return HAL_ERROR;
    }

    HQC_LoadKey(&hqc_ctx, key);

    hqc_key_set = 1;
    return HAL_OK;
}

HAL_StatusTypeDef HQC_ProcessCommand(uint8_t cmd,
                                     const uint8_t* input,
                                     uint32_t input_len,
                                     uint8_t* output,
                                     uint32_t* output_len)
{
    if (cmd == HQC_CMD_SET_TRACE) {
        uint8_t status = power_config_apply(input, input_len, output, output_len);
        return status == 0x00 ? HAL_OK : HAL_ERROR;
    }

    if (!hqc_initialized || !hqc_key_set) {
        return HAL_ERROR;
    }
    if (input == NULL || output == NULL || output_len == NULL) {
        return HAL_ERROR;
    }
    if (cmd == HQC_CMD_ENCAPS && input_len != HQC_SEEDBYTES) {
        return HAL_ERROR;
    }
    if (cmd == HQC_CMD_DECAPS && input_len != HQC_CIPHERTEXTBYTES) {
        return HAL_ERROR;
    }
    if (cmd != HQC_CMD_ENCAPS && cmd != HQC_CMD_DECAPS) {
        return HAL_ERROR;
    }

    power_config_latch();
    {
        int tracing = power_session_begin(
            POWER_ALGO_HQC,
            cmd == HQC_CMD_DECAPS ? POWER_OP_DEC : POWER_OP_ENC,
            0);
        if (cmd == HQC_CMD_ENCAPS) {
            HQC_Encapsulate(&hqc_ctx, input, output, output + HQC_CIPHERTEXTBYTES);
            *output_len = HQC_CIPHERTEXTBYTES + HQC_SSBYTES; /* 4497 */
        } else {
            HQC_Decapsulate(&hqc_ctx, input, output);
            *output_len = HQC_SSBYTES; /* 64 */
        }
        if (tracing) {
            power_finish();
        }
    }

    return HAL_OK;
}
