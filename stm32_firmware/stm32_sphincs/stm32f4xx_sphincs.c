/**
 * STM32 SPHINCS+ 封装层，接口对齐 stm32f4xx_dilithium.c
 */

#include "stm32f4xx_sphincs.h"
#include "sphincs_impl.h"
#include "power_hook.h"
#include <string.h>

static SPHINCS_Context sphincs_ctx;
static uint8_t sphincs_initialized = 0;
static uint8_t sphincs_key_set = 0;

HAL_StatusTypeDef SPHINCS_Init(void)
{
    SPHINCS_Impl_Init(&sphincs_ctx);
    sphincs_initialized = 1;
    sphincs_key_set = 0;
    return HAL_OK;
}

HAL_StatusTypeDef SPHINCS_SetKey(uint8_t* key, uint32_t key_len)
{
    if (!sphincs_initialized) {
        return HAL_ERROR;
    }
    if (key == NULL || key_len < SPHINCS_SEEDBYTES) {
        return HAL_ERROR;
    }

    SPHINCS_LoadKey(&sphincs_ctx, key);

    sphincs_key_set = 1;
    return HAL_OK;
}

HAL_StatusTypeDef SPHINCS_ProcessCommand(uint8_t cmd,
                                         const uint8_t* input,
                                         uint32_t input_len,
                                         uint8_t* output,
                                         uint32_t* output_len)
{
    if (cmd == SPHINCS_CMD_SET_TRACE) {
        uint8_t status = power_config_apply(input, input_len, output, output_len);
        return status == 0x00 ? HAL_OK : HAL_ERROR;
    }

    if (!sphincs_initialized || !sphincs_key_set) {
        return HAL_ERROR;
    }
    if (input == NULL || output == NULL || output_len == NULL) {
        return HAL_ERROR;
    }
    if (cmd == SPHINCS_CMD_SIGN && input_len != SPHINCS_MSGBYTES) {
        return HAL_ERROR;
    }
    if (cmd == SPHINCS_CMD_VERIFY && input_len != SPHINCS_MSGBYTES + SPHINCS_SIGBYTES) {
        return HAL_ERROR;
    }
    if (cmd != SPHINCS_CMD_SIGN && cmd != SPHINCS_CMD_VERIFY) {
        return HAL_ERROR;
    }

    power_config_latch();
    {
        int tracing = power_session_begin(
            POWER_ALGO_SPHINCS,
            cmd == SPHINCS_CMD_VERIFY ? POWER_OP_DEC : POWER_OP_ENC,
            0);
        if (cmd == SPHINCS_CMD_SIGN) {
            size_t siglen = 0;
            SPHINCS_Sign(&sphincs_ctx, input, SPHINCS_MSGBYTES, output, &siglen);
            *output_len = (uint32_t)siglen; /* 7856 */
        } else {
            const uint8_t* sig = input;
            const uint8_t* msg = input + SPHINCS_SIGBYTES;
            int result = SPHINCS_Verify(&sphincs_ctx, msg, SPHINCS_MSGBYTES, sig, SPHINCS_SIGBYTES);
            output[0] = result ? 1 : 0;
            *output_len = 1;
        }
        if (tracing) {
            power_finish();
        }
    }

    return HAL_OK;
}
