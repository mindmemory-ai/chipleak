/**
 * STM32 SM2封装层
 * ProvideClass似于STM32硬件加密的接口
 */

#include "stm32f4xx_sm2.h"
#include "sm2_impl.h"
#include "power_hook.h"
#include <string.h>

/* SM2上下文（全局） */
static SM2_Impl_Context sm2_ctx;
static uint8_t sm2_initialized = 0;
static uint8_t sm2_key_set = 0;

/**
 * @brief InitializeSM2Module
 */
HAL_StatusTypeDef SM2_Init(void)
{
    SM2_Impl_Init(&sm2_ctx);
    sm2_initialized = 1;
    sm2_key_set = 0;
    return HAL_OK;
}

/**
 * @brief SettingsSM2私钥
 */
HAL_StatusTypeDef SM2_SetKey(uint8_t* key, uint32_t key_len)
{
    if (!sm2_initialized) {
        return HAL_ERROR;
    }
    
    if (key == NULL || key_len < 32) {
        return HAL_ERROR;
    }
    
    /* Load私钥 */
    SM2_Impl_LoadKey(&sm2_ctx, key);
    
    /* Calculate公钥 */
    SM2_Impl_ComputePublicKey(&sm2_ctx);
    
    sm2_key_set = 1;
    return HAL_OK;
}

static void store_coord(uint8_t* out, const uint32_t* limb) {
    int i;
    for (i = 0; i < 8; i++) {
        int dst = (7 - i) * 4;
        uint32_t word = limb[i];
        out[dst] = (uint8_t)(word >> 24);
        out[dst + 1] = (uint8_t)(word >> 16);
        out[dst + 2] = (uint8_t)(word >> 8);
        out[dst + 3] = (uint8_t)word;
    }
}

HAL_StatusTypeDef SM2_GetPublicKey(uint8_t out[64]) {
    if (!sm2_key_set || out == NULL) {
        return HAL_ERROR;
    }
    store_coord(out, sm2_ctx.public_key.x);
    store_coord(out + 32, sm2_ctx.public_key.y);
    return HAL_OK;
}

/**
 * @brief ExecuteSM2Command
 */
HAL_StatusTypeDef SM2_ProcessCommand(uint8_t cmd, 
                                     const uint8_t* input, 
                                     uint32_t input_len,
                                     uint8_t* output, 
                                     uint32_t* output_len)
{
    if (cmd == SM2_CMD_SET_TRACE) {
        uint8_t status = power_config_apply(input, input_len, output, output_len);
        return status == 0x00 ? HAL_OK : HAL_ERROR;
    }

    if (!sm2_initialized || !sm2_key_set) {
        return HAL_ERROR;
    }
    
    if (input == NULL || output == NULL || output_len == NULL) {
        return HAL_ERROR;
    }
    if (cmd == SM2_CMD_SIGN && input_len != 32) {
        return HAL_ERROR;
    }
    if (cmd == SM2_CMD_VERIFY && input_len < 160) {
        return HAL_ERROR;
    }
    if (cmd != SM2_CMD_SIGN && cmd != SM2_CMD_VERIFY) {
        return HAL_ERROR;
    }

    power_config_latch();
    {
        int tracing = power_session_begin(
            POWER_ALGO_SM2,
            cmd == SM2_CMD_VERIFY ? POWER_OP_DEC : POWER_OP_ENC,
            0);
        if (cmd == SM2_CMD_SIGN) {
            SM2_Impl_Sign(&sm2_ctx, input, output);
            *output_len = 64;
        } else {
            const uint8_t* pubkey = input;
            const uint8_t* hash = input + 64;
            const uint8_t* signature = input + 96;
            int result = SM2_Impl_Verify(pubkey, hash, signature);
            output[0] = result ? 1 : 0;
            *output_len = 1;
        }
        if (tracing) {
            power_finish();
        }
    }
    
    return HAL_OK;
}
