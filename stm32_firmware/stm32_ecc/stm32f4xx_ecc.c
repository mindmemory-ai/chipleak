/**
 * STM32 ECC封装层
 * ProvideClass似于STM32硬件加密的接口
 */

#include "stm32f4xx_ecc.h"
#include "ecc_impl.h"
#include "power_hook.h"
#include <string.h>

/* ECC上下文（全局） */
static ECC_Impl_Context ecc_ctx;
static uint8_t ecc_initialized = 0;
static uint8_t ecc_key_set = 0;

/**
 * @brief InitializeECCModule
 */
HAL_StatusTypeDef ECC_Init(void)
{
    ECC_Impl_Init(&ecc_ctx);
    ecc_initialized = 1;
    ecc_key_set = 0;
    return HAL_OK;
}

/**
 * @brief SettingsECC私钥
 */
HAL_StatusTypeDef ECC_SetKey(uint8_t* key, uint32_t key_len)
{
    if (!ecc_initialized) {
        return HAL_ERROR;
    }
    
    if (key == NULL || key_len < 32) {  // P-256Require32字节私钥
        return HAL_ERROR;
    }
    
    /* Load私钥 */
    ECC_Impl_LoadKey(&ecc_ctx, key);
    
    /* Calculate公钥 */
    ECC_Impl_ComputePublicKey(&ecc_ctx);
    
    ecc_key_set = 1;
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

HAL_StatusTypeDef ECC_GetPublicKey(uint8_t out[64]) {
    if (!ecc_key_set || out == NULL) {
        return HAL_ERROR;
    }
    store_coord(out, ecc_ctx.public_key.x);
    store_coord(out + 32, ecc_ctx.public_key.y);
    return HAL_OK;
}

/**
 * @brief ExecuteECCCommand
 */
HAL_StatusTypeDef ECC_ProcessCommand(uint8_t cmd, 
                                     const uint8_t* input, 
                                     uint32_t input_len,
                                     uint8_t* output, 
                                     uint32_t* output_len)
{
    if (cmd == ECC_CMD_SET_TRACE) {
        uint8_t status = power_config_apply(input, input_len, output, output_len);
        return status == 0x00 ? HAL_OK : HAL_ERROR;
    }

    if (!ecc_initialized || !ecc_key_set) {
        return HAL_ERROR;
    }
    
    if (input == NULL || output == NULL || output_len == NULL) {
        return HAL_ERROR;
    }

    if (cmd == ECC_CMD_ECDH && input_len != 64) {
        return HAL_ERROR;
    }
    if (cmd == ECC_CMD_SIGN && input_len != 32) {
        return HAL_ERROR;
    }
    if (cmd == ECC_CMD_VERIFY && input_len < 160) {
        return HAL_ERROR;
    }
    if (cmd != ECC_CMD_ECDH && cmd != ECC_CMD_SIGN && cmd != ECC_CMD_VERIFY) {
        return HAL_ERROR;
    }

    power_config_latch();
    {
        int tracing = power_session_begin(
            POWER_ALGO_ECC,
            cmd == ECC_CMD_VERIFY ? POWER_OP_DEC : POWER_OP_ENC,
            0);
        switch (cmd) {
            case ECC_CMD_ECDH:
                ECC_Impl_ECDH(&ecc_ctx, input, output);
                *output_len = 32;
                break;
            case ECC_CMD_SIGN:
                ECC_Impl_Sign(&ecc_ctx, input, output);
                *output_len = 64;
                break;
            case ECC_CMD_VERIFY:
                {
                    const uint8_t* pubkey = input;
                    const uint8_t* hash = input + 64;
                    const uint8_t* signature = input + 96;
                    int result = ECC_Impl_Verify(pubkey, hash, signature);
                    output[0] = result ? 1 : 0;
                    *output_len = 1;
                }
                break;
            default:
                break;
        }
        if (tracing) {
            power_finish();
        }
    }
    
    return HAL_OK;
}
