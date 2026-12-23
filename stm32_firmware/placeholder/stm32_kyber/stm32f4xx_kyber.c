/**
 * STM32 Kyber (ML-KEM) 封装层 - 占位
 */

#include "stm32f4xx_kyber.h"
#include "kyber_impl.h"
#include <string.h>

static uint8_t kyber_initialized = 0;

HAL_StatusTypeDef Kyber_Init(void) {
    kyber_initialized = 1;
    return HAL_OK;
}

HAL_StatusTypeDef Kyber_ProcessCommand(uint8_t cmd,
                                       const uint8_t* input, uint32_t input_len,
                                       uint8_t* ciphertext, uint32_t* ct_len,
                                       uint8_t* shared_secret, uint32_t* ss_len) {
    (void)input;
    (void)input_len;
    if (!kyber_initialized || !ciphertext || !ct_len || !shared_secret || !ss_len)
        return HAL_ERROR;
    if (cmd == KYBER_CMD_ENCAPS) {
        *ct_len = KYBER_IMPL_CIPHERTEXT_BYTES;
        *ss_len = KYBER_IMPL_SS_BYTES;
        /* TODO: 调用 Kyber_Impl_Encapsulate */
        return HAL_OK;
    }
    if (cmd == KYBER_CMD_DECAPS) {
        *ss_len = KYBER_IMPL_SS_BYTES;
        /* TODO: 调用 Kyber_Impl_Decapsulate */
        return HAL_OK;
    }
    return HAL_ERROR;
}
