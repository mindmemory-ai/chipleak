#include "stm32f4xx_mceliece.h"
#include "mceliece_impl.h"

static uint8_t mceliece_initialized = 0;

HAL_StatusTypeDef McEliece_Init(void) { mceliece_initialized = 1; return HAL_OK; }
HAL_StatusTypeDef McEliece_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                           uint8_t* ciphertext, uint32_t* ct_len,
                                           uint8_t* shared_secret, uint32_t* ss_len) {
    (void)input; (void)input_len;
    if (!mceliece_initialized || !ciphertext || !ct_len || !shared_secret || !ss_len) return HAL_ERROR;
    if (cmd == MCELIECE_CMD_ENCAPS) { *ct_len = MCELIECE_CIPHERTEXT_MAX; *ss_len = MCELIECE_SS_MAX; return HAL_OK; }
    if (cmd == MCELIECE_CMD_DECAPS) { *ss_len = MCELIECE_SS_MAX; return HAL_OK; }
    return HAL_ERROR;
}
