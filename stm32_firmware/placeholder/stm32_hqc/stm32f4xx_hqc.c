#include "stm32f4xx_hqc.h"
#include "hqc_impl.h"

static uint8_t hqc_initialized = 0;

HAL_StatusTypeDef HQC_Init(void) { hqc_initialized = 1; return HAL_OK; }
HAL_StatusTypeDef HQC_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                      uint8_t* ciphertext, uint32_t* ct_len,
                                      uint8_t* shared_secret, uint32_t* ss_len) {
    (void)input; (void)input_len;
    if (!hqc_initialized || !ciphertext || !ct_len || !shared_secret || !ss_len) return HAL_ERROR;
    if (cmd == HQC_CMD_ENCAPS) { *ct_len = HQC_CIPHERTEXT_MAX; *ss_len = HQC_SS_MAX; return HAL_OK; }
    if (cmd == HQC_CMD_DECAPS) { *ss_len = HQC_SS_MAX; return HAL_OK; }
    return HAL_ERROR;
}
