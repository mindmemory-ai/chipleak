#include "stm32f4xx_sphincs.h"
#include "sphincs_impl.h"

static uint8_t sphincs_initialized = 0;

HAL_StatusTypeDef Sphincs_Init(void) { sphincs_initialized = 1; return HAL_OK; }
HAL_StatusTypeDef Sphincs_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                          uint8_t* output, uint32_t* output_len) {
    (void)input; (void)input_len; (void)output; (void)output_len;
    if (!sphincs_initialized) return HAL_ERROR;
    if (cmd == SPHINCS_CMD_SIGN || cmd == SPHINCS_CMD_VERIFY) return HAL_OK;
    return HAL_ERROR;
}
