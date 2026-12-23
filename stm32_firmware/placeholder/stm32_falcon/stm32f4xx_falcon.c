#include "stm32f4xx_falcon.h"
#include "falcon_impl.h"

static uint8_t falcon_initialized = 0;

HAL_StatusTypeDef Falcon_Init(void) { falcon_initialized = 1; return HAL_OK; }
HAL_StatusTypeDef Falcon_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                         uint8_t* output, uint32_t* output_len) {
    (void)input; (void)input_len; (void)output; (void)output_len;
    if (!falcon_initialized) return HAL_ERROR;
    if (cmd == FALCON_CMD_SIGN || cmd == FALCON_CMD_VERIFY) return HAL_OK;
    return HAL_ERROR;
}
