#ifndef __STM32F4XX_SPHINCS_H
#define __STM32F4XX_SPHINCS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

typedef enum { HAL_OK = 0, HAL_ERROR = 1 } HAL_StatusTypeDef;
#define SPHINCS_CMD_SIGN   0x00
#define SPHINCS_CMD_VERIFY 0x01
#define SPHINCS_SIG_MAX    17088

HAL_StatusTypeDef Sphincs_Init(void);
HAL_StatusTypeDef Sphincs_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                          uint8_t* output, uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_SPHINCS_H */
