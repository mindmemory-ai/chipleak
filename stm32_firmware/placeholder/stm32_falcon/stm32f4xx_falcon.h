#ifndef __STM32F4XX_FALCON_H
#define __STM32F4XX_FALCON_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

typedef enum { HAL_OK = 0, HAL_ERROR = 1 } HAL_StatusTypeDef;
#define FALCON_CMD_SIGN   0x00
#define FALCON_CMD_VERIFY 0x01
#define FALCON_SIG_MAX    666

HAL_StatusTypeDef Falcon_Init(void);
HAL_StatusTypeDef Falcon_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                         uint8_t* output, uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_FALCON_H */
