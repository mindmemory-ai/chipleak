#ifndef __STM32F4XX_MCELIECE_H
#define __STM32F4XX_MCELIECE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

typedef enum { HAL_OK = 0, HAL_ERROR = 1 } HAL_StatusTypeDef;
#define MCELIECE_CMD_ENCAPS 0x00
#define MCELIECE_CMD_DECAPS 0x01
#define MCELIECE_CIPHERTEXT_MAX 240
#define MCELIECE_SS_MAX   32

HAL_StatusTypeDef McEliece_Init(void);
HAL_StatusTypeDef McEliece_ProcessCommand(uint8_t cmd, const uint8_t* input, uint32_t input_len,
                                           uint8_t* ciphertext, uint32_t* ct_len,
                                           uint8_t* shared_secret, uint32_t* ss_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_MCELIECE_H */
