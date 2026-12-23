#ifndef __STM32F4XX_KYBER_H
#define __STM32F4XX_KYBER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

typedef enum {
    HAL_OK       = 0x00,
    HAL_ERROR    = 0x01,
    HAL_BUSY     = 0x02,
    HAL_TIMEOUT  = 0x03
} HAL_StatusTypeDef;

#define KYBER_CMD_ENCAPS   0x00
#define KYBER_CMD_DECAPS   0x01
#define KYBER_CIPHERTEXT_MAX 1088
#define KYBER_SS_MAX       32

HAL_StatusTypeDef Kyber_Init(void);
HAL_StatusTypeDef Kyber_ProcessCommand(uint8_t cmd,
                                       const uint8_t* input, uint32_t input_len,
                                       uint8_t* ciphertext, uint32_t* ct_len,
                                       uint8_t* shared_secret, uint32_t* ss_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_KYBER_H */
