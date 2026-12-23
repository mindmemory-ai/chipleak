#ifndef __STM32F4XX_SM4_H
#define __STM32F4XX_SM4_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* HALStatus定义 */
typedef enum {
    HAL_OK       = 0x00,
    HAL_ERROR    = 0x01,
    HAL_BUSY     = 0x02,
    HAL_TIMEOUT  = 0x03
} HAL_StatusTypeDef;

/* SM4Command定义 */
#define SM4_CMD_ENCRYPT    0x00  // 加密
#define SM4_CMD_DECRYPT    0x01  // 解密
#define SM4_CMD_SET_TRACE  0x10

/**
 * @brief InitializeSM4Module
 * @retval HALStatus
 */
HAL_StatusTypeDef SM4_Init(void);

/**
 * @brief SettingsSM4Key
 * @param key Key指针（16字节）
 * @param key_len Key长度（必须For16）
 * @retval HALStatus
 */
HAL_StatusTypeDef SM4_SetPassword(uint8_t* key, uint32_t key_len);

/**
 * @brief ExecuteSM4Command（加密Or解密）
 * @param cmd Command：SM4_CMD_ENCRYPT Or SM4_CMD_DECRYPT
 * @param input InputData
 * @param input_len Input长度（必须For16的倍数）
 * @param output OutputData
 * @param output_len Output长度（由Function填写）
 * @retval HALStatus
 */
HAL_StatusTypeDef SM4_ProcessCommand(uint8_t cmd, 
                                     const uint8_t* input, 
                                     uint32_t input_len,
                                     uint8_t* output, 
                                     uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_SM4_H */
