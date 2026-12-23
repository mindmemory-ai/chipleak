#ifndef __STM32F4XX_ECC_H
#define __STM32F4XX_ECC_H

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

/* ECCCommand定义 */
#define ECC_CMD_ECDH      0x00  // ECDHKey交换
#define ECC_CMD_SIGN      0x01  // ECDSA签名
#define ECC_CMD_VERIFY    0x02  // ECDSAVerify
#define ECC_CMD_SET_TRACE 0x10

/**
 * @brief InitializeECCModule
 * @retval HALStatus
 */
HAL_StatusTypeDef ECC_Init(void);

/**
 * @brief SettingsECC私钥
 * @param key 私钥指针（32字节）
 * @param key_len Key长度
 * @retval HALStatus
 */
HAL_StatusTypeDef ECC_SetKey(uint8_t* key, uint32_t key_len);

/* 写出 64 字节公钥（x || y，大端）。未装载密钥时返回 HAL_ERROR。 */
HAL_StatusTypeDef ECC_GetPublicKey(uint8_t out[64]);

/**
 * @brief ExecuteECCCommand
 * @param cmd Command：ECC_CMD_ECDH/SIGN/VERIFY
 * @param input InputData
 * @param input_len Input长度
 * @param output OutputData
 * @param output_len Output长度（由Function填写）
 * @retval HALStatus
 */
HAL_StatusTypeDef ECC_ProcessCommand(uint8_t cmd, 
                                     const uint8_t* input, 
                                     uint32_t input_len,
                                     uint8_t* output, 
                                     uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_ECC_H */
