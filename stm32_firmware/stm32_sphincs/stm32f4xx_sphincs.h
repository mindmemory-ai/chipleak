#ifndef __STM32F4XX_SPHINCS_H
#define __STM32F4XX_SPHINCS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* HAL 状态定义 */
typedef enum {
    HAL_OK       = 0x00,
    HAL_ERROR    = 0x01,
    HAL_BUSY     = 0x02,
    HAL_TIMEOUT  = 0x03
} HAL_StatusTypeDef;

/* SPHINCS+ 命令定义 */
#define SPHINCS_CMD_SIGN      0x00  /* 签名 */
#define SPHINCS_CMD_VERIFY    0x01  /* 验签 */
#define SPHINCS_CMD_SET_TRACE 0x10  /* 能耗配置 */

/**
 * @brief 初始化 SPHINCS+ 模块
 */
HAL_StatusTypeDef SPHINCS_Init(void);

/**
 * @brief 从种子确定性设置密钥
 * @param key 48 字节种子
 * @param key_len 密钥长度
 */
HAL_StatusTypeDef SPHINCS_SetKey(uint8_t* key, uint32_t key_len);

/**
 * @brief 执行 SPHINCS+ 命令
 * @param cmd SIGN/VERIFY/SET_TRACE
 * @param input 输入（SIGN: 32B 消息；VERIFY: sig[7856]||msg[32]）
 * @param input_len 输入长度
 * @param output 输出（SIGN: sig[7856]；VERIFY: 1B 结果）
 * @param output_len 输出长度（由函数填写）
 */
HAL_StatusTypeDef SPHINCS_ProcessCommand(uint8_t cmd,
                                         const uint8_t* input,
                                         uint32_t input_len,
                                         uint8_t* output,
                                         uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_SPHINCS_H */
