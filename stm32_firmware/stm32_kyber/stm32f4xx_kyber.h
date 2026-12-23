#ifndef __STM32F4XX_KYBER_H
#define __STM32F4XX_KYBER_H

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

/* Kyber 命令定义 */
#define KYBER_CMD_ENCAPS    0x00  /* 封装 */
#define KYBER_CMD_DECAPS    0x01  /* 解封装 */
#define KYBER_CMD_SET_TRACE 0x10  /* 能耗配置 */

/**
 * @brief 初始化 Kyber 模块
 */
HAL_StatusTypeDef Kyber_Init(void);

/**
 * @brief 从种子确定性设置密钥
 * @param key 32 字节种子
 * @param key_len 密钥长度
 */
HAL_StatusTypeDef Kyber_SetKey(uint8_t* key, uint32_t key_len);

/**
 * @brief 执行 Kyber 命令
 * @param cmd ENCAPS/DECAPS/SET_TRACE
 * @param input 输入（ENCAPS: 32B coins；DECAPS: 768B ct）
 * @param input_len 输入长度
 * @param output 输出（ENCAPS: ct[768]||ss[32]；DECAPS: ss[32]）
 * @param output_len 输出长度（由函数填写）
 */
HAL_StatusTypeDef Kyber_ProcessCommand(uint8_t cmd,
                                       const uint8_t* input,
                                       uint32_t input_len,
                                       uint8_t* output,
                                       uint32_t* output_len);

#ifdef __cplusplus
}
#endif

#endif /* __STM32F4XX_KYBER_H */
