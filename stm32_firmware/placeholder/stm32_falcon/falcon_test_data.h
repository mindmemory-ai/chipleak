/**
 * Falcon 测试数据 - 占位
 * 算法: Falcon (FN-DSA) 数字签名
 * 操作: sign (固定)
 */

#ifndef FALCON_TEST_DATA_H
#define FALCON_TEST_DATA_H

#include <stdint.h>

#define NUM_TRACES       100
#define TRACE_DELAY_US   100000
#define FALCON_MSG_MAX   256
#define FALCON_SIG_MAX   666
#define FALCON_PUBKEY_BYTES 897
#define FALCON_SECKEY_BYTES 2091

extern const uint8_t test_data[NUM_TRACES][FALCON_MSG_MAX];
extern const uint32_t test_data_len[NUM_TRACES];

#endif /* FALCON_TEST_DATA_H */
