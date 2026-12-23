/**
 * Classic McEliece 测试数据 - 占位
 * 算法: Classic McEliece KEM (码基)
 * 操作: encapsulate (固定)
 */

#ifndef MCELIECE_TEST_DATA_H
#define MCELIECE_TEST_DATA_H

#include <stdint.h>

#define NUM_TRACES           100
#define TRACE_DELAY_US       100000
#define MCELIECE_PUBKEY_MAX  1357824
#define MCELIECE_CIPHERTEXT_MAX 240
#define MCELIECE_SS_MAX      32
#define MCELIECE_INPUT_LEN   32

extern const uint8_t test_data[NUM_TRACES][MCELIECE_INPUT_LEN];
extern const uint32_t test_data_len[NUM_TRACES];

#endif /* MCELIECE_TEST_DATA_H */
