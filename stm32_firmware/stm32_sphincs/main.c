/**
 * SPHINCS+-sha2-128s 批处理模式固件（签名）
 * 从头文件读取测试数据，执行签名（固定），输出 TRACE 标记
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "stm32f4xx_sphincs.h"
#include "sphincs_impl.h"
#include "sphincs_test_data.h"

void semihosting_exit(int code);

void delay_cycles(volatile uint32_t count) {
    while(count--);
}

void print_hex(const char* label, const uint8_t* data, uint32_t len) {
    printf("%s", label);
    for (uint32_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int main(void) {
    printf("========================================\n");
    printf("  STM32 SPHINCS+-sha2-128s Batch Firmware\n");
    printf("========================================\n\n");

    printf("Initializing SPHINCS+...\n");
    SPHINCS_Init();
    printf("SPHINCS+ initialized\n\n");

    printf("Configuration:\n");
    printf("  Traces: %d\n", NUM_TRACES);
    printf("  Operation: SIGN (fixed)\n");
    printf("  Trace Delay: %d us\n", TRACE_DELAY_US);
    printf("  Key Size: %d bytes\n", KEY_SIZE);
    printf("\n");

    printf("Setting key...\n");
    SPHINCS_SetKey((uint8_t*)sphincs_key, KEY_SIZE);
    printf("Key set\n\n");

    uint8_t input[BLOCK_SIZE];
    uint8_t output[SPHINCS_SIGBYTES];
    uint32_t output_length;

    printf("========================================\n");
    printf("  Starting Batch Processing\n");
    printf("========================================\n\n");

    for (int i = 0; i < NUM_TRACES; i++) {
        memcpy(input, test_data[i], BLOCK_SIZE);

        print_hex("INPUT:", input, 16);
        fflush(stdout);

        printf("TRACE_START:%d\n", i);
        fflush(stdout);
        delay_cycles(TRACE_DELAY_US * 100);

        SPHINCS_ProcessCommand(SPHINCS_CMD_SIGN, input, BLOCK_SIZE, output, &output_length);

        printf("TRACE_END:%d\n", i);
        fflush(stdout);

        print_hex("OUTPUT:", output, 16);
        fflush(stdout);

        if ((i + 1) % 10 == 0) {
            printf("\nProgress: %d/%d (%.1f%%)\n\n", i + 1, NUM_TRACES, 100.0 * (i + 1) / NUM_TRACES);
            fflush(stdout);
        }
    }

    printf("\n========================================\n");
    printf("  Batch Processing Complete\n");
    printf("========================================\n");
    printf("Total traces: %d\n", NUM_TRACES);
    printf("BATCH_COMPLETE\n");
    fflush(stdout);

    semihosting_exit(0);

    return 0;
}
