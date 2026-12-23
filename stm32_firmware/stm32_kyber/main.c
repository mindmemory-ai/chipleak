/**
 * Kyber (ML-KEM-512) 批处理模式固件（封装）
 * 从头文件读取测试数据，执行封装（固定），输出 TRACE 标记
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "stm32f4xx_kyber.h"
#include "kyber_impl.h"
#include "kyber_test_data.h"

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
    printf("  STM32 Kyber (ML-KEM-512) Batch Firmware\n");
    printf("========================================\n\n");

    printf("Initializing Kyber...\n");
    Kyber_Init();
    printf("Kyber initialized\n\n");

    printf("Configuration:\n");
    printf("  Traces: %d\n", NUM_TRACES);
    printf("  Operation: ENCAPS (fixed)\n");
    printf("  Trace Delay: %d us\n", TRACE_DELAY_US);
    printf("  Key Size: %d bytes\n", KEY_SIZE);
    printf("\n");

    printf("Setting key...\n");
    Kyber_SetKey((uint8_t*)kyber_key, KEY_SIZE);
    printf("Key set\n\n");

    uint8_t input[32];
    uint8_t output[KYBER_CIPHERTEXTBYTES + KYBER_SSBYTES];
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

        Kyber_ProcessCommand(KYBER_CMD_ENCAPS, input, BLOCK_SIZE, output, &output_length);

        printf("TRACE_END:%d\n", i);
        fflush(stdout);

        print_hex("OUTPUT:", output + KYBER_CIPHERTEXTBYTES, KYBER_SSBYTES);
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
