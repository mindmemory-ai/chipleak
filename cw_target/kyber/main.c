#include "hal.h"
#include "simpleserial.h"
#include "kyber_impl.h"
#include <stdint.h>
#include <string.h>

static Kyber_Context kyber_ctx;
static uint8_t key_loaded;
static uint8_t kyber_ct[KYBER_CIPHERTEXTBYTES];
static uint8_t kyber_ss[KYBER_SSBYTES];

/* 覆盖 kyber_impl.c 的弱钩子：把触发窗收紧到秘密钥基乘（basemul） */
void kyber_secret_basemul_before(void) { trigger_high(); }
void kyber_secret_basemul_after(void) { trigger_low(); }

/* k: 32 字节种子 -> 确定性密钥生成 */
uint8_t kyber_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    Kyber_LoadKey(&kyber_ctx, data);
    key_loaded = 1;
    return 0x00;
}

/* p: 32 字节 coins -> 封装，结果存入内部 ct/ss（无触发） */
uint8_t kyber_cmd_encaps(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    Kyber_Encapsulate(&kyber_ctx, data, kyber_ct, kyber_ss);
    return 0x00;
}

/* d: 1 字节 -> 解封装内部 ct（秘密钥运算，触发脚高电平），回传 32 字节 ss */
uint8_t kyber_cmd_decaps(uint8_t *data, uint8_t len)
{
    if (len != 1) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    Kyber_Decapsulate(&kyber_ctx, kyber_ct, kyber_ss);
    simpleserial_put('r', 32, kyber_ss);
    return 0x00;
}

/* o: 1 字节 idx (0..23) -> 读取内部 ct 的 32 字节分块 */
uint8_t kyber_cmd_read(uint8_t *data, uint8_t len)
{
    if (len != 1) {
        return 0x12;
    }
    if (data[0] > 23) {
        return 0x10;
    }
    simpleserial_put('r', 32, kyber_ct + (unsigned)data[0] * 32u);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 32, kyber_cmd_key);
    simpleserial_addcmd('p', 32, kyber_cmd_encaps);
    simpleserial_addcmd('d', 1, kyber_cmd_decaps);
    simpleserial_addcmd('o', 1, kyber_cmd_read);

    while (1) {
        simpleserial_get();
    }
}
