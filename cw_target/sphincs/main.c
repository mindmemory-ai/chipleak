#include "hal.h"
#include "simpleserial.h"
#include "sphincs_impl.h"
#include <stdint.h>
#include <string.h>

static SPHINCS_Context sphincs_ctx;
static uint8_t key_loaded;
static uint8_t sphincs_msg[SPHINCS_MSGBYTES];
static uint8_t sphincs_sig[7872]; /* SPHINCS_SIGBYTES=7856, padded to 32-byte chunks */
static size_t sphincs_siglen;

/* 覆盖 sign.c 的弱钩子：把触发窗圈在签名（秘密钥运算）上 */
void sphincs_sign_before(void) { trigger_high(); }
void sphincs_sign_after(void) { trigger_low(); }

/* k: 48 字节种子 -> 确定性密钥生成 */
uint8_t sphincs_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != SPHINCS_SEEDBYTES) {
        return 0x12;
    }
    SPHINCS_LoadKey(&sphincs_ctx, data);
    key_loaded = 1;
    return 0x00;
}

/* p: 32 字节消息 -> 签名（无触发），结果存入内部 sig */
uint8_t sphincs_cmd_sign(uint8_t *data, uint8_t len)
{
    if (len != SPHINCS_MSGBYTES) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    memcpy(sphincs_msg, data, SPHINCS_MSGBYTES);
    SPHINCS_Sign(&sphincs_ctx, sphincs_msg, SPHINCS_MSGBYTES, sphincs_sig, &sphincs_siglen);
    return 0x00;
}

/* d: 1 字节 -> 重新签名内部消息（秘密钥运算，触发脚高电平） */
uint8_t sphincs_cmd_retrace(uint8_t *data, uint8_t len)
{
    (void)data;
    if (len != 1) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    SPHINCS_Sign(&sphincs_ctx, sphincs_msg, SPHINCS_MSGBYTES, sphincs_sig, &sphincs_siglen);
    return 0x00;
}

/* v: 1 字节 -> 验签内部 sig，回传 1 字节结果 (0/1) */
uint8_t sphincs_cmd_verify(uint8_t *data, uint8_t len)
{
    (void)data;
    if (len != 1) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    uint8_t ok = SPHINCS_Verify(&sphincs_ctx, sphincs_msg, SPHINCS_MSGBYTES, sphincs_sig, sphincs_siglen) ? 1 : 0;
    simpleserial_put('r', 1, &ok);
    return 0x00;
}

/* o: 1 字节 idx (0..245) -> 读取内部 sig 的 32 字节分块 (7856 = 245*32 + 16) */
uint8_t sphincs_cmd_read(uint8_t *data, uint8_t len)
{
    if (len != 1) {
        return 0x12;
    }
    if (data[0] > 245) {
        return 0x10;
    }
    simpleserial_put('r', 32, sphincs_sig + (unsigned)data[0] * 32u);
    return 0x00;
}

/* c: 1 字节 -> dump RCC_CR + RCC_CFGR (8 bytes) to inspect the clock config */
uint8_t sphincs_cmd_clk(uint8_t *data, uint8_t len)
{
    (void)data;
    if (len != 1) {
        return 0x12;
    }
    uint32_t cr = *(volatile uint32_t *)0x40021000u;   /* RCC_CR   */
    uint32_t cfgr = *(volatile uint32_t *)0x40021004u; /* RCC_CFGR */
    uint8_t buf[8];
    buf[0] = (uint8_t)(cr >> 0);  buf[1] = (uint8_t)(cr >> 8);
    buf[2] = (uint8_t)(cr >> 16); buf[3] = (uint8_t)(cr >> 24);
    buf[4] = (uint8_t)(cfgr >> 0);  buf[5] = (uint8_t)(cfgr >> 8);
    buf[6] = (uint8_t)(cfgr >> 16); buf[7] = (uint8_t)(cfgr >> 24);
    simpleserial_put('r', 8, buf);
    return 0x00;
}

int main(void)
{
    platform_init();
    /* Enable the flash prefetch buffer. This HAL's SystemInit is a weak
     * no-op, so PRFTBE stays clear after reset and every code fetch stalls
     * (~4x CPU slowdown). */
    *(volatile uint32_t *)0x40022000 |= (1u << 4); /* FLASH->ACR |= PRFTBE */
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 48, sphincs_cmd_key);
    simpleserial_addcmd('p', 32, sphincs_cmd_sign);
    simpleserial_addcmd('d', 1, sphincs_cmd_retrace);
    simpleserial_addcmd('v', 1, sphincs_cmd_verify);
    simpleserial_addcmd('o', 1, sphincs_cmd_read);
    simpleserial_addcmd('c', 1, sphincs_cmd_clk);

    while (1) {
        simpleserial_get();
    }
}
