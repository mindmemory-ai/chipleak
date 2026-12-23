#include "hal.h"
#include "simpleserial.h"
#include "sm2_impl.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static SM2_Impl_Context sm2_ctx;
static uint8_t key_loaded;

static void store_be(uint8_t out[32], const uint32_t in[8])
{
    int i;
    for (i = 0; i < 8; i++) {
        int dst = (7 - i) * 4;
        out[dst]     = (uint8_t)((in[i] >> 24) & 0xFF);
        out[dst + 1] = (uint8_t)((in[i] >> 16) & 0xFF);
        out[dst + 2] = (uint8_t)((in[i] >>  8) & 0xFF);
        out[dst + 3] = (uint8_t)( in[i]        & 0xFF);
    }
}

uint8_t sm2_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    SM2_Impl_Init(&sm2_ctx);
    SM2_Impl_LoadKey(&sm2_ctx, data);
    key_loaded = 1;
    return 0x00;
}

uint8_t sm2_cmd_sign(uint8_t *data, uint8_t len)
{
    uint8_t signature[64];

    if (len != 32) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    trigger_high();
    SM2_Impl_Sign(&sm2_ctx, data, signature);
    trigger_low();
    simpleserial_put('r', 64, signature);
    return 0x00;
}

uint8_t sm2_cmd_public(uint8_t *data, uint8_t len)
{
    uint8_t x[32];
    uint8_t y[32];

    (void)data;

    if (len != 0) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    trigger_high();
    SM2_Impl_ComputePublicKey(&sm2_ctx);
    trigger_low();
    store_be(x, sm2_ctx.public_key.x);
    store_be(y, sm2_ctx.public_key.y);
    simpleserial_put('x', 32, x);
    simpleserial_put('y', 32, y);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 32, sm2_cmd_key);
    simpleserial_addcmd('p', 32, sm2_cmd_sign);
    simpleserial_addcmd('g', 0, sm2_cmd_public);

    while (1) {
        simpleserial_get();
    }
}
