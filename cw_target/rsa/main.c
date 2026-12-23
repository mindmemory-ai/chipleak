#include "hal.h"
#include "simpleserial.h"
#include "rsa_impl.h"
#include "chunk.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static RSA_Impl_Context rsa_ctx;
uint8_t rsa_key_buf[256];
static uint8_t rsa_msg_buf[128];
static uint8_t rsa_out_buf[128];
static uint8_t key_seen[8];
static uint8_t msg_seen[4];

uint8_t rsa_cmd_key(uint8_t *data, uint8_t len)
{
    uint8_t status = cw_piece_store(rsa_key_buf, 8, data, len);

    if (status != 0x00u) {
        return status;
    }
    key_seen[data[0]] = 1u;
    if (cw_piece_ready(key_seen, 8)) {
        RSA_Impl_Init(&rsa_ctx);
        RSA_Impl_LoadKey(&rsa_ctx, rsa_key_buf, 256);
        memset(key_seen, 0, sizeof(key_seen));
        memset(msg_seen, 0, sizeof(msg_seen));
        memset(rsa_msg_buf, 0, sizeof(rsa_msg_buf));
    }
    return 0x00u;
}

uint8_t rsa_cmd_message(uint8_t *data, uint8_t len)
{
    uint8_t status = cw_piece_store(rsa_msg_buf, 4, data, len);

    if (status != 0x00u) {
        return status;
    }
    msg_seen[data[0]] = 1u;
    if (!rsa_ctx.key_loaded || !cw_piece_ready(msg_seen, 4)) {
        return 0x11u;
    }
    trigger_high();
    RSA_Impl_Decrypt(&rsa_ctx, rsa_msg_buf, rsa_out_buf);
    trigger_low();
    memset(msg_seen, 0, sizeof(msg_seen));
    return 0x00u;
}

uint8_t rsa_cmd_read(uint8_t *data, uint8_t len)
{
    if (len != 1u) {
        return 0x12u;
    }
    if (data[0] > 3u) {
        return 0x10u;
    }
    simpleserial_put('r', 32, rsa_out_buf + (unsigned)data[0] * 32u);
    return 0x00u;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 33, rsa_cmd_key);
    simpleserial_addcmd('p', 33, rsa_cmd_message);
    simpleserial_addcmd('o', 1, rsa_cmd_read);

    while (1) {
        simpleserial_get();
    }
}
