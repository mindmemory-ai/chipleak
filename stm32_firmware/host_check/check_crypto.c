#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "power_hook.h"

#if defined(CHECK_AES)
#include "aes_impl.h"
#include "stm32f4xx_aes.h"
#elif defined(CHECK_SM4)
#include "sm4_impl.h"
#include "stm32f4xx_sm4.h"
#elif defined(CHECK_RSA)
#include "rsa_impl.h"
#include "rsa_kat.h"
#include "stm32f4xx_rsa.h"
#elif defined(CHECK_ECC)
#include "ecc_impl.h"
#include "stm32f4xx_ecc.h"
#elif defined(CHECK_SM2)
#include "sm2_impl.h"
#include "stm32f4xx_sm2.h"
#elif defined(CHECK_DILITHIUM)
#include "dilithium_impl.h"
#include "stm32f4xx_dilithium.h"
#elif defined(CHECK_KYBER)
#include "kyber_impl.h"
#include "kyber_kat.h"
#include "stm32f4xx_kyber.h"
#elif defined(CHECK_HQC)
#include "hqc_impl.h"
#include "hqc_kat.h"
#include "stm32f4xx_hqc.h"
#elif defined(CHECK_SPHINCS)
#include "sphincs_impl.h"
#include "sphincs_kat.h"
#include "stm32f4xx_sphincs.h"
#endif

static int fail(const char* name, const char* why) {
    printf("FAIL %s: %s\n", name, why);
    return 1;
}

static void print_hex(const uint8_t* p, int n) {
    int i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

static void put_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void fill_trace_cfg(uint8_t cfg[16], uint8_t mode, uint8_t cm, uint8_t order,
                           uint8_t noise, uint8_t std_x10, uint32_t mask_seed, uint32_t noise_seed) {
    memset(cfg, 0, 16);
    cfg[0] = POWER_CFG_VERSION;
    cfg[1] = mode;
    cfg[2] = cm;
    cfg[3] = order;
    cfg[4] = noise;
    cfg[5] = std_x10;
    put_u32(cfg + 8, mask_seed);
    put_u32(cfg + 12, noise_seed);
}

#if !defined(CHECK_AES)
static int status_is(const char* name, uint8_t got, uint8_t want) {
    if (got != want) {
        printf("%s status 0x%02x\n", name, got);
        return fail(name, "trace config status");
    }
    return 0;
}
#endif

static int expect_frame(const char* name, uint32_t nsamples, int allow_any_len) {
    PowerFrameView view;
    if (power_frame_count() != 1) {
        return fail(name, "expected one power frame");
    }
    if (power_frame_view(0, &view) != 0) {
        return fail(name, "power frame did not parse");
    }
    if (view.clip_count != 0) {
        return fail(name, "power frame clipped");
    }
    if (!allow_any_len && view.nsamples != nsamples) {
        printf("nsamples %u\n", view.nsamples);
        return fail(name, "unexpected trace length");
    }
    if (allow_any_len && view.nsamples == 0) {
        return fail(name, "empty power frame");
    }
    return 0;
}

#if defined(CHECK_AES)
int main(void) {
    const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    const uint8_t pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    const uint8_t expect[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
        0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t ct[16], back[16];
    AES_Impl_Context ctx;
    AES_Impl_Init(&ctx, key, NULL);
    AES_Impl_Encrypt_Block(&ctx, pt, ct);
    if (memcmp(ct, expect, 16) != 0) {
        printf("cipher "); print_hex(ct, 16); printf("\n");
        return fail("AES", "encrypt mismatch");
    }
    AES_Impl_Decrypt_Block(&ctx, ct, back);
    if (memcmp(back, pt, 16) != 0) return fail("AES", "decrypt mismatch");
    printf("PASS AES encrypt/decrypt\n");
    if (power_frame_count() != 0) return fail("AES", "crypto-only mode wrote a trace");

    {
        uint8_t cfg[16];
        uint8_t resp[64];
        uint8_t block[16];
        uint8_t ct[16];
        uint32_t rlen = 0;
        PowerFrameView view;
        int16_t* first = NULL;
        int16_t* clean = NULL;
        uint32_t clean_n = 0;
        const char* dump = "/tmp/chipleak_aes_clean.bin";
        FILE* out;
        int hw = 4; /* HW(Sbox(0x00)) = HW(0x63) */

        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 0, 0);
        cfg[0] = 2;
        AES_Init();
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        if (resp[0] != 0x03) return fail("AES", "bad version was accepted");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 0, 0);
        cfg[1] = 3;
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        if (resp[0] != 0x01) return fail("AES", "illegal mode was accepted");

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0x11111111u, 0x22222222u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        if (resp[0] != 0x00) return fail("AES", "trace config rejected");

        memcpy(block, pt, 16);
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (resp[0] != 0x00 || rlen < 19 || memcmp(resp + 3, expect, 16) != 0) {
            return fail("AES", "traced encrypt changed the ciphertext");
        }
        if (expect_frame("AES", POWER_AES_ENC_SAMPLES, 0) != 0) return 1;
        if (power_frame_view(0, &view) != 0) return fail("AES", "clean frame missing");
        if ((int)view.samples[28] - (int)view.samples[0] != 150 * hw) {
            printf("plateau %d idle %d\n", view.samples[28], view.samples[0]);
            return fail("AES", "first sbox plateau");
        }
        clean_n = view.nsamples;
        clean = (int16_t*)malloc(clean_n * sizeof(int16_t));
        if (!clean) return fail("AES", "oom");
        memcpy(clean, view.samples, clean_n * sizeof(int16_t));
        out = fopen(dump, "wb");
        if (!out) return fail("AES", "cannot write trace dump");
        fwrite(view.samples, sizeof(int16_t), view.nsamples, out);
        fclose(out);
        if (system("python3 stm32_firmware/host_check/compare_aes_wave.py /tmp/chipleak_aes_clean.bin") != 0) {
            return fail("AES", "waveform mismatch");
        }

        memcpy(ct, resp + 3, 16);
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_DECRYPT, ct, 16, resp, &rlen);
        if (resp[0] != 0x00 || memcmp(resp + 3, pt, 16) != 0) {
            return fail("AES", "traced decrypt mismatch");
        }
        if (expect_frame("AES", POWER_AES_DEC_SAMPLES, 0) != 0) return 1;

        fill_trace_cfg(cfg, 1, POWER_CM_SHUFFLE, 0, POWER_NOISE_OFF, 0, 0x11111111u, 0x22222222u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        if (resp[0] != 0x00) return fail("AES", "shuffle config");
        power_frame_clear();
        memcpy(block, pt, 16);
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (resp[0] != 0x00 || memcmp(resp + 3, expect, 16) != 0) {
            return fail("AES", "shuffle changed the ciphertext");
        }
        if (expect_frame("AES", POWER_AES_ENC_SAMPLES, 0) != 0) return 1;
        if (power_frame_view(0, &view) != 0) return fail("AES", "shuffle frame");
        if (view.nsamples != clean_n
            || memcmp(clean, view.samples, clean_n * sizeof(int16_t)) == 0) {
            return fail("AES", "shuffle left the trace unchanged");
        }

        fill_trace_cfg(cfg, 1, POWER_CM_HIDE, 0, POWER_NOISE_OFF, 0, 0x11111111u, 0x22222222u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        if (resp[0] != 0x00) return fail("AES", "hide config");
        power_frame_clear();
        memcpy(block, pt, 16);
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (resp[0] != 0x00 || memcmp(resp + 3, expect, 16) != 0) {
            return fail("AES", "hiding changed the ciphertext");
        }
        if (expect_frame("AES", POWER_AES_ENC_SAMPLES, 0) != 0) return 1;
        if (power_frame_view(0, &view) != 0) return fail("AES", "hide frame");
        if ((int)view.samples[28] - (int)view.samples[0] != 150 * 8) {
            return fail("AES", "hide plateau is not weight 8");
        }
        first = (int16_t*)malloc(view.nsamples * sizeof(int16_t));
        if (!first) return fail("AES", "oom");
        memcpy(first, view.samples, view.nsamples * sizeof(int16_t));
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (power_frame_view(0, &view) != 0) return fail("AES", "second hide frame");
        if (memcmp(first, view.samples, view.nsamples * sizeof(int16_t)) != 0) {
            free(first);
            return fail("AES", "hide traces differed");
        }
        free(first);
        first = NULL;
        free(clean);

        fill_trace_cfg(cfg, 1, POWER_CM_MASK, 1, POWER_NOISE_OFF, 0, 0x33333333u, 0x44444444u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        power_frame_clear();
        memcpy(block, pt, 16);
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (resp[0] != 0x00 || memcmp(resp + 3, expect, 16) != 0) {
            return fail("AES", "masking changed the ciphertext");
        }
        if (power_frame_view(0, &view) != 0) return fail("AES", "mask frame missing");
        first = (int16_t*)malloc(view.nsamples * sizeof(int16_t));
        if (!first) return fail("AES", "oom");
        memcpy(first, view.samples, view.nsamples * sizeof(int16_t));
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (memcmp(resp + 3, expect, 16) != 0) return fail("AES", "second masked encrypt");
        if (power_frame_view(0, &view) != 0) return fail("AES", "second mask frame");
        if (memcmp(first, view.samples, view.nsamples * sizeof(int16_t)) == 0) {
            free(first);
            return fail("AES", "masked traces were identical");
        }
        free(first);

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_GAUSS, 5, 0x55555555u, 0x66666666u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (power_frame_view(0, &view) != 0) return fail("AES", "gaussian frame");
        if (view.clip_count != 0) return fail("AES", "gaussian clipped");
        first = (int16_t*)malloc(view.nsamples * sizeof(int16_t));
        memcpy(first, view.samples, view.nsamples * sizeof(int16_t));
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (power_frame_view(0, &view) != 0) return fail("AES", "gaussian rerun");
        if (memcmp(first, view.samples, view.nsamples * sizeof(int16_t)) != 0) {
            free(first);
            return fail("AES", "gaussian traces were not reproducible");
        }
        free(first);

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_CHIP, 0, 0x77777777u, 0x88888888u);
        AES_ProcessCommand(AES_CMD_SET_TRACE, cfg, 16, resp, &rlen);
        power_frame_clear();
        AES_ProcessCommand(AES_CMD_ENCRYPT, block, 16, resp, &rlen);
        if (expect_frame("AES", POWER_AES_ENC_SAMPLES, 0) != 0) return 1;
    }
    printf("PASS AES power traces\n");
    return 0;
}
#elif defined(CHECK_SM4)
int main(void) {
    const uint8_t key[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t pt[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t expect[16] = {
        0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,
        0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46
    };
    uint8_t ct[16], back[16];
    SM4_Impl_Context ctx;
    SM4_Impl_Init(&ctx, key);
    SM4_Impl_Encrypt_Block(&ctx, pt, ct);
    if (memcmp(ct, expect, 16) != 0) {
        printf("cipher "); print_hex(ct, 16); printf("\n");
        return fail("SM4", "encrypt mismatch");
    }
    SM4_Impl_Decrypt_Block(&ctx, ct, back);
    if (memcmp(back, pt, 16) != 0) return fail("SM4", "decrypt mismatch");
    printf("PASS SM4 encrypt/decrypt\n");
    if (power_frame_count() != 0) return fail("SM4", "crypto-only mode wrote a trace");
    {
        uint8_t cfg[16];
        uint8_t ct[16];
        uint32_t olen = 0;
        uint8_t st[4];
        uint32_t slen = 0;
        SM4_Init();
        if (SM4_SetPassword((uint8_t*)key, 16) != HAL_OK) return fail("SM4", "set key");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 1, 1);
        cfg[0] = 2;
        if (SM4_ProcessCommand(SM4_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("SM4", "bad version returned OK");
        }
        if (status_is("SM4", st[0], 0x03)) return 1;
        cfg[0] = POWER_CFG_VERSION;
        cfg[1] = 3;
        if (SM4_ProcessCommand(SM4_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("SM4", "illegal mode returned OK");
        }
        if (status_is("SM4", st[0], 0x01)) return 1;
        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0x10101010u, 0x20202020u);
        if (SM4_ProcessCommand(SM4_CMD_SET_TRACE, cfg, 16, ct, &olen) != HAL_OK) {
            return fail("SM4", "trace config");
        }
        power_frame_clear();
        if (SM4_ProcessCommand(SM4_CMD_ENCRYPT, pt, 16, ct, &olen) != HAL_OK) {
            return fail("SM4", "traced encrypt");
        }
        if (memcmp(ct, expect, 16) != 0) return fail("SM4", "traced ciphertext");
        if (expect_frame("SM4", POWER_SM4_SAMPLES, 0) != 0) return 1;
    }
    printf("PASS SM4 power trace\n");
    return 0;
}
#elif defined(CHECK_RSA)
int main(void) {
    RSA_Impl_Context ctx;
    uint8_t ct[128], back[128];
    RSA_Impl_Init(&ctx);
    RSA_Impl_LoadKey(&ctx, rsa_key, 256);
    RSA_Impl_Encrypt(&ctx, rsa_plain, ct);
    if (memcmp(ct, rsa_cipher, 128) != 0) {
        printf("cipher "); print_hex(ct, 16); printf("...\n");
        return fail("RSA", "encrypt mismatch");
    }
    RSA_Impl_Decrypt(&ctx, ct, back);
    if (memcmp(back, rsa_plain, 128) != 0) return fail("RSA", "decrypt mismatch");
    printf("PASS RSA encrypt/decrypt\n");
    if (power_frame_count() != 0) return fail("RSA", "crypto-only mode wrote a trace");
    {
        uint8_t cfg[16];
        uint8_t ct[128];
        uint32_t olen = 0;
        uint8_t st[4];
        uint32_t slen = 0;
        RSA_Init();
        if (RSA_SetKey((uint8_t*)rsa_key, 256) != HAL_OK) return fail("RSA", "set key");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 1, 1);
        cfg[0] = 2;
        if (RSA_ProcessCommand(RSA_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("RSA", "bad version returned OK");
        }
        if (status_is("RSA", st[0], 0x03)) return 1;
        cfg[0] = POWER_CFG_VERSION;
        cfg[1] = 3;
        if (RSA_ProcessCommand(RSA_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("RSA", "illegal mode returned OK");
        }
        if (status_is("RSA", st[0], 0x01)) return 1;
        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0x30303030u, 0x40404040u);
        if (RSA_ProcessCommand(RSA_CMD_SET_TRACE, cfg, 16, ct, &olen) != HAL_OK) {
            return fail("RSA", "trace config");
        }
        power_frame_clear();
        if (RSA_ProcessCommand(RSA_CMD_ENCRYPT, rsa_plain, 128, ct, &olen) != HAL_OK) {
            return fail("RSA", "traced encrypt");
        }
        if (memcmp(ct, rsa_cipher, 128) != 0) return fail("RSA", "traced ciphertext");
        if (expect_frame("RSA", 0, 1) != 0) return 1;
    }
    printf("PASS RSA power trace\n");
    return 0;
}
#elif defined(CHECK_ECC)
static void store_pubkey(uint8_t out[64], const ECC_Impl_Context* ctx) {
    int i;
    for (i = 0; i < 8; i++) {
        int dst = (7 - i) * 4;
        uint32_t x = ctx->public_key.x[i];
        uint32_t y = ctx->public_key.y[i];
        out[dst] = (x >> 24) & 0xFF; out[dst+1] = (x >> 16) & 0xFF;
        out[dst+2] = (x >> 8) & 0xFF; out[dst+3] = x & 0xFF;
        out[32+dst] = (y >> 24) & 0xFF; out[33+dst] = (y >> 16) & 0xFF;
        out[34+dst] = (y >> 8) & 0xFF; out[35+dst] = y & 0xFF;
    }
}

int main(void) {
    const uint8_t d[32] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    };
    const uint8_t gx[32] = {
        0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,
        0xF8,0xBC,0xE6,0xE5,0x63,0xA4,0x40,0xF2,
        0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,
        0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96
    };
    const uint8_t gy[32] = {
        0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,
        0x8E,0xE7,0xEB,0x4A,0x7C,0x0F,0x9E,0x16,
        0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,
        0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5
    };
    uint8_t hash[32], pub[64], sig[64];
    ECC_Impl_Context ctx;
    int i;
    for (i = 0; i < 32; i++) hash[i] = (uint8_t)(0x20 + i);

    ECC_Impl_Init(&ctx);
    ECC_Impl_LoadKey(&ctx, d);
    ECC_Impl_ComputePublicKey(&ctx);
    store_pubkey(pub, &ctx);
    if (memcmp(pub, gx, 32) != 0 || memcmp(pub + 32, gy, 32) != 0) {
        printf("Q "); print_hex(pub, 32); printf("\n");
        return fail("ECC", "1*G is not the base point");
    }
    ECC_Impl_Sign(&ctx, hash, sig);
    if (!ECC_Impl_Verify(pub, hash, sig)) return fail("ECC", "verify rejected a valid signature");
    sig[0] ^= 0x01;
    if (ECC_Impl_Verify(pub, hash, sig)) return fail("ECC", "verify accepted a tampered signature");
    printf("PASS ECC sign/verify\n");
    if (power_frame_count() != 0) return fail("ECC", "crypto-only mode wrote a trace");
    {
        uint8_t cfg[16];
        uint8_t traced[64];
        uint32_t olen = 0;
        uint8_t st[4];
        uint32_t slen = 0;
        ECC_Init();
        if (ECC_SetKey((uint8_t*)d, 32) != HAL_OK) return fail("ECC", "set key");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 1, 1);
        cfg[0] = 2;
        if (ECC_ProcessCommand(ECC_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("ECC", "bad version returned OK");
        }
        if (status_is("ECC", st[0], 0x03)) return 1;
        cfg[0] = POWER_CFG_VERSION;
        cfg[1] = 3;
        if (ECC_ProcessCommand(ECC_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("ECC", "illegal mode returned OK");
        }
        if (status_is("ECC", st[0], 0x01)) return 1;
        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0x50505050u, 0x60606060u);
        if (ECC_ProcessCommand(ECC_CMD_SET_TRACE, cfg, 16, traced, &olen) != HAL_OK) {
            return fail("ECC", "trace config");
        }
        power_frame_clear();
        if (ECC_ProcessCommand(ECC_CMD_SIGN, hash, 32, traced, &olen) != HAL_OK) {
            return fail("ECC", "traced sign");
        }
        sig[0] ^= 0x01;
        if (olen != 64 || memcmp(traced, sig, 64) != 0) {
            return fail("ECC", "traced signature changed");
        }
        if (expect_frame("ECC", 0, 1) != 0) return 1;
    }
    printf("PASS ECC power trace\n");
    return 0;
}
#elif defined(CHECK_SM2)
static void store_pubkey(uint8_t out[64], const SM2_Impl_Context* ctx) {
    int i;
    for (i = 0; i < 8; i++) {
        int dst = (7 - i) * 4;
        uint32_t x = ctx->public_key.x[i];
        uint32_t y = ctx->public_key.y[i];
        out[dst] = (x >> 24) & 0xFF; out[dst+1] = (x >> 16) & 0xFF;
        out[dst+2] = (x >> 8) & 0xFF; out[dst+3] = x & 0xFF;
        out[32+dst] = (y >> 24) & 0xFF; out[33+dst] = (y >> 16) & 0xFF;
        out[34+dst] = (y >> 8) & 0xFF; out[35+dst] = y & 0xFF;
    }
}

int main(void) {
    const uint8_t d[32] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2
    };
    const uint8_t gx[32] = {
        0x32,0xC4,0xAE,0x2C,0x1F,0x19,0x81,0x19,
        0x5F,0x99,0x04,0x46,0x6A,0x39,0xC9,0x94,
        0x8F,0xE3,0x0B,0xBF,0xF2,0x66,0x0B,0xE1,
        0x71,0x5A,0x45,0x89,0x33,0x4C,0x74,0xC7
    };
    uint8_t hash[32], pub[64], sig[64];
    SM2_Impl_Context ctx;
    int i;
    for (i = 0; i < 32; i++) hash[i] = (uint8_t)(0x11 + i);

    SM2_Impl_Init(&ctx);
    SM2_Impl_LoadKey(&ctx, d);
    SM2_Impl_ComputePublicKey(&ctx);
    store_pubkey(pub, &ctx);
    /* 2*G must differ from G */
    if (memcmp(pub, gx, 32) == 0) return fail("SM2", "2*G collapsed to G");
    SM2_Impl_Sign(&ctx, hash, sig);
    if (!SM2_Impl_Verify(pub, hash, sig)) return fail("SM2", "verify rejected a valid signature");
    sig[63] ^= 0x01;
    if (SM2_Impl_Verify(pub, hash, sig)) return fail("SM2", "verify accepted a tampered signature");
    printf("PASS SM2 sign/verify\n");
    if (power_frame_count() != 0) return fail("SM2", "crypto-only mode wrote a trace");
    {
        uint8_t cfg[16];
        uint8_t traced[64];
        uint32_t olen = 0;
        uint8_t st[4];
        uint32_t slen = 0;
        SM2_Init();
        if (SM2_SetKey((uint8_t*)d, 32) != HAL_OK) return fail("SM2", "set key");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 1, 1);
        cfg[0] = 2;
        if (SM2_ProcessCommand(SM2_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("SM2", "bad version returned OK");
        }
        if (status_is("SM2", st[0], 0x03)) return 1;
        cfg[0] = POWER_CFG_VERSION;
        cfg[1] = 3;
        if (SM2_ProcessCommand(SM2_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("SM2", "illegal mode returned OK");
        }
        if (status_is("SM2", st[0], 0x01)) return 1;
        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0x90909090u, 0xA0A0A0A0u);
        if (SM2_ProcessCommand(SM2_CMD_SET_TRACE, cfg, 16, traced, &olen) != HAL_OK) {
            return fail("SM2", "trace config");
        }
        power_frame_clear();
        if (SM2_ProcessCommand(SM2_CMD_SIGN, hash, 32, traced, &olen) != HAL_OK) {
            return fail("SM2", "traced sign");
        }
        sig[63] ^= 0x01;
        if (olen != 64 || memcmp(traced, sig, 64) != 0) {
            return fail("SM2", "traced signature changed");
        }
        if (expect_frame("SM2", 0, 1) != 0) return 1;
    }
    printf("PASS SM2 power trace\n");
    return 0;
}
#elif defined(CHECK_DILITHIUM)
int main(void) {
    uint8_t seed[32], msg[32], sig[DILITHIUM_SIG_SIZE], bad[DILITHIUM_SIG_SIZE];
    Dilithium_Context ctx;
    int i;
    for (i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(i + 1);
        msg[i] = (uint8_t)(0x40 + i);
    }
    Dilithium_Impl_Init(&ctx);
    Dilithium_LoadKey(&ctx, seed);
    Dilithium_Sign(&ctx, msg, sig);
    if (!Dilithium_Verify(&ctx, msg, sig)) return fail("Dilithium", "verify rejected its own signature");
    memcpy(bad, sig, DILITHIUM_SIG_SIZE);
    bad[40] ^= 0x01;
    if (Dilithium_Verify(&ctx, msg, bad)) return fail("Dilithium", "verify accepted a tampered signature");
    printf("PASS Dilithium sign/verify\n");
    if (power_frame_count() != 0) return fail("Dilithium", "crypto-only mode wrote a trace");
    {
        uint8_t cfg[16];
        uint8_t traced[DILITHIUM_SIG_SIZE];
        uint32_t olen = 0;
        uint8_t st[4];
        uint32_t slen = 0;
        Dilithium_Init();
        if (Dilithium_SetKey(seed, 32) != HAL_OK) return fail("Dilithium", "set key");
        fill_trace_cfg(cfg, 1, 0, 0, 0, 0, 1, 1);
        cfg[0] = 2;
        if (Dilithium_ProcessCommand(DILITHIUM_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("Dilithium", "bad version returned OK");
        }
        if (status_is("Dilithium", st[0], 0x03)) return 1;
        cfg[0] = POWER_CFG_VERSION;
        cfg[1] = 3;
        if (Dilithium_ProcessCommand(DILITHIUM_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_ERROR) {
            return fail("Dilithium", "illegal mode returned OK");
        }
        if (status_is("Dilithium", st[0], 0x01)) return 1;
        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0xB1B1B1B1u, 0xC2C2C2C2u);
        if (Dilithium_ProcessCommand(DILITHIUM_CMD_SET_TRACE, cfg, 16, traced, &olen) != HAL_OK) {
            return fail("Dilithium", "trace config");
        }
        power_frame_clear();
        if (Dilithium_ProcessCommand(DILITHIUM_CMD_SIGN, msg, 32, traced, &olen) != HAL_OK) {
            return fail("Dilithium", "traced sign");
        }
        if (olen != DILITHIUM_SIG_SIZE || memcmp(traced, sig, DILITHIUM_SIG_SIZE) != 0) {
            return fail("Dilithium", "traced signature changed");
        }
        if (expect_frame("Dilithium", 0, 1) != 0) return 1;
    }
    printf("PASS Dilithium power trace\n");
    return 0;
}
#elif defined(CHECK_KYBER)
int main(void) {
    Kyber_Context ctx;
    uint8_t ct[KYBER_CIPHERTEXTBYTES];
    uint8_t ss[KYBER_SSBYTES];
    uint8_t ss2[KYBER_SSBYTES];
    uint8_t coins2[32];
    int i;

    Kyber_Impl_Init(&ctx);
    Kyber_LoadKey(&ctx, kyber_kat_seed);
    if (memcmp(ctx.pk, kyber_kat_pk, KYBER_PUBLICKEYBYTES) != 0)
        return fail("Kyber", "keypair public key does not match KAT");

    Kyber_Encapsulate(&ctx, kyber_kat_coins, ct, ss);
    if (memcmp(ct, kyber_kat_ct, KYBER_CIPHERTEXTBYTES) != 0)
        return fail("Kyber", "encaps ciphertext does not match KAT");
    if (memcmp(ss, kyber_kat_ss, KYBER_SSBYTES) != 0)
        return fail("Kyber", "encaps shared secret does not match KAT");

    Kyber_Decapsulate(&ctx, kyber_kat_ct, ss2);
    if (memcmp(ss2, kyber_kat_ss, KYBER_SSBYTES) != 0)
        return fail("Kyber", "decaps does not recover KAT shared secret");

    for (i = 0; i < 32; i++) coins2[i] = (uint8_t)(0x50 + i);
    Kyber_Encapsulate(&ctx, coins2, ct, ss);
    Kyber_Decapsulate(&ctx, ct, ss2);
    if (memcmp(ss, ss2, KYBER_SSBYTES) != 0)
        return fail("Kyber", "round-trip shared secret mismatch");

    Kyber_Encapsulate(&ctx, kyber_kat_coins, ct, ss);
    ct[0] ^= 0x01;
    Kyber_Decapsulate(&ctx, ct, ss2);
    if (memcmp(ss, ss2, KYBER_SSBYTES) == 0)
        return fail("Kyber", "tampered ciphertext recovered the real secret");

    printf("PASS Kyber kem\n");
    if (power_frame_count() != 0) return fail("Kyber", "crypto-only mode wrote a trace");

    {
        uint8_t seed[32];
        uint8_t cfg[16];
        uint8_t out[KYBER_CIPHERTEXTBYTES + KYBER_SSBYTES];
        uint8_t ss3[KYBER_SSBYTES];
        uint8_t st[4];
        uint32_t olen = 0;
        uint32_t slen = 0;

        memcpy(seed, kyber_kat_seed, 32);
        Kyber_Init();
        if (Kyber_SetKey(seed, 32) != HAL_OK) return fail("Kyber", "set key");

        /* tier-2: traced encaps must not change the result, and crypto-only writes no frame */
        power_frame_clear();
        if (Kyber_ProcessCommand(KYBER_CMD_ENCAPS, kyber_kat_coins, 32, out, &olen) != HAL_OK)
            return fail("Kyber", "encaps command");
        if (olen != KYBER_CIPHERTEXTBYTES + KYBER_SSBYTES ||
            memcmp(out, kyber_kat_ct, KYBER_CIPHERTEXTBYTES) != 0 ||
            memcmp(out + KYBER_CIPHERTEXTBYTES, kyber_kat_ss, KYBER_SSBYTES) != 0)
            return fail("Kyber", "encaps result changed");
        if (power_frame_count() != 0)
            return fail("Kyber", "crypto-only mode wrote a trace");

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0xB1B1B1B1u, 0xC2C2C2C2u);
        if (Kyber_ProcessCommand(KYBER_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_OK)
            return fail("Kyber", "trace config");

        power_frame_clear();
        if (Kyber_ProcessCommand(KYBER_CMD_DECAPS, kyber_kat_ct, KYBER_CIPHERTEXTBYTES, ss3, &olen) != HAL_OK)
            return fail("Kyber", "traced decaps command");
        if (olen != KYBER_SSBYTES || memcmp(ss3, kyber_kat_ss, KYBER_SSBYTES) != 0)
            return fail("Kyber", "traced decaps result changed");
        if (expect_frame("Kyber", 0, 1) != 0)
            return 1;
    }

    printf("PASS Kyber power trace\n");
    return 0;
}
#elif defined(CHECK_HQC)
int main(void) {
    HQC_Context ctx;
    uint8_t ct[HQC_CIPHERTEXTBYTES];
    uint8_t ss[HQC_SSBYTES];
    uint8_t ss2[HQC_SSBYTES];
    uint8_t coins2[HQC_SEEDBYTES];
    int i;

    HQC_Impl_Init(&ctx);
    HQC_LoadKey(&ctx, hqc_kat_seed);
    if (memcmp(ctx.sk + HQC_PK_OFFSET, hqc_kat_pk, HQC_PUBLICKEYBYTES) != 0)
        return fail("HQC", "keypair public key does not match KAT");

    HQC_Encapsulate(&ctx, hqc_kat_coins, ct, ss);
    if (memcmp(ct, hqc_kat_ct, HQC_CIPHERTEXTBYTES) != 0)
        return fail("HQC", "encaps ciphertext does not match KAT");
    if (memcmp(ss, hqc_kat_ss, HQC_SSBYTES) != 0)
        return fail("HQC", "encaps shared secret does not match KAT");

    HQC_Decapsulate(&ctx, hqc_kat_ct, ss2);
    if (memcmp(ss2, hqc_kat_ss, HQC_SSBYTES) != 0)
        return fail("HQC", "decaps does not recover KAT shared secret");

    for (i = 0; i < HQC_SEEDBYTES; i++) coins2[i] = (uint8_t)(0x50 + i);
    HQC_Encapsulate(&ctx, coins2, ct, ss);
    HQC_Decapsulate(&ctx, ct, ss2);
    if (memcmp(ss, ss2, HQC_SSBYTES) != 0)
        return fail("HQC", "round-trip shared secret mismatch");

    HQC_Encapsulate(&ctx, hqc_kat_coins, ct, ss);
    ct[0] ^= 0x01;
    HQC_Decapsulate(&ctx, ct, ss2);
    if (memcmp(ss, ss2, HQC_SSBYTES) == 0)
        return fail("HQC", "tampered ciphertext recovered the real secret");

    printf("PASS HQC kem\n");
    if (power_frame_count() != 0) return fail("HQC", "crypto-only mode wrote a trace");

    {
        uint8_t seed[HQC_SEEDBYTES];
        uint8_t cfg[16];
        uint8_t out[HQC_CIPHERTEXTBYTES + HQC_SSBYTES];
        uint8_t ss3[HQC_SSBYTES];
        uint8_t st[4];
        uint32_t olen = 0;
        uint32_t slen = 0;

        memcpy(seed, hqc_kat_seed, HQC_SEEDBYTES);
        HQC_Init();
        if (HQC_SetKey(seed, HQC_SEEDBYTES) != HAL_OK) return fail("HQC", "set key");

        /* tier-2: traced encaps must not change the result, and crypto-only writes no frame */
        power_frame_clear();
        if (HQC_ProcessCommand(HQC_CMD_ENCAPS, hqc_kat_coins, HQC_SEEDBYTES, out, &olen) != HAL_OK)
            return fail("HQC", "encaps command");
        if (olen != HQC_CIPHERTEXTBYTES + HQC_SSBYTES ||
            memcmp(out, hqc_kat_ct, HQC_CIPHERTEXTBYTES) != 0 ||
            memcmp(out + HQC_CIPHERTEXTBYTES, hqc_kat_ss, HQC_SSBYTES) != 0)
            return fail("HQC", "encaps result changed");
        if (power_frame_count() != 0)
            return fail("HQC", "crypto-only mode wrote a trace");

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0xB1B1B1B1u, 0xC2C2C2C2u);
        if (HQC_ProcessCommand(HQC_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_OK)
            return fail("HQC", "trace config");

        power_frame_clear();
        if (HQC_ProcessCommand(HQC_CMD_DECAPS, hqc_kat_ct, HQC_CIPHERTEXTBYTES, ss3, &olen) != HAL_OK)
            return fail("HQC", "traced decaps command");
        if (olen != HQC_SSBYTES || memcmp(ss3, hqc_kat_ss, HQC_SSBYTES) != 0)
            return fail("HQC", "traced decaps result changed");
        if (expect_frame("HQC", 0, 1) != 0)
            return 1;
    }

    printf("PASS HQC power trace\n");
    return 0;
}
#elif defined(CHECK_SPHINCS)
int main(void) {
    SPHINCS_Context ctx;
    uint8_t sig[SPHINCS_SIGBYTES];
    uint8_t sig2[SPHINCS_SIGBYTES];
    size_t siglen = 0;
    size_t siglen2 = 0;
    uint8_t msg2[SPHINCS_MSGBYTES];
    int i;

    SPHINCS_Impl_Init(&ctx);
    SPHINCS_LoadKey(&ctx, sphincs_kat_seed);
    if (memcmp(ctx.pk, sphincs_kat_pk, SPHINCS_PUBLICKEYBYTES) != 0)
        return fail("SPHINCS", "keypair public key does not match KAT");

    SPHINCS_Sign(&ctx, sphincs_kat_msg, SPHINCS_MSGBYTES, sig, &siglen);
    if (siglen != SPHINCS_SIGBYTES || memcmp(sig, sphincs_kat_sig, SPHINCS_SIGBYTES) != 0)
        return fail("SPHINCS", "signature does not match KAT");

    if (!SPHINCS_Verify(&ctx, sphincs_kat_msg, SPHINCS_MSGBYTES, sig, siglen))
        return fail("SPHINCS", "verify rejected its own signature");

    sig[0] ^= 0x01;
    if (SPHINCS_Verify(&ctx, sphincs_kat_msg, SPHINCS_MSGBYTES, sig, siglen))
        return fail("SPHINCS", "verify accepted a tampered signature");

    for (i = 0; i < SPHINCS_MSGBYTES; i++) msg2[i] = (uint8_t)(0x80 + i);
    SPHINCS_Sign(&ctx, msg2, SPHINCS_MSGBYTES, sig2, &siglen2);
    if (siglen2 != SPHINCS_SIGBYTES || !SPHINCS_Verify(&ctx, msg2, SPHINCS_MSGBYTES, sig2, siglen2))
        return fail("SPHINCS", "round-trip sign/verify mismatch");

    printf("PASS SPHINCS sign/verify\n");
    if (power_frame_count() != 0) return fail("SPHINCS", "crypto-only mode wrote a trace");

    {
        uint8_t seed[SPHINCS_SEEDBYTES];
        uint8_t cfg[16];
        uint8_t out[SPHINCS_SIGBYTES];
        uint8_t st[4];
        uint32_t olen = 0;
        uint32_t slen = 0;

        memcpy(seed, sphincs_kat_seed, SPHINCS_SEEDBYTES);
        SPHINCS_Init();
        if (SPHINCS_SetKey(seed, SPHINCS_SEEDBYTES) != HAL_OK) return fail("SPHINCS", "set key");

        /* tier-2: crypto-only sign must not change the result or write a frame */
        power_frame_clear();
        if (SPHINCS_ProcessCommand(SPHINCS_CMD_SIGN, sphincs_kat_msg, SPHINCS_MSGBYTES, out, &olen) != HAL_OK)
            return fail("SPHINCS", "sign command");
        if (olen != SPHINCS_SIGBYTES || memcmp(out, sphincs_kat_sig, SPHINCS_SIGBYTES) != 0)
            return fail("SPHINCS", "sign result changed");
        if (power_frame_count() != 0)
            return fail("SPHINCS", "crypto-only mode wrote a trace");

        fill_trace_cfg(cfg, 1, 0, 0, POWER_NOISE_OFF, 0, 0xB1B1B1B1u, 0xC2C2C2C2u);
        if (SPHINCS_ProcessCommand(SPHINCS_CMD_SET_TRACE, cfg, 16, st, &slen) != HAL_OK)
            return fail("SPHINCS", "trace config");

        power_frame_clear();
        if (SPHINCS_ProcessCommand(SPHINCS_CMD_SIGN, sphincs_kat_msg, SPHINCS_MSGBYTES, out, &olen) != HAL_OK)
            return fail("SPHINCS", "traced sign command");
        if (olen != SPHINCS_SIGBYTES || memcmp(out, sphincs_kat_sig, SPHINCS_SIGBYTES) != 0)
            return fail("SPHINCS", "traced sign result changed");
        if (expect_frame("SPHINCS", 0, 1) != 0)
            return 1;
    }

    printf("PASS SPHINCS power trace\n");
    return 0;
}
#else
int main(void) { return fail("check", "no algorithm selected"); }
#endif
