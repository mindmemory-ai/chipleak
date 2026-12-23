/**
 * ECC标准实现（NIST P-256曲线）
 * Complete的Elliptic Curve运算实现
 * 适用于Side-Channel Attack研究
 */

#include "ecc_impl.h"
#include "power_hook.h"
#include <string.h>

/* ========== P-256曲线Parameters ========== */

/* P-256素数域: p = 2^256 - 2^224 + 2^192 + 2^96 - 1 */
static const uint32_t P256_P[8] = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
    0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF
};

/* P-256曲线Parametersa: a = -3 mod p */
static const uint32_t P256_A[8] = {
    0xFFFFFFFC, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
    0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF
};

/* P-256曲线Parametersb */
static const uint32_t P256_B[8] = {
    0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
    0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8
};

/* P-256基点G的x坐标 */
static const uint32_t P256_GX[8] = {
    0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81,
    0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2
};

/* P-256基点G的y坐标 */
static const uint32_t P256_GY[8] = {
    0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357,
    0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2
};

/* P-256阶n（基点的阶） */
static const uint32_t P256_N[8] = {
    0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD,
    0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0xFFFFFFFF
};

/* ========== 大数运算Function ========== */

/**
 * 大数Compare
 */
static int bn_cmp(const uint32_t* a, const uint32_t* b)
{
    int i;
    for (i = 7; i >= 0; i--) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return -1;
    }
    return 0;
}

/**
 * 大数加法：result = a + b（Not考虑模）
 * @return 进位
 */
static uint32_t bn_add(uint32_t* result, const uint32_t* a, const uint32_t* b)
{
    uint64_t carry = 0;
    int i;
    
    for (i = 0; i < 8; i++) {
        uint64_t sum = (uint64_t)a[i] + b[i] + carry;
        result[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    return (uint32_t)carry;
}

/**
 * 大数减法：result = a - b（False设a >= b）
 * @return 借位
 */
static uint32_t bn_sub(uint32_t* result, const uint32_t* a, const uint32_t* b)
{
    uint64_t borrow = 0;
    int i;
    
    for (i = 0; i < 8; i++) {
        uint64_t diff = (uint64_t)a[i] - b[i] - borrow;
        result[i] = (uint32_t)diff;
        borrow = (diff >> 32) ? 1 : 0;
    }
    return (uint32_t)borrow;
}

/**
 * 大数左移1位
 */
static void bn_shl1(uint32_t* a)
{
    uint32_t carry = 0;
    int i;
    
    for (i = 0; i < 8; i++) {
        uint32_t new_carry = (a[i] >> 31) & 1;
        a[i] = (a[i] << 1) | carry;
        carry = new_carry;
    }
}

/**
 * 大数右移1位
 */
static void bn_shr1(uint32_t* a)
{
    int i;
    for (i = 0; i < 7; i++) {
        a[i] = (a[i] >> 1) | (a[i + 1] << 31);
    }
    a[7] >>= 1;
}

/**
 * 模加法：result = (a + b) mod p
 */
static void bn_modadd(uint32_t* result, const uint32_t* a, const uint32_t* b, const uint32_t* p)
{
    uint32_t temp[8];
    uint32_t carry;
    
    carry = bn_add(temp, a, b);
    
    /* IfHas进位Ortemp >= p，则减去p */
    if (carry || bn_cmp(temp, p) >= 0) {
        bn_sub(result, temp, p);
    } else {
        memcpy(result, temp, sizeof(temp));
    }
}

/**
 * 模减法：result = (a - b) mod p
 */
static void bn_modsub(uint32_t* result, const uint32_t* a, const uint32_t* b, const uint32_t* p)
{
    uint32_t borrow;
    
    borrow = bn_sub(result, a, b);
    
    /* IfHas借位，加上p */
    if (borrow) {
        uint32_t temp[8];
        memcpy(temp, result, 32);
        bn_add(result, temp, p);
    }
}

static int bn16_cmp(const uint32_t* a, const uint32_t* b)
{
    int i;
    for (i = 15; i >= 0; i--) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return -1;
    }
    return 0;
}

static void bn16_shl1(uint32_t* a)
{
    uint32_t carry = 0;
    int i;
    for (i = 0; i < 16; i++) {
        uint32_t next = (a[i] >> 31) & 1;
        a[i] = (a[i] << 1) | carry;
        carry = next;
    }
}

static void bn16_shr1(uint32_t* a)
{
    int i;
    for (i = 0; i < 15; i++) {
        a[i] = (a[i] >> 1) | (a[i + 1] << 31);
    }
    a[15] >>= 1;
}

static void bn16_sub(uint32_t* result, const uint32_t* a, const uint32_t* b)
{
    uint64_t borrow = 0;
    int i;
    for (i = 0; i < 16; i++) {
        uint64_t diff = (uint64_t)a[i] - b[i] - borrow;
        result[i] = (uint32_t)diff;
        borrow = (diff >> 32) ? 1 : 0;
    }
}

/* 512 位乘积对 256 位模数做二进制长除 */
static void bn_reduce_wide(uint32_t* result, const uint32_t* product, const uint32_t* p)
{
    uint32_t acc[16];
    uint32_t div[16];
    uint32_t mod[16];
    int shift = 0;

    memcpy(acc, product, 64);
    memset(div, 0, sizeof(div));
    memcpy(div, p, 32);

    while (shift < 256 && (div[15] & 0x80000000u) == 0 && bn16_cmp(acc, div) >= 0) {
        bn16_shl1(div);
        shift++;
    }
    while (shift > 0) {
        bn16_shr1(div);
        shift--;
        if (bn16_cmp(acc, div) >= 0) {
            bn16_sub(acc, acc, div);
        }
    }

    memset(mod, 0, sizeof(mod));
    memcpy(mod, p, 32);
    while (bn16_cmp(acc, mod) >= 0) {
        bn16_sub(acc, acc, mod);
    }
    memcpy(result, acc, 32);
}

/**
 * 模乘法：result = (a * b) mod p
 */
static void bn_modmul(uint32_t* result, const uint32_t* a, const uint32_t* b, const uint32_t* p)
{
    uint64_t temp[16] = {0};
    uint32_t product[16] = {0};
    int i, j;

    for (i = 0; i < 8; i++) {
        uint64_t carry = 0;
        for (j = 0; j < 8; j++) {
            temp[i + j] += (uint64_t)a[i] * b[j] + carry;
            carry = temp[i + j] >> 32;
            temp[i + j] &= 0xFFFFFFFF;
        }
        temp[i + 8] += carry;
    }

    {
        uint64_t extra = 0;
        for (i = 0; i < 16; i++) {
            uint64_t value = temp[i] + extra;
            product[i] = (uint32_t)value;
            extra = value >> 32;
        }
    }
    bn_reduce_wide(result, product, p);
}

/**
 * 模平方：result = (a * a) mod p
 */
static void bn_modsqr(uint32_t* result, const uint32_t* a, const uint32_t* p)
{
    bn_modmul(result, a, a, p);
}

/**
 * 模逆：result = a^(-1) mod p （费马小定理：a^(p-2) mod p）
 * 简化实现：Use扩展欧几里得Algorithm的简化Version
 */
static void bn_modinv(uint32_t* result, const uint32_t* a, const uint32_t* p)
{
    /* Use费马小定理: a^(-1) = a^(p-2) mod p */
    /* 这里Use简化的二进制模幂Algorithm */
    uint32_t power[8], temp[8];
    uint32_t exp[8];
    int i, j;
    
    /* exp = p - 2 */
    memcpy(exp, p, 32);
    if (exp[0] >= 2) {
        exp[0] -= 2;
    } else {
        exp[0] = 0xFFFFFFFE;
        /* Process借位 */
        for (i = 1; i < 8; i++) {
            if (exp[i] > 0) {
                exp[i]--;
                break;
            }
            exp[i] = 0xFFFFFFFF;
        }
    }
    
    /* result = 1 */
    memset(result, 0, 32);
    result[0] = 1;
    
    /* power = a */
    memcpy(power, a, 32);
    
    /* 二进制模幂 */
    for (i = 0; i < 8; i++) {
        for (j = 0; j < 32; j++) {
            if (exp[i] & (1U << j)) {
                bn_modmul(temp, result, power, p);
                memcpy(result, temp, 32);
            }
            bn_modmul(temp, power, power, p);
            memcpy(power, temp, 32);
        }
    }
}

/* ========== Elliptic Curve点运算 ========== */

/**
 * 点加法：R = P + Q（标准Elliptic Curve点加法）
 */
static void ecc_point_add(ECC_Point* R, const ECC_Point* P, const ECC_Point* Q, const uint32_t* p)
{
    uint32_t lambda[8], temp1[8], temp2[8];
    uint32_t x3[8], y3[8];
    int is_double = 0;
    
    /* ProcessNo穷远点 */
    if (P->infinity) {
        memcpy(R, Q, sizeof(ECC_Point));
        return;
    }
    if (Q->infinity) {
        memcpy(R, P, sizeof(ECC_Point));
        return;
    }
    
    /* IfP == Q，Use点倍乘 */
    if (bn_cmp(P->x, Q->x) == 0 && bn_cmp(P->y, Q->y) != 0) {
        R->infinity = 1;
        return;
    }

    if (bn_cmp(P->x, Q->x) == 0 && bn_cmp(P->y, Q->y) == 0) {
        is_double = 1;
        /* 点倍乘：lambda = (3*x^2 + a) / (2*y) */
        /* 简化：UseP-256曲线a=-3的性质 */
        
        /* temp1 = 3 * x^2 */
        bn_modsqr(temp1, P->x, p);
        bn_modadd(temp2, temp1, temp1, p);
        bn_modadd(temp1, temp2, temp1, p);  // temp1 = 3*x^2
        
        /* temp1 = 3*x^2 - 3 = 3*(x^2 - 1) */
        uint32_t three[8] = {3, 0, 0, 0, 0, 0, 0, 0};
        bn_modsub(temp1, temp1, three, p);
        
        /* temp2 = 2 * y */
        bn_modadd(temp2, P->y, P->y, p);
        
        /* lambda = temp1 / temp2 = temp1 * temp2^(-1) */
        uint32_t inv[8];
        bn_modinv(inv, temp2, p);
        bn_modmul(lambda, temp1, inv, p);
    } else {
        /* 普通点加：lambda = (y2 - y1) / (x2 - x1) */
        bn_modsub(temp1, Q->y, P->y, p);
        bn_modsub(temp2, Q->x, P->x, p);
        
        uint32_t inv[8];
        bn_modinv(inv, temp2, p);
        bn_modmul(lambda, temp1, inv, p);
    }
    
    /* x3 = lambda^2 - x1 - x2 */
    bn_modsqr(temp1, lambda, p);
    bn_modsub(temp2, temp1, P->x, p);
    bn_modsub(x3, temp2, Q->x, p);
    
    /* y3 = lambda * (x1 - x3) - y1 */
    bn_modsub(temp1, P->x, x3, p);
    bn_modmul(temp2, lambda, temp1, p);
    bn_modsub(y3, temp2, P->y, p);
    
    /* SaveResult */
    memcpy(R->x, x3, 32);
    memcpy(R->y, y3, 32);
    R->infinity = 0;
    if (power_session_active()) {
        uint8_t b = (uint8_t)(x3[0] & 0xFF);
        int hw = 0;
        b = (uint8_t)(b - ((b >> 1) & 0x55));
        b = (uint8_t)((b & 0x33) + ((b >> 2) & 0x33));
        hw = (b + (b >> 4)) & 0x0F;
        power_emit_weight(is_double ? POWER_TPL_ECC_DBL : POWER_TPL_ECC_ADD, hw);
    }
}

/**
 * Scalar乘法：R = k * P（二进制Method）
 * 这YesECC的核心运算，Side-Channel Attack的主要目标
 */
static void ecc_point_mul(ECC_Point* R, const uint32_t* k, const ECC_Point* P, const uint32_t* p)
{
    ECC_Point Q, temp;
    int i, j;
    
    /* R = O (No穷远点) */
    R->infinity = 1;
    
    /* Q = P */
    memcpy(&Q, P, sizeof(ECC_Point));
    
    /* 二进制Method（From低位To高位） */
    for (i = 0; i < 8; i++) {
        for (j = 0; j < 32; j++) {
            /* Ifk的第(i*32+j)位Yes1 */
            if (k[i] & (1U << j)) {
                /* R = R + Q */
                memcpy(&temp, R, sizeof(ECC_Point));
                ecc_point_add(R, &temp, &Q, p);
            }
            
            /* Q = 2*Q */
            memcpy(&temp, &Q, sizeof(ECC_Point));
            ecc_point_add(&Q, &temp, &temp, p);
        }
    }
}

/* ========== ECC接口实现 ========== */

/**
 * InitializeECC上下文
 */
void ECC_Impl_Init(ECC_Impl_Context* ctx)
{
    memset(ctx, 0, sizeof(ECC_Impl_Context));
    ctx->key_loaded = 0;
}

/**
 * LoadECC私钥
 */
static void bn_load_be(uint32_t out[8], const uint8_t in[32])
{
    int i;
    for (i = 0; i < 8; i++) {
        int src = (7 - i) * 4;
        out[i] = ((uint32_t)in[src] << 24) |
                 ((uint32_t)in[src + 1] << 16) |
                 ((uint32_t)in[src + 2] << 8) |
                 (uint32_t)in[src + 3];
    }
}

static void bn_store_be(uint8_t out[32], const uint32_t in[8])
{
    int i;
    for (i = 0; i < 8; i++) {
        int dst = (7 - i) * 4;
        out[dst]     = (in[i] >> 24) & 0xFF;
        out[dst + 1] = (in[i] >> 16) & 0xFF;
        out[dst + 2] = (in[i] >> 8) & 0xFF;
        out[dst + 3] = in[i] & 0xFF;
    }
}

static int bn_is_zero(const uint32_t a[8])
{
    int i;
    for (i = 0; i < 8; i++) {
        if (a[i] != 0) return 0;
    }
    return 1;
}

static void bn_mod_order(uint32_t out[8], const uint32_t in[8], const uint32_t order[8])
{
    if (bn_cmp(in, order) >= 0) {
        bn_sub(out, in, order);
    } else {
        memcpy(out, in, 32);
    }
}

void ECC_Impl_LoadKey(ECC_Impl_Context* ctx, const uint8_t* private_key)
{
    bn_load_be(ctx->private_key, private_key);
    
    ctx->key_loaded = 1;
}

/**
 * Calculate公钥：Q = d * G
 */
void ECC_Impl_ComputePublicKey(ECC_Impl_Context* ctx)
{
    ECC_Point G;
    
    if (!ctx->key_loaded) {
        return;
    }
    
    /* Settings基点G */
    memcpy(G.x, P256_GX, 32);
    memcpy(G.y, P256_GY, 32);
    G.infinity = 0;
    
    /* Q = d * G */
    ecc_point_mul(&ctx->public_key, ctx->private_key, &G, P256_P);
}

/**
 * ECDHKey交换：shared = d * Q_peer
 */
void ECC_Impl_ECDH(const ECC_Impl_Context* ctx, const uint8_t* peer_pubkey, uint8_t* shared_secret)
{
    ECC_Point peer_point, shared_point;
    
    if (!ctx->key_loaded) {
        memset(shared_secret, 0, 32);
        return;
    }
    
    bn_load_be(peer_point.x, peer_pubkey);
    bn_load_be(peer_point.y, peer_pubkey + 32);
    peer_point.infinity = 0;
    
    ecc_point_mul(&shared_point, ctx->private_key, &peer_point, P256_P);
    bn_store_be(shared_secret, shared_point.x);
}

static void ecc_basepoint(ECC_Point* G)
{
    memcpy(G->x, P256_GX, 32);
    memcpy(G->y, P256_GY, 32);
    G->infinity = 0;
}

/**
 * ECDSA 签名。k 取消息哈希，便于固件复现。
 * r = (kG).x mod n
 * s = k^{-1} (z + r d) mod n
 */
void ECC_Impl_Sign(const ECC_Impl_Context* ctx, const uint8_t* hash, uint8_t* signature)
{
    uint32_t k[8], z[8], r[8], s[8], rd[8], sum[8], kinv[8];
    ECC_Point R;
    ECC_Point G;

    if (!ctx->key_loaded) {
        memset(signature, 0, 64);
        return;
    }

    bn_load_be(k, hash);
    bn_load_be(z, hash);
    bn_mod_order(k, k, P256_N);
    bn_mod_order(z, z, P256_N);
    if (bn_is_zero(k)) {
        memset(signature, 0, 64);
        return;
    }

    ecc_basepoint(&G);
    ecc_point_mul(&R, k, &G, P256_P);
    if (R.infinity) {
        memset(signature, 0, 64);
        return;
    }

    bn_mod_order(r, R.x, P256_N);
    if (bn_is_zero(r)) {
        memset(signature, 0, 64);
        return;
    }

    bn_modmul(rd, r, ctx->private_key, P256_N);
    bn_modadd(sum, z, rd, P256_N);
    bn_modinv(kinv, k, P256_N);
    bn_modmul(s, kinv, sum, P256_N);
    if (bn_is_zero(s)) {
        memset(signature, 0, 64);
        return;
    }

    bn_store_be(signature, r);
    bn_store_be(signature + 32, s);
}

/**
 * ECDSA 验签：u1 = z s^{-1}, u2 = r s^{-1}, 检查 (u1 G + u2 Q).x ≡ r (mod n)
 */
int ECC_Impl_Verify(const uint8_t* pubkey, const uint8_t* hash, const uint8_t* signature)
{
    uint32_t r[8], s[8], z[8], w[8], u1[8], u2[8], rx[8];
    ECC_Point Q, G, R1, R2, R;

    bn_load_be(r, signature);
    bn_load_be(s, signature + 32);
    bn_load_be(z, hash);
    if (bn_is_zero(r) || bn_is_zero(s)) return 0;
    if (bn_cmp(r, P256_N) >= 0 || bn_cmp(s, P256_N) >= 0) return 0;

    bn_load_be(Q.x, pubkey);
    bn_load_be(Q.y, pubkey + 32);
    Q.infinity = 0;

    bn_modinv(w, s, P256_N);
    bn_modmul(u1, z, w, P256_N);
    bn_modmul(u2, r, w, P256_N);

    ecc_basepoint(&G);
    ecc_point_mul(&R1, u1, &G, P256_P);
    ecc_point_mul(&R2, u2, &Q, P256_P);
    ecc_point_add(&R, &R1, &R2, P256_P);
    if (R.infinity) return 0;

    bn_mod_order(rx, R.x, P256_N);
    return bn_cmp(rx, r) == 0;
}
