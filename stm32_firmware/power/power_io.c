#include "power_internal.h"
#include <stdlib.h>
#include <string.h>

static int session_on;
static uint8_t session_algo;
static uint8_t session_op;
static uint16_t session_trace_id;
static uint32_t mask_snap;
static uint32_t noise_snap;
static uint32_t expected_n;
static uint32_t appended;
static uint32_t sent;
static uint16_t clip_count;
static int header_done;
static uint16_t body_crc;
static uint16_t trace_seq[8];

static int16_t stack_buf[POWER_BUF_SAMPLES];
static int16_t* raw_buf = stack_buf;
static uint32_t raw_cap = POWER_BUF_SAMPLES;
static uint32_t raw_n;
static int grow_failed;

#ifdef HOST_CHECK
static uint8_t* frame;
static uint32_t frame_len;
static uint32_t frame_cap;
#else
#define USART2_BASE 0x40004400UL
#define GPIOA_BASE  0x40020000UL
#define RCC_BASE    0x40023800UL
#define DMA1_BASE   0x40026000UL

static int target_ready;

/* HSI 16 MHz and HSE 8 MHz match the CMSIS defaults in stm32f4xx.h. */
static uint32_t apb1_hz(void) {
    volatile uint32_t* cfgr = (volatile uint32_t*)(RCC_BASE + 0x08);
    volatile uint32_t* pllcfgr = (volatile uint32_t*)(RCC_BASE + 0x04);
    static const uint8_t ahb_shift[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 6, 7, 8, 9
    };
    uint32_t cf = *cfgr;
    uint32_t sws = (cf >> 2) & 3u;
    uint32_t sys = 16000000u;
    uint32_t hclk;
    uint32_t ppre1;

    if (sws == 1u) {
        sys = 8000000u;
    } else if (sws == 2u) {
        uint32_t pll = *pllcfgr;
        uint32_t pllm = pll & 0x3Fu;
        uint32_t plln = (pll >> 6) & 0x1FFu;
        uint32_t pllp = (((pll >> 16) & 3u) + 1u) * 2u;
        uint32_t src = (pll & (1u << 22)) ? 8000000u : 16000000u;
        if (pllm != 0 && plln != 0 && pllp != 0) {
            sys = (uint32_t)(((uint64_t)src / pllm) * plln / pllp);
        }
    }
    hclk = sys >> ahb_shift[(cf >> 4) & 0xFu];
    ppre1 = (cf >> 10) & 7u;
    if (ppre1 < 4u) {
        return hclk;
    }
    return hclk >> (ppre1 - 3u);
}

/* Oversampling by 16. BRR is USARTDIV in 1/16 baud units, rounded. */
static uint32_t usart_brr(uint32_t pclk, uint32_t baud) {
    uint64_t ticks = (uint64_t)pclk << 4;
    uint64_t div = ticks / baud;
    uint64_t rem = ticks % baud;
    if (rem * 2u >= baud) {
        div++;
    }
    return (uint32_t)div;
}

static void target_init(void) {
    volatile uint32_t* rcc_ahb1 = (volatile uint32_t*)(RCC_BASE + 0x30);
    volatile uint32_t* rcc_apb1 = (volatile uint32_t*)(RCC_BASE + 0x40);
    volatile uint32_t* moder = (volatile uint32_t*)(GPIOA_BASE + 0x00);
    volatile uint32_t* ospeed = (volatile uint32_t*)(GPIOA_BASE + 0x08);
    volatile uint32_t* afrl = (volatile uint32_t*)(GPIOA_BASE + 0x20);
    volatile uint32_t* cr1 = (volatile uint32_t*)(USART2_BASE + 0x0C);
    volatile uint32_t* brr = (volatile uint32_t*)(USART2_BASE + 0x08);
    volatile uint32_t* cr3 = (volatile uint32_t*)(USART2_BASE + 0x14);
    uint32_t m;
    uint32_t a;

    if (target_ready) {
        return;
    }
    *rcc_ahb1 |= (1u << 0) | (1u << 21);
    *rcc_apb1 |= (1u << 17);
    (void)*rcc_ahb1;

    m = *moder;
    m &= ~((3u << 4) | (3u << 6) | (3u << 8));
    m |= (2u << 4) | (2u << 6) | (1u << 8);
    *moder = m;
    *ospeed |= (3u << 4) | (3u << 6);
    a = *afrl;
    a &= ~((0xFu << 8) | (0xFu << 12));
    a |= (7u << 8) | (7u << 12);
    *afrl = a;

    /* 921600 from the APB1 clock SystemInit actually leaves.
     * Reset and SystemInit both keep HSI 16 MHz with APB1 undivided. */
    *brr = usart_brr(apb1_hz(), 921600u);
    *cr3 |= (1u << 7);
    *cr1 |= (1u << 3) | (1u << 13);
    target_ready = 1;
}

static void target_trigger(int high) {
    volatile uint32_t* odr = (volatile uint32_t*)(GPIOA_BASE + 0x14);
    target_init();
    if (high) {
        *odr |= (1u << 4);
    } else {
        *odr &= ~(1u << 4);
    }
}

static void target_wait_tx_empty(void) {
    volatile uint32_t* sr = (volatile uint32_t*)(USART2_BASE + 0x00);
    uint32_t spins = 0;
    /* TC (bit 6): the shift register has emptied after the last DMA byte. */
    while ((*sr & (1u << 6)) == 0) {
        if (++spins > 8000000u) {
            return;
        }
    }
}

static int target_dma(const uint8_t* data, uint32_t len) {
    volatile uint32_t* cr = (volatile uint32_t*)(DMA1_BASE + 0xA0);
    volatile uint32_t* ndtr = (volatile uint32_t*)(DMA1_BASE + 0xA8);
    volatile uint32_t* par = (volatile uint32_t*)(DMA1_BASE + 0xAC);
    volatile uint32_t* m0ar = (volatile uint32_t*)(DMA1_BASE + 0xB0);
    volatile uint32_t* hifcr = (volatile uint32_t*)(DMA1_BASE + 0x0C);
    volatile uint32_t* hisr = (volatile uint32_t*)(DMA1_BASE + 0x04);

    target_init();
    while (len > 0) {
        uint32_t chunk = len > 65535u ? 65535u : len;
        uint32_t spins = 0;
        *cr &= ~1u;
        while (*cr & 1u) {
            if (++spins > 8000000u) {
                return -1;
            }
        }
        *hifcr = 0x003D0000u;
        *par = USART2_BASE + 0x04;
        *m0ar = (uint32_t)(uintptr_t)data;
        *ndtr = chunk;
        *cr = (4u << 25) | (1u << 10) | (1u << 6);
        __asm__ volatile("dsb" ::: "memory");
        *cr |= 1u;
        spins = 0;
        for (;;) {
            uint32_t flags = *hisr;
            if (flags & (1u << 21)) {
                break;
            }
            /* TEIF6 or FEIF6: stop instead of spinning. */
            if ((flags & ((1u << 19) | (1u << 16))) || ++spins > 8000000u) {
                *cr &= ~1u;
                *hifcr = 0x003D0000u;
                return -1;
            }
        }
        *cr &= ~1u;
        *hifcr = 0x003D0000u;
        data += chunk;
        len -= chunk;
    }
    return 0;
}
#endif

static uint16_t crc16_update(uint16_t crc, const uint8_t* p, uint32_t n) {
    uint32_t i;
    int b;
    for (i = 0; i < n; i++) {
        crc ^= (uint16_t)p[i] << 8;
        for (b = 0; b < 8; b++) {
            if (crc & 0x8000) {
                crc = (uint16_t)((crc << 1) ^ 0x1021);
            } else {
                crc <<= 1;
            }
        }
    }
    return crc;
}

static uint16_t crc16(const uint8_t* p, uint32_t n) {
    return crc16_update(0xFFFF, p, n);
}

static void io_write(const uint8_t* p, uint32_t n) {
#ifdef HOST_CHECK
    if (n == 0) {
        return;
    }
    if (frame_len + n > frame_cap) {
        uint32_t cap = frame_cap ? frame_cap : 256;
        uint8_t* grown;
        while (cap < frame_len + n) {
            if (cap > 0x7FFFFFFFu) {
                return;
            }
            cap *= 2;
        }
        grown = (uint8_t*)realloc(frame, cap);
        if (grown == 0) {
            return;
        }
        frame = grown;
        frame_cap = cap;
    }
    memcpy(frame + frame_len, p, n);
    frame_len += n;
#else
    target_dma(p, n);
#endif
}

static void put_u16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint16_t get_u16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get_u32(const uint8_t* p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static void ensure_header(void) {
    uint8_t hdr[24];
    const PowerConfig* cfg = power_config_active();
    if (header_done) {
        return;
    }
    hdr[0] = 0xA5;
    hdr[1] = 0x5A;
    hdr[2] = POWER_CFG_VERSION;
    hdr[3] = session_algo;
    hdr[4] = session_op;
    hdr[5] = cfg->cm_flags;
    hdr[6] = cfg->noise_model;
    hdr[7] = cfg->chip_preset;
    put_u16(hdr + 8, session_trace_id);
    put_u32(hdr + 10, expected_n);
    put_u32(hdr + 14, mask_snap);
    put_u32(hdr + 18, noise_snap);
    put_u16(hdr + 22, crc16(hdr, 22));
    io_write(hdr, 24);
    header_done = 1;
    body_crc = 0xFFFF;
}

static void add_clip(uint32_t n) {
    uint32_t sum = (uint32_t)clip_count + n;
    clip_count = sum > 65535u ? 65535u : (uint16_t)sum;
}

static void write_samples(const int16_t* s, uint32_t n) {
    /* Cortex-M4 and the host check are little-endian, so the int16 image
     * is already the on-wire byte order. One DMA covers the whole chunk. */
    if (n == 0) {
        return;
    }
    body_crc = crc16_update(body_crc, (const uint8_t*)s, n * 2u);
    io_write((const uint8_t*)s, n * 2u);
}

static void flush_raw(void) {
    if (raw_n == 0) {
        return;
    }
    add_clip(power_condition(raw_buf, raw_n, sent));
    ensure_header();
    write_samples(raw_buf, raw_n);
    sent += raw_n;
    raw_n = 0;
}

static void release_raw(void) {
    if (raw_buf != stack_buf) {
        free(raw_buf);
        raw_buf = stack_buf;
        raw_cap = POWER_BUF_SAMPLES;
    }
    raw_n = 0;
}

int power_session_active(void) {
    return session_on;
}

int power_session_begin(uint8_t algo, uint8_t op, uint32_t expected) {
    const PowerConfig* cfg = power_config_active();
    if (cfg->mode != POWER_MODE_TRACE) {
        return 0;
    }
    session_on = 1;
    session_algo = algo;
    session_op = op;
    session_trace_id = trace_seq[algo & 7]++;
    mask_snap = (uint32_t)power_mask_rng()->state;
    noise_snap = (uint32_t)power_noise_rng()->state;
    expected_n = expected;
    appended = 0;
    sent = 0;
    raw_n = 0;
    clip_count = 0;
    grow_failed = 0;
    header_done = 0;
    body_crc = 0xFFFF;
#ifndef HOST_CHECK
    target_trigger(1);
#endif
    return 1;
}

void power_set_budget(uint32_t nsamples) {
    if (session_on && sent == 0 && raw_n == 0) {
        expected_n = nsamples;
    }
}

void power_append_raw(int32_t lsb) {
    if (!session_on) {
        return;
    }
    if (lsb > 32767) {
        lsb = 32767;
    }
    if (lsb < -32768) {
        lsb = -32768;
    }
    if (raw_n == raw_cap) {
        if (expected_n > raw_cap) {
            flush_raw();
        } else if (!grow_failed) {
            uint32_t cap = raw_cap * 2u;
            int16_t* grown = (int16_t*)malloc(cap * sizeof(int16_t));
            if (grown == 0) {
                grow_failed = 1;
            } else {
                memcpy(grown, raw_buf, raw_n * sizeof(int16_t));
                if (raw_buf != stack_buf) {
                    free(raw_buf);
                }
                raw_buf = grown;
                raw_cap = cap;
            }
        }
    }
    if (raw_n == raw_cap) {
        add_clip(1);
        return;
    }
    raw_buf[raw_n++] = (int16_t)lsb;
    appended++;
}

void power_finish(void) {
    uint8_t tail[4];
    if (!session_on) {
        return;
    }
    if (expected_n == 0) {
        expected_n = appended;
    }
    flush_raw();
    if (!header_done) {
        ensure_header();
    }
    put_u16(tail, clip_count);
    body_crc = crc16_update(body_crc, tail, 2);
    put_u16(tail + 2, body_crc);
    io_write(tail, 4);
    session_on = 0;
    release_raw();
#ifndef HOST_CHECK
    target_wait_tx_empty();
    target_trigger(0);
#endif
}

void power_frame_clear(void) {
#ifdef HOST_CHECK
    frame_len = 0;
#else
    (void)0;
#endif
}

const uint8_t* power_frame_data(uint32_t* len) {
#ifdef HOST_CHECK
    if (len) {
        *len = frame_len;
    }
    return frame;
#else
    if (len) {
        *len = 0;
    }
    return 0;
#endif
}

static int view_at(const uint8_t* p, uint32_t left, PowerFrameView* out, uint32_t* used) {
    uint32_t ns;
    uint32_t need;
    uint16_t expect_body;
    const uint8_t* body;

    if (left < 28 || p[0] != 0xA5 || p[1] != 0x5A || p[2] != POWER_CFG_VERSION) {
        return -1;
    }
    if (crc16(p, 22) != get_u16(p + 22)) {
        return -2;
    }
    ns = get_u32(p + 10);
    need = 24u + ns * 2u + 4u;
    if (left < need) {
        return -1;
    }
    body = p + 24;
    expect_body = crc16(body, ns * 2u + 2u);
    if (expect_body != get_u16(body + ns * 2u + 2u)) {
        return -2;
    }
    out->algo = p[3];
    out->op = p[4];
    out->cm_flags = p[5];
    out->noise_model = p[6];
    out->chip_preset = p[7];
    out->trace_id = get_u16(p + 8);
    out->nsamples = ns;
    out->mask_state = get_u32(p + 14);
    out->noise_state = get_u32(p + 18);
    out->clip_count = get_u16(body + ns * 2u);
    /* Samples are stored little-endian, which matches this host. */
    out->samples = (const int16_t*)body;
    *used = need;
    return 0;
}

int power_frame_view(uint32_t index, PowerFrameView* out) {
#ifdef HOST_CHECK
    const uint8_t* p = frame;
    uint32_t left = frame_len;
    uint32_t n = 0;
    if (p == 0) {
        return -1;
    }
    while (left > 0) {
        uint32_t used = 0;
        PowerFrameView view;
        int rc = view_at(p, left, &view, &used);
        if (rc != 0) {
            return rc;
        }
        if (n == index) {
            *out = view;
            return 0;
        }
        p += used;
        left -= used;
        n++;
    }
    return -1;
#else
    (void)index;
    (void)out;
    return -1;
#endif
}

uint32_t power_frame_count(void) {
    uint32_t n = 0;
    PowerFrameView view;
    while (power_frame_view(n, &view) == 0) {
        n++;
    }
    return n;
}
