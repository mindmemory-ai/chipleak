#ifndef POWER_HOOK_H
#define POWER_HOOK_H

#include "power_config.h"

int power_session_active(void);

/* Returns 1 when a trace session is open. expected may be 0 if the
 * length is known only after the operation starts; call power_set_budget
 * before the first sample in that case when the trace can exceed the buffer. */
int power_session_begin(uint8_t algo, uint8_t op, uint32_t expected);

void power_set_budget(uint32_t nsamples);

/* Identity order, or a shuffle drawn from the mask stream. */
void power_op_begin(int op_count, uint8_t* order);

/* S-box leakage: mask, then hide, then one pulse. */
void power_emit_sbox(uint8_t sbox_out);

/* Raw weight, no countermeasure. Used for MixColumns distance and asymmetric ops. */
void power_emit_weight(int template_id, int weight);

void power_emit_idle(int cycles);

/* Base power, noise, frame. No-op when no session is open. */
void power_finish(void);

typedef struct {
    uint8_t algo;
    uint8_t op;
    uint8_t cm_flags;
    uint8_t noise_model;
    uint8_t chip_preset;
    uint16_t trace_id;
    uint32_t nsamples;
    uint32_t mask_state;
    uint32_t noise_state;
    const int16_t* samples;
    uint16_t clip_count;
} PowerFrameView;

void power_frame_clear(void);
const uint8_t* power_frame_data(uint32_t* len);
uint32_t power_frame_count(void);
/* index is the frame number in the current buffer. Returns 0 on success. */
int power_frame_view(uint32_t index, PowerFrameView* out);

#endif
