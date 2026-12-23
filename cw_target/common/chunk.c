#include "chunk.h"

#define FRAME_LEN 33u
#define PIECE_LEN 32u

uint8_t cw_piece_store(uint8_t *dst, unsigned pieces,
                       const uint8_t *frame, uint8_t frame_len)
{
    unsigned idx;
    unsigned i;

    if (frame_len != FRAME_LEN) {
        return 0x12u;
    }

    idx = frame[0];
    if (idx >= pieces) {
        return 0x10u;
    }

    for (i = 0; i < PIECE_LEN; i++) {
        dst[idx * PIECE_LEN + i] = frame[1 + i];
    }

    return 0x00u;
}

int cw_piece_ready(const uint8_t *seen, unsigned pieces)
{
    unsigned i;

    for (i = 0; i < pieces; i++) {
        if (seen[i] == 0u) {
            return 0;
        }
    }

    return 1;
}
