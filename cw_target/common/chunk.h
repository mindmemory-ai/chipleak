#ifndef CW_TARGET_COMMON_CHUNK_H
#define CW_TARGET_COMMON_CHUNK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint8_t cw_piece_store(uint8_t *dst, unsigned pieces,
                       const uint8_t *frame, uint8_t frame_len);

int cw_piece_ready(const uint8_t *seen, unsigned pieces);

#ifdef __cplusplus
}
#endif

#endif /* CW_TARGET_COMMON_CHUNK_H */
