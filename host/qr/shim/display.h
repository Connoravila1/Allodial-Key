#ifndef DISPLAY_H_
#define DISPLAY_H_
/* Host build of the firmware QR sources: the one display type they use */
#include <stdint.h>

typedef struct {
    uint16_t width, height;
    uint32_t* data;
    uint32_t zeroize_len;
} Icon;

#endif
