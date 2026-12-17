#ifndef WALLY_CORE_H_
#define WALLY_CORE_H_
/* Host build of the firmware QR sources: libwally is not needed, only its wipe call */
#include <stddef.h>
#include <string.h>

static inline int wally_bzero(void* bytes, size_t len)
{
    volatile unsigned char* p = bytes;
    while (len--) {
        *p++ = 0;
    }
    return 0;
}

#endif
