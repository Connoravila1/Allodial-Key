#ifndef MALLOC_EXT_H_
#define MALLOC_EXT_H_
/* Host build of the firmware QR sources: plain allocation */
#include <stdlib.h>

#define JADE_MALLOC(size) malloc(size)
#define JADE_CALLOC(num, size) calloc(num, size)
#define JADE_MALLOC_PREFER_SPIRAM(size) malloc(size)
#define JADE_CALLOC_PREFER_SPIRAM(num, size) calloc(num, size)

#endif
