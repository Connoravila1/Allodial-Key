#ifndef JADE_ASSERT_H_
#define JADE_ASSERT_H_
/* Host build of the firmware QR sources: just enough of jade_assert.h */
#include <stdio.h>
#include <stdlib.h>

#define WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#define JADE_LOGE(...) ((void)0)
#define JADE_LOGW(...) ((void)0)
#define JADE_LOGI(...) ((void)0)
#define JADE_LOGD(...) ((void)0)
#define JADE_ABORT() abort()
#define JADE_ASSERT(expr)                                                                                              \
    do {                                                                                                               \
        if (!(expr)) {                                                                                                 \
            fprintf(stderr, "qrhost: assertion failed: %s\n", #expr);                                                  \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)
#define JADE_ASSERT_MSG(expr, ...) JADE_ASSERT(expr)
#define JADE_INIT_OUT_PPTR(pptr)                                                                                       \
    do {                                                                                                               \
        JADE_ASSERT(pptr);                                                                                             \
        *pptr = NULL;                                                                                                  \
    } while (0)
#define JADE_INIT_OUT_SIZE(psize)                                                                                      \
    do {                                                                                                               \
        JADE_ASSERT(psize);                                                                                            \
        *psize = 0;                                                                                                    \
    } while (0)

#endif
