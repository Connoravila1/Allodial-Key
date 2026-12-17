#ifndef UI_H_
#define UI_H_
/* Host build of the firmware QR sources: the scan screens are not built, only named */
#include <stddef.h>

typedef struct {
    int unused;
} progress_bar_t;

typedef enum { QR_GUIDE_HIDE, QR_GUIDE_SHOW } qr_guide_type_t;

void update_progress_bar(progress_bar_t* progress_bar, size_t total, size_t current);
void await_error(const char* msg);

#endif
