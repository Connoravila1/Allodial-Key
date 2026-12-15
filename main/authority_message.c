#ifndef AMALGAMATED_BUILD
#include "authority_message.h"

bool auth_is_context_char(const char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '/'
        || c == '@' || c == '-';
}

bool auth_context_valid(const char* context, const size_t len)
{
    if (!context || len == 0 || len > AUTH_CONTEXT_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!auth_is_context_char(context[i])) {
            return false;
        }
    }
    return true;
}

bool auth_message_valid(const char* message, const size_t len)
{
    if (!message || len == 0 || len > AUTH_MESSAGE_MAX_LEN) {
        return false;
    }
    if (message[0] == ' ' || message[len - 1] == ' ') {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        const char c = message[i];
        if (c < 0x20 || c > 0x7e) {
            return false;
        }
        if (i && c == ' ' && message[i - 1] == ' ') {
            return false;
        }
    }
    return true;
}
#endif // AMALGAMATED_BUILD
