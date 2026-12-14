#include "random.h"

#if defined(_WIN32) || defined(_WIN64)
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <stdio.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

int random_bytes(uint8_t* buf, size_t len) {
#if defined(_WIN32) || defined(_WIN64)
    return BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : 1;
#elif defined(__linux__)
    size_t done = 0;
    while (done < len) {
        ssize_t got = getrandom(buf + done, len - done, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        done += (size_t)got;
    }
    return 0;
#else
    FILE* f = fopen("/dev/urandom", "rb");
    if (!f) return 1;
    size_t was_read = fread(buf, 1, len, f);
    fclose(f);
    return was_read == len ? 0 : 1;
#endif
}
