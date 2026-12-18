#include "randombytes.h"
#include <sodium.h>

void mldsa44_randombytes(uint8_t *out, size_t outlen) {
    randombytes_buf(out, outlen);
}
