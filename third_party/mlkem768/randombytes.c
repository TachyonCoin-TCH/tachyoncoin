#include <stddef.h>
#include <stdint.h>
#include <sodium.h>

void mlkem768_randombytes(uint8_t* out, size_t n) {
    randombytes_buf(out, n);
}
