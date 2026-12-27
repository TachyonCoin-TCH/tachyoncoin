#ifndef MLKEM768_RANDOMBYTES_H
#define MLKEM768_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

#define randombytes mlkem768_randombytes
void mlkem768_randombytes(uint8_t* out, size_t n);

#endif
