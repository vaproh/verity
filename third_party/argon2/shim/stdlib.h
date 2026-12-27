#pragma once
#include <stddef.h>
void *malloc(size_t n);
void *calloc(size_t n, size_t sz);
void free(void *p);
void abort(void);
