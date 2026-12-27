#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "argon2.h"

extern unsigned char __heap_base;
static uint32_t heap_cur = 0;

static uint32_t align8(uint32_t n){ return (n + 7u) & ~7u; }
void *malloc(size_t n){ if(heap_cur==0) heap_cur=(uint32_t)(uintptr_t)&__heap_base; uint32_t p=heap_cur; heap_cur += align8((uint32_t)n + 8u); return (void*)(uintptr_t)(p+8u); }
void free(void *p){ (void)p; }
void *calloc(size_t n, size_t sz){ size_t total=n*sz; void *p=malloc(total); if(p) memset(p,0,total); return p; }
void abort(void){ __builtin_trap(); }
void *memset(void *d, int c, size_t n){ unsigned char *p=d; while(n--) *p++=(unsigned char)c; return d; }
void *memcpy(void *d, const void *s, size_t n){ unsigned char *p=d; const unsigned char *q=s; while(n--) *p++=*q++; return d; }
void *memmove(void *d, const void *s, size_t n){ unsigned char *p=d; const unsigned char *q=s; if(p<q){ while(n--) *p++=*q++; } else { p+=n; q+=n; while(n--) *--p=*--q; } return d; }
int memcmp(const void *a, const void *b, size_t n){ const unsigned char *x=a,*y=b; while(n--){ if(*x!=*y) return *x-*y; x++; y++; } return 0; }

void pq_reset(void){ heap_cur=0; }

/* returns 0 on success, negative on error. Output is raw Argon2id key. */
int32_t pq_argon2id(const uint8_t *pw, uint32_t pwlen, const uint8_t *salt, uint32_t saltlen, uint32_t m_kib, uint32_t t, uint32_t p, uint8_t *out, uint32_t outlen){
  argon2_context ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.out = out; ctx.outlen = outlen;
  ctx.pwd = (uint8_t*)pw; ctx.pwdlen = pwlen;
  ctx.salt = (uint8_t*)salt; ctx.saltlen = saltlen;
  ctx.t_cost = t; ctx.m_cost = m_kib; ctx.lanes = p; ctx.threads = p;
  ctx.version = ARGON2_VERSION_13;
  ctx.allocate_cbk = 0; ctx.free_cbk = 0;
  int rc = argon2_ctx(&ctx, Argon2_id);
  heap_cur = 0;
  return (int32_t)rc;
}
size_t strlen(const char *s){ size_t n=0; while(s[n]) n++; return n; }
uint32_t pq_alloc(uint32_t n){ return (uint32_t)(uintptr_t)malloc(n); }
