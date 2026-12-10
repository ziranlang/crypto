#ifndef ZIRAN_CRYPTO_DERIVE_JOB_H
#define ZIRAN_CRYPTO_DERIVE_JOB_H

#include "zx/runtime.h"

/* The parameters and input buffers belong to one derivation until its worker
   has returned. The algorithm writes exactly output_size bytes on success. */
typedef struct {
  uint32_t options[4];
  size_t output_size;
} ZxDeriveParameters;

typedef int (*ZxDeriveParse)(ZxRuntime *, const ZxValue *, size_t,
                             ZxDeriveParameters *);
typedef int (*ZxDeriveWork)(const uint8_t *, size_t, const uint8_t *, size_t,
                            const uint32_t *, uint8_t *);

typedef struct {
  const char *name;
  size_t password_max, salt_min, salt_max;
  ZxDeriveParse parse;
  ZxDeriveWork work;
} ZxDeriveMethod;

ZxValue zx_derive_methods(ZxRuntime *, const ZxDeriveMethod *);
int zx_derive_integer(ZxValue, double minimum, double maximum);

#endif
