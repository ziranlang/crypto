#include "derive_job.h"
#include "ziran_crypto.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#else
#include <pthread.h>
#endif

enum { PASSWORD_CAPACITY = 1024, SALT_CAPACITY = 4096, OUTPUT_CAPACITY = 64 };

typedef struct {
  const ZxDeriveMethod *method;
  ZxDeriveParameters parameters;
  int sequence, active, done, cancelled, ok;
  size_t password_size, salt_size;
  uint8_t password[PASSWORD_CAPACITY], salt[SALT_CAPACITY], output[OUTPUT_CAPACITY];
#ifndef __EMSCRIPTEN__
  pthread_t thread;
  pthread_mutex_t mutex;
#endif
} Derivation;

int zx_derive_integer(ZxValue value, double minimum, double maximum) {
  return value.type == ZX_NUMBER && value.number >= minimum &&
         value.number <= maximum && floor(value.number) == value.number;
}

static int read_bytes(ZxValue value, size_t minimum, size_t maximum, uint8_t *output,
                      size_t *size) {
  if (value.type != ZX_ARRAY || value.heap->length < minimum ||
      value.heap->length > maximum) {
    return 0;
  }
  *size = value.heap->length;
  for (size_t i = 0; i < *size; i++) {
    ZxValue entry = value.heap->items[i];
    if (!zx_derive_integer(entry, 0, 255)) {
      return 0;
    }
    output[i] = (uint8_t)entry.number;
  }
  return 1;
}

static ZxValue reply(ZxRuntime *r, const char *state, const char *key, ZxValue value) {
  ZxValue keys[] = {zx_utf8(r, "state"), key ? zx_utf8(r, key) : zx_void()};
  ZxValue values[] = {zx_utf8(r, state), value};
  return zx_object(r, keys, values, key ? 2 : 1);
}

static ZxValue failure(ZxRuntime *r, const char *why) {
  return reply(r, "error", "error", zx_utf8(r, why));
}

static void clear_inputs(Derivation *d) {
  zx_crypto_clear(d->password, sizeof d->password);
  zx_crypto_clear(d->salt, sizeof d->salt);
}

#ifdef __EMSCRIPTEN__
EM_JS(int, launch,
      (Derivation * d, const char *name, size_t name_size, const uint8_t *password,
       size_t password_size, const uint8_t *salt, size_t salt_size,
       const uint32_t *options, size_t output_size),
      {
        const jobs = Module.zxDerivations || (Module.zxDerivations = new Map());
        const passwordBytes = HEAPU8.slice(password, password + password_size);
        const saltBytes = HEAPU8.slice(salt, salt + salt_size);
        const parameters =
            Array.from(HEAPU32.subarray(options >>> 2, (options >>> 2) + 4));
        let worker;
        try {
          worker = new Worker(new URL("./native-derive-worker.js", _scriptName),
                              {type : "module"});
          jobs.set(d, worker);
          function finish(bytes) {
            if (jobs.get(d) != worker) {
              if (bytes instanceof Uint8Array) {
                bytes.fill(0);
              }
              return;
            }
            jobs.delete(d);
            worker.terminate();
            if (!(bytes instanceof Uint8Array) || bytes.length != output_size) {
              _zx_derive_web_finished(d, 0, 0);
              return;
            }
            const buffer = _zx_web_alloc(output_size);
            HEAPU8.set(bytes, buffer);
            bytes.fill(0);
            _zx_derive_web_finished(d, buffer, output_size);
          }
          worker.onmessage = function(event) {
            finish(event.data);
          };
          worker.onerror = function(event) {
            event.preventDefault();
            finish(null);
          };
          worker.postMessage({
            name : new TextDecoder().decode(HEAPU8.subarray(name, name + name_size)),
            password : passwordBytes,
            salt : saltBytes,
            options : parameters,
            length : output_size
          },
                             [ passwordBytes.buffer, saltBytes.buffer ]);
          return 1;
        } catch {
          jobs.delete(d);
          if (worker) {
            worker.terminate();
          }
          if (passwordBytes.buffer.byteLength) {
            passwordBytes.fill(0);
          }
          if (saltBytes.buffer.byteLength) {
            saltBytes.fill(0);
          }
          return 0;
        }
      });

EM_JS(void, stop_worker, (Derivation * d), {
  const jobs = Module.zxDerivations;
  const worker = jobs && jobs.get(d);
  if (worker) {
    jobs.delete(d);
    worker.terminate();
  }
});

EMSCRIPTEN_KEEPALIVE void zx_derive_web_finished(Derivation *d, uint8_t *bytes,
                                                 size_t length) {
  d->ok = bytes && length == d->parameters.output_size;
  if (d->ok && !d->cancelled) {
    memcpy(d->output, bytes, length);
  }
  if (bytes) {
    zx_crypto_clear(bytes, length);
    free(bytes);
  }
  d->done = 1;
}

static int start_worker(Derivation *d) {
  int started =
      launch(d, d->method->name, strlen(d->method->name), d->password, d->password_size,
             d->salt, d->salt_size, d->parameters.options, d->parameters.output_size);
  clear_inputs(d);
  return started;
}

static void lock(Derivation *d) {
  (void)d;
}

static void unlock(Derivation *d) {
  (void)d;
}
#else
static void lock(Derivation *d) {
  pthread_mutex_lock(&d->mutex);
}

static void unlock(Derivation *d) {
  pthread_mutex_unlock(&d->mutex);
}

static void *compute(void *opaque) {
  Derivation *d = opaque;
  int ok = d->method->work(d->password, d->password_size, d->salt, d->salt_size,
                           d->parameters.options, d->output);
  clear_inputs(d);
  lock(d);
  d->ok = ok;
  d->done = 1;
  if (d->cancelled) {
    zx_crypto_clear(d->output, sizeof d->output);
  }
  unlock(d);
  return NULL;
}

static int start_worker(Derivation *d) {
  return pthread_create(&d->thread, NULL, compute, d) == 0;
}

static void stop_worker(Derivation *d) {
  pthread_join(d->thread, NULL);
}
#endif

static void retire(Derivation *d) {
  stop_worker(d);
  zx_crypto_clear(d->output, sizeof d->output);
  d->active = d->cancelled = d->done = 0;
}

static void destroy(void *opaque) {
  Derivation *d = opaque;
  if (d->active) {
    retire(d);
  }
#ifndef __EMSCRIPTEN__
  pthread_mutex_destroy(&d->mutex);
#endif
  zx_crypto_clear(d, sizeof *d);
  free(d);
}

static const ZxClass derive_class = {.name = "key derivation", .finalize = destroy};

static Derivation *job(ZxValue self) {
  return zx_userdata_data(self.heap->items[0], &derive_class);
}

static ZxValue start(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  Derivation *d = job(self);
  ZxDeriveParameters parameters = {0};
  if (count < 2 || !d->method->parse(r, args + 2, count - 2, &parameters) ||
      parameters.output_size > OUTPUT_CAPACITY) {
    return failure(r, "request");
  }
  uint8_t password[PASSWORD_CAPACITY], salt[SALT_CAPACITY];
  size_t password_size, salt_size;
  int valid =
      read_bytes(args[0], 0, d->method->password_max, password, &password_size) &&
      read_bytes(args[1], d->method->salt_min, d->method->salt_max, salt, &salt_size);
  if (!valid) {
    zx_crypto_clear(password, sizeof password);
    zx_crypto_clear(salt, sizeof salt);
    return failure(r, "request");
  }
  lock(d);
  int reclaim = d->active && d->done && d->cancelled;
  unlock(d);
  if (reclaim) {
    retire(d);
  }
  if (d->active || d->sequence == INT32_MAX) {
    zx_crypto_clear(password, sizeof password);
    zx_crypto_clear(salt, sizeof salt);
    return failure(r, "busy");
  }
  d->parameters = parameters;
  d->password_size = password_size;
  d->salt_size = salt_size;
  memcpy(d->password, password, password_size);
  memcpy(d->salt, salt, salt_size);
  zx_crypto_clear(password, sizeof password);
  zx_crypto_clear(salt, sizeof salt);
  d->sequence++;
  d->active = 1;
  if (!start_worker(d)) {
    d->active = 0;
    clear_inputs(d);
    return failure(r, "crypto");
  }
  return reply(r, "started", "id", zx_number(d->sequence));
}

static ZxValue inspect(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count,
                       int cancel) {
  if (!count || !zx_derive_integer(args[0], 1, INT32_MAX)) {
    return failure(r, "request");
  }
  Derivation *d = job(self);
  lock(d);
  if (!d->active || d->cancelled || args[0].number != d->sequence) {
    unlock(d);
    return failure(r, "unknown");
  }
  if (cancel) {
    d->cancelled = 1;
    if (d->done) {
      zx_crypto_clear(d->output, sizeof d->output);
    }
    unlock(d);
    return reply(r, "cancelled", NULL, zx_void());
  }
  int done = d->done, ok = d->ok;
  unlock(d);
  if (!done) {
    return reply(r, "pending", NULL, zx_void());
  }
  ZxValue result;
  if (ok) {
    ZxValue bytes[OUTPUT_CAPACITY];
    for (size_t i = 0; i < d->parameters.output_size; i++) {
      bytes[i] = zx_number(d->output[i]);
    }
    result = reply(r, "done", "bytes", zx_array(r, bytes, d->parameters.output_size));
    zx_crypto_clear(bytes, sizeof bytes);
  } else {
    result = failure(r, "crypto");
  }
  retire(d);
  return result;
}

static ZxValue poll(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  return inspect(r, self, args, count, 0);
}

static ZxValue cancel(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  return inspect(r, self, args, count, 1);
}

ZxValue zx_derive_methods(ZxRuntime *r, const ZxDeriveMethod *method) {
  Derivation *d = calloc(1, sizeof *d);
  if (!d) {
    zx_error("cannot initialize key derivation");
  }
#ifndef __EMSCRIPTEN__
  if (pthread_mutex_init(&d->mutex, NULL)) {
    free(d);
    zx_error("cannot initialize key derivation");
  }
#endif
  d->method = method;
  ZxValue state = zx_userdata(r, &derive_class, d, zx_void());
  ZxValue keys[] = {zx_utf8(r, "start"), zx_utf8(r, "poll"), zx_utf8(r, "cancel")};
  ZxValue values[] = {zx_native_closure(r, start, &state, 1),
                      zx_native_closure(r, poll, &state, 1),
                      zx_native_closure(r, cancel, &state, 1)};
  return zx_object(r, keys, values, 3);
}
