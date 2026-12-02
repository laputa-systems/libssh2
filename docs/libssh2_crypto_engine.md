---
c: Copyright (C) The libssh2 project and its contributors.
SPDX-License-Identifier: BSD-3-Clause
Title: libssh2_crypto_engine
Section: 3
Source: libssh2
See-also:
  - libssh2_build_options(3)
  - libssh2_version(3)
---

# NAME

libssh2_crypto_engine - retrieve used crypto engine

# SYNOPSIS

~~~c
#include <libssh2.h>

libssh2_crypto_engine_t libssh2_crypto_engine(void);
~~~

# DESCRIPTION

Returns currently used crypto engine, as an enum value.
The Graviola backend returns `libssh2_graviola`.
`LIBSSH2_CRYPTO_ENGINE_GRAVIOLA` identifies a header that declares that value.
Only a Graviola-backed library defines `libssh2_graviola_backend()`, which
returns 1. Consumers can reference it to require that backend at link time.

# AVAILABILITY

Added in libssh2 1.11
