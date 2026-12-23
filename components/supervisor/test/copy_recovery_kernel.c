// SPDX-License-Identifier: Apache-2.0
/* Use the kernel's host tag representation throughout the trusted consumer. */
#define VOS_HOST_MODEL 1
#define VOS_EFFECTS_TYPED 1
#include "kernel/src/context.c"
#include "kernel/src/effects.c"
#include "kernel/src/lifecycle.c"
#include "kernel/src/executive.c"
