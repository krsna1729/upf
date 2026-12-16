// SPDX-License-Identifier: BSD-3-Clause
//
// OAI SMF v2.2.x sends a new Recovery Time Stamp in each Heartbeat Request:
// it computes the IE from time() at send time instead of the PFCP entity's
// start time. A strict UP function sees the timestamp move after association
// and treats the CP function as restarted (upfd ends the association).
//
// This test-only LD_PRELOAD freezes time() for the OAI SMF process at its
// first call, so the Association Setup Request and every Heartbeat Request
// carry the same value. Remove it when OAI fixes the peer bug.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <time.h>

static time_t frozen;
static time_t (*real_time)(time_t *);

__attribute__((constructor)) static void freeze_time(void) {
    real_time = (time_t (*)(time_t *))dlsym(RTLD_NEXT, "time");
    if (real_time != 0) {
        frozen = real_time(0);
    }
}

time_t time(time_t *tloc) {
    if (frozen == 0) {
        return (time_t)-1;
    }
    if (tloc != 0) {
        *tloc = frozen;
    }
    return frozen;
}
