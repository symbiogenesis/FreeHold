// SPDX-License-Identifier: Apache-2.0
#ifndef RESIDENT_WRITE_GUARD_H
#define RESIDENT_WRITE_GUARD_H

#include "vos_resident_reads.h"

#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

/* The Linux fixture protects its environment and owner.common up to
 * the page boundary at owner.pending. The remaining owner is writable. */
static void *map_resident_fixture(size_t environment, size_t *prefix, size_t *size)
{
    const long page_size = sysconf(_SC_PAGESIZE);
    const size_t offset = offsetof(struct vos_resident_owner, pending);
    const size_t alignment = _Alignof(struct vos_resident_owner);
    if (page_size <= 0 || (size_t)page_size % alignment || offset % alignment) {
        return MAP_FAILED;
    }
    const size_t page = (size_t)page_size;
    *prefix = (environment + offset + page - 1u) / page * page;
    *size = *prefix + sizeof(struct vos_resident_owner) - offset;
    return mmap(NULL, *size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static struct vos_resident_owner *mapped_owner(void *fixture, size_t prefix)
{
    return (void *)((uint8_t *)fixture + prefix - offsetof(struct vos_resident_owner, pending));
}

static void blocked_write(int signo)
{
    _exit(signo == SIGSEGV ? 0 : 1);
}

/* Exercise a store invisible to both a snapshot and the PUT observer.
 * A child confines the expected fault to this single instruction. */
static int rejects_silent_store(volatile uint64_t *cell)
{
    const uint64_t same = *cell;
    const pid_t child = fork();
    if (child < 0) return 0;
    if (child == 0) {
        if (signal(SIGSEGV, blocked_write) == SIG_ERR) _exit(1);
        *cell = same;
        _exit(1);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

#endif
