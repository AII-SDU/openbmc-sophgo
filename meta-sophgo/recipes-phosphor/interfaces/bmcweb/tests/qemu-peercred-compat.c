// SPDX-License-Identifier: Apache-2.0
// Test-only workaround for old qemu-user's peer credential ERANGE handling.
// sd-bus otherwise loops before authenticating to a private test bus. This
// library is never installed in, linked into, or preloaded by the BMC image.
#define _GNU_SOURCE
#include <errno.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int getsockopt(int fd, int level, int option, void* value, socklen_t* size)
{
    if (level == SOL_SOCKET &&
        (option == SO_PEERSEC || option == SO_PEERGROUPS))
    {
        errno = EOPNOTSUPP;
        return -1;
    }
    return (int)syscall(SYS_getsockopt, fd, level, option, value, size);
}
