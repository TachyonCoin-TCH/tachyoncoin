#pragma once

// Portable sockets helpers. Linux uses MSG_NOSIGNAL; macOS uses SO_NOSIGPIPE
// and a process-wide SIGPIPE ignore so a closed peer cannot kill the miner.
#include <sys/socket.h>

#include <csignal>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace tachyoncoin {

inline void ignore_sigpipe() { std::signal(SIGPIPE, SIG_IGN); }

inline void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

}  // namespace tachyoncoin
