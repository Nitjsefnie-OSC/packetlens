#include <packetlens/stop_signal.hpp>
#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <csignal>
#include <stdexcept>
#include <poll.h>

using packetlens::StopSignal;

namespace {
using Handler = void (*)(int);

bool readable(int fd) {
    pollfd descriptor{fd, POLLIN, 0};
    return ::poll(&descriptor, 1, 0) == 1;
}

Handler current_handler(int signal) {
    struct sigaction action{};
    ::sigaction(signal, nullptr, &action);
    return action.sa_handler;
}

// Catch2 installs its own handlers, so each test starts from a known state.
class SignalHandlers {
    struct sigaction interrupt_{};
    struct sigaction terminate_{};
public:
    explicit SignalHandlers(Handler handler) {
        struct sigaction action{};
        action.sa_handler = handler;
        ::sigaction(SIGINT, &action, &interrupt_);
        ::sigaction(SIGTERM, &action, &terminate_);
    }
    ~SignalHandlers() {
        ::sigaction(SIGINT, &interrupt_, nullptr);
        ::sigaction(SIGTERM, &terminate_, nullptr);
    }
    SignalHandlers(const SignalHandlers&) = delete;
    SignalHandlers& operator=(const SignalHandlers&) = delete;
};
}

TEST_CASE("StopSignal becomes readable after the first signal", "[stop]") {
    const SignalHandlers handlers(SIG_DFL);
    for (const int signal : {SIGINT, SIGTERM}) {
        CAPTURE(signal);
        const StopSignal stop;
        CHECK_FALSE(readable(stop.fd()));
        errno = EACCES;
        std::raise(signal);
        // The handler can run between a failed call and the code that reads its errno.
        CHECK(errno == EACCES);
        CHECK(readable(stop.fd()));
        // Nothing reads the event, so a later wait also sees it.
        CHECK(readable(stop.fd()));
        // Another signal ends the program.
        CHECK(current_handler(signal) == SIG_DFL);
    }
}

TEST_CASE("StopSignal restores the previous handlers", "[stop]") {
    const Handler previous = [](int) {};
    const SignalHandlers handlers(previous);
    {
        const StopSignal stop;
        CHECK(current_handler(SIGINT) != previous);
        CHECK(current_handler(SIGTERM) != previous);
        std::raise(SIGINT);
    }
    CHECK(current_handler(SIGINT) == previous);
    CHECK(current_handler(SIGTERM) == previous);
}

TEST_CASE("StopSignal keeps ignored signals ignored", "[stop]") {
    const SignalHandlers handlers(SIG_IGN);
    {
        const StopSignal stop;
        std::raise(SIGINT);
        std::raise(SIGTERM);
        CHECK_FALSE(readable(stop.fd()));
    }
    CHECK(current_handler(SIGINT) == SIG_IGN);
}

TEST_CASE("Only one StopSignal can exist at a time", "[stop]") {
    const SignalHandlers handlers(SIG_DFL);
    {
        const StopSignal stop;
        CHECK_THROWS_AS(StopSignal{}, std::logic_error);
        std::raise(SIGINT);
        CHECK(readable(stop.fd()));
    }
    CHECK_NOTHROW(StopSignal{});
}
