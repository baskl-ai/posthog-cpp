// Tracks one event, flushes, and exits without shutdown(): only what flush()
// waited for is sent. Prints the flush time in milliseconds.
#include <posthog/posthog.h>
#include <chrono>
#include <cstdlib>
#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    PostHog::Config config;
    config.apiKey = "phc_local_test";
    config.appName = "flush_probe";
    config.appVersion = "test";
    config.distinctId = "local-regression-test";
    config.host = argv[1];
    config.flushIntervalMs = 10;
    PostHog::Client client(config);
    client.initialize();
    client.track("flush_probe_event", {{"marker", "flush"}});
    const auto start = std::chrono::steady_clock::now();
    client.flush(10000);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    std::cout << "flush_ms=" << ms << std::endl;
    std::_Exit(0);
}
