// Launched in separate processes by terminate_test.cmake: a crash must not kill
// the test runner, and parsing must exercise the next-launch path.
#include <posthog/crash_handler.h>
#include <nlohmann/json.hpp>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

#ifdef POSTHOG_TEST_FOREIGN_MODULE
extern "C" void foreign_throw_on_thread();
#endif

namespace {
std::string expectedMessage(const std::string& scenario) {
    if (scenario == "foreign") return "foreign_boom_marker";
    if (scenario == "multiline") return "first line  SIGNAL: SIGSEGV";
    if (scenario == "unknown") return "Unknown exception";
    if (scenario == "explicit") return "std::terminate called";
    if (scenario == "empty") return "";
    if (scenario == "long") return std::string(1023, 'x');
    if (scenario == "unicode") return std::string(1022, 'x');
    return "uncaught_boom_marker";
}

// libc++abi's std::terminate keeps no frame record, so the frame-pointer
// backtrace taken in the hook skips its direct caller. Called straight from
// main, the report has no frame of this program and cannot be told apart from
// another module's. In a plugin terminate is called deeper; this keeps main.
[[gnu::noinline]] void terminateFromPlugin() {
    void (*volatile terminateNow)() = std::terminate;
    terminateNow();
    std::abort();  // not a tail call: this frame stays in the chain
}

void check(bool condition, const char* description) {
    if (!condition) {
        std::cerr << description << '\n';
        std::exit(1);
    }
}
}

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    const std::string mode = argv[1];
    const std::string scenario = argv[2];
    PostHog::CrashHandler::install(argv[3], true);

    if (mode == "verify") {
        auto report = PostHog::CrashHandler::loadPendingReport();
        check(report.has_value(), "missing report on next launch");
#ifdef __APPLE__
        check(!report->debugId.empty(), "missing Mach-O UUID in crash report");
        check(report->debugId == PostHog::CrashHandler::Internal::g_debugId,
              "crash report UUID differs from the current binary");
        check(std::stoull(report->moduleSize, nullptr, 16) < 0x100000000ULL,
              "image size includes the preferred load address or PAGEZERO");
#else
        check(report->debugId.empty(), "unexpected debug ID on unsupported platform");
#endif
        const bool native = scenario == "native" || scenario == "no_filter";
        check(report->signalName == (native ? "EXCEPTION" : scenario == "abort" ? "SIGABRT" : "TERMINATE"),
              "wrong signal: terminate record overwritten or direct abort suppressed");
        check(report->message == (native || scenario == "abort" ? "" : expectedMessage(scenario)),
              "exception message lost or malformed");
        check(!nlohmann::json(report->message).dump().empty(), "message cannot serialize to JSON");
        check(report->stacktrace.find("0x") != std::string::npos, "missing native frames");
        if (!native && scenario != "abort") {
            // The hook is process-wide: only an exception with our frames under it is ours
            const bool ours = scenario != "foreign";
            check(PostHog::CrashHandler::hasAddressesFromOurModule(*report) == ours,
                  ours ? "terminate report would be discarded by the module filter"
                       : "foreign terminate report would be attributed to our module");
        }
        check(report->timestamp.find_first_not_of("0123456789") == std::string::npos,
              "timestamp is not decimal");
        return 0;
    }
    if (mode != "crash") return 2;
#ifdef _WIN32
    SetErrorMode(SEM_NOGPFAULTERRORBOX);
    if (scenario == "native") RaiseException(EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    if (scenario == "no_filter") PostHog::CrashHandler::Internal::g_previousExceptionFilter = nullptr;
#endif
#ifdef _MSC_VER
    // Keep intentional crashes unattended on Windows CI.
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    if (scenario == "open_failure" || scenario == "write_failure") {
        // Observe the abort fallback after a real open or buffered-flush failure.
        std::signal(SIGABRT, [](int) {
            std::_Exit(PostHog::CrashHandler::Internal::g_terminateHandled.load(
                           std::memory_order_relaxed) ? 43 : 42);
        });
    }
    if (scenario == "abort") std::abort();
#ifdef POSTHOG_TEST_FOREIGN_MODULE
    if (scenario == "foreign") foreign_throw_on_thread();
#endif
    if (scenario == "explicit") terminateFromPlugin();
    if (scenario == "unknown") throw 42;
    if (scenario == "multiline") throw std::runtime_error("first line\r\nSIGNAL: SIGSEGV");
    if (scenario == "long") throw std::runtime_error(std::string(8192, 'x'));
    if (scenario == "unicode") throw std::runtime_error(std::string(1022, 'x') + "\xe2\x82\xac");
    throw std::runtime_error(expectedMessage(scenario));
}
