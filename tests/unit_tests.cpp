/**
 * @file unit_tests.cpp
 * @brief Unit tests that don't require network or API key
 */

#include <posthog/posthog.h>
#include <posthog/machine_id.h>
#include <posthog/stacktrace.h>
#include <posthog/crash_handler.h>
#include <posthog/logging.h>
#include "../src/exception_frames.h"
#include "../src/crash_frames.h"
#include <iostream>
#include <cassert>
#include <fstream>
#include <cstdio>
#include <cstdlib>

#define TEST(name) void test_##name()
#define RUN_TEST(name) do { \
    std::cout << "Running " #name "... "; \
    test_##name(); \
    std::cout << "OK" << std::endl; \
} while(0)

// Helper to check condition
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAILED: " #cond << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        exit(1); \
    } \
} while(0)

TEST(crash_native_payload) {
    PostHog::CrashHandler::Report report;
    report.platform = "macOS";
    report.debugId = "12345678-9ABC-DEF0-1234-56789ABCDEF0";
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x1000";
    report.execPath = "/plugins/example.plugin";
    report.stacktrace = "  0x100000080\n  0x700000010\n  0x100000100\n";
    auto props = PostHog::detail::crashFrameProperties(report);
    const auto& image = props["$debug_images"][0];
    CHECK(image["debug_id"] == report.debugId);
    CHECK(image["image_addr"] == report.loadAddress);
    CHECK(image["image_size"] == 4096);
    CHECK(image["code_file"] == report.execPath);
    CHECK(image["type"] == "macho");
    CHECK(props["frames"].size() == 3);
    // Native output is bottom-up, and an unrelated library never borrows our image.
    CHECK(props["frames"][0]["instruction_addr"] == "0x100000100");
    CHECK(props["frames"][0]["image_addr"] == report.loadAddress);
    CHECK(props["frames"][1]["platform"] == "custom");
    CHECK(!props["frames"][1].contains("image_addr"));
    CHECK(props["frames"][1]["in_app"] == false);
    CHECK(props["frames"][2]["instruction_addr"] == "0x100000080");
    CHECK(props["frames"][2]["resolved"] == false);

    report.stacktrace = "0xffffffff\n0x100000000\n0x100000fff\n0x100001000\n0x\n0x10000000000000000\n";
    props = PostHog::detail::crashFrameProperties(report);
    CHECK(props["frames"].size() == 6);
    CHECK(props["frames"][0]["platform"] == "custom");
    CHECK(props["frames"][1]["platform"] == "custom");
    CHECK(props["frames"][2]["platform"] == "custom");
    CHECK(props["frames"][3]["platform"] == "native");
    CHECK(props["frames"][4]["platform"] == "native");
    CHECK(props["frames"][5]["platform"] == "custom");
    report.stacktrace = "0x700000000\n";
    CHECK(!PostHog::detail::crashFrameProperties(report).contains("$debug_images"));
}

TEST(crash_legacy_and_invalid_metadata) {
    PostHog::CrashHandler::Report report;
    report.platform = "macOS";
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x1000";
    report.stacktrace = "  0x100000080\n  0x100000100\n";
    auto checkLegacy = [](const auto& r, bool normalized = true) {
        auto props = PostHog::detail::crashFrameProperties(r);
        CHECK(!props.contains("$debug_images"));
        CHECK(props["frames"][0]["platform"] == "custom");
        CHECK(props["frames"][0]["function"] == (normalized ? "<module>+0x80" : "  0x100000080"));
        CHECK(!props["frames"][0].contains("instruction_addr"));
    };
    checkLegacy(report);
    for (const std::string id : {"not-a-uuid", "12345678-9abc-def0-1234-56789abcdef0",
                               "00000000-0000-0000-0000-000000000000"}) {
        report.debugId = id;
        checkLegacy(report);
    }
    report.debugId = "12345678-9ABC-DEF0-1234-56789ABCDEF0";
    for (const std::string base : {"", "0x0", "0xg", "0x100000000trailing",
                                 "0x10000000000000000", "0xfffffffffffffff0"}) {
        report.loadAddress = base;
        checkLegacy(report, false);
    }
    report.loadAddress = "0x100000000";
    for (const std::string size : {"", "0x0", "0x-1", "0x1000trailing"}) {
        report.moduleSize = size;
        checkLegacy(report, false);
    }
    report.moduleSize = "0x1000";
    for (const std::string platform : {"Windows", "Linux"}) {
        report.platform = platform;
        checkLegacy(report);
    }
}

TEST(crash_debug_id_format) {
    const unsigned char uuid[16] = {0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,
                                   0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0};
    char output[37];
    PostHog::CrashHandler::Internal::formatDebugId(uuid, output);
    CHECK(std::string(output) == "12345678-9ABC-DEF0-1234-56789ABCDEF0");
}

TEST(crash_fault_instruction) {
    PostHog::CrashHandler::Report report;
    report.platform = "macOS";
    report.debugId = "12345678-9ABC-DEF0-1234-56789ABCDEF0";
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x1000";
    report.instructionAddress = "0x100000080";
    // A handler-only backtrace can miss the real fault site entirely.
    report.stacktrace = "  0x100000100\n";
    auto props = PostHog::detail::crashFrameProperties(report);
    CHECK(props["frames"].back()["instruction_addr"] == report.instructionAddress);
    CHECK(props["crash_instruction_addr"] == report.instructionAddress);
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report));
    // Unwinding reached the interrupted PC: remove the signal-handler prefix.
    report.stacktrace += "  0x100000080\n  0x100000090\n";
    props = PostHog::detail::crashFrameProperties(report);
    CHECK(props["frames"].size() == 2);
    CHECK(props["frames"][0]["instruction_addr"] == "0x100000090");
    CHECK(props["frames"].back()["instruction_addr"] == report.instructionAddress);
    // A memory access address is not an instruction pointer.
    report.instructionAddress.clear();
    report.faultAddress = "0x100000080";
    report.stacktrace = "  0x700000010\n";
    CHECK(!PostHog::CrashHandler::hasAddressesFromOurModule(report));
    report.stacktrace = "  Exception at: 0x100000080\n  0x100000080junk\n  0x100000080000000000\n";
    props = PostHog::detail::crashFrameProperties(report);
    CHECK(props["frames"].size() == 3);
    CHECK(props["frames"][0]["platform"] == "custom");
    CHECK(!props["frames"][0].contains("instruction_addr"));
    for (const std::string invalid : {"100000080", "0x", "0x100000080junk", "-1"}) {
        report.instructionAddress = invalid;
        props = PostHog::detail::crashFrameProperties(report);
        CHECK(!props.contains("crash_instruction_addr"));
        CHECK(props["frames"].size() == 3);
        for (const auto& frame : props["frames"]) CHECK(frame.is_object());
    }
}

#ifdef __APPLE__
TEST(crash_macho_preferred_base) {
    struct Image {
        mach_header_64 header{};
        segment_command_64 pagezero{}, text{}, data{};
        uuid_command uuid{};
    } image;
    image.header.magic = MH_MAGIC_64;
    image.header.ncmds = 4;
    image.header.sizeofcmds = sizeof(image) - sizeof(image.header);
    for (auto* seg : {&image.pagezero, &image.text, &image.data}) {
        seg->cmd = LC_SEGMENT_64;
        seg->cmdsize = sizeof(*seg);
    }
    std::strcpy(image.pagezero.segname, "__PAGEZERO");
    image.pagezero.vmsize = 0x100000000;
    std::strcpy(image.text.segname, "__TEXT");
    image.text.vmaddr = 0x100000000;
    image.text.filesize = image.text.vmsize = 0x4000;
    image.data.vmaddr = 0x100004000;
    image.data.fileoff = 0x4000;
    image.data.filesize = image.data.vmsize = 0x2000;
    image.uuid.cmd = LC_UUID;
    image.uuid.cmdsize = sizeof(image.uuid);
    for (size_t i = 0; i < 16; ++i) image.uuid.uuid[i] = static_cast<unsigned char>(i);
    PostHog::CrashHandler::Internal::readMachOMetadata(reinterpret_cast<mach_header*>(&image));
    CHECK(PostHog::CrashHandler::Internal::g_moduleSize == 0x6000);
    CHECK(std::string(PostHog::CrashHandler::Internal::g_debugId) == "00010203-0405-0607-0809-0A0B0C0D0E0F");
    // A plugin dylib usually has preferred base zero.
    image.text.vmaddr = 0;
    image.data.vmaddr = 0x4000;
    PostHog::CrashHandler::Internal::readMachOMetadata(reinterpret_cast<mach_header*>(&image));
    CHECK(PostHog::CrashHandler::Internal::g_moduleSize == 0x6000);
    // A malformed command must not leave a usable partial UUID/range behind.
    image.uuid.cmdsize = sizeof(load_command);
    PostHog::CrashHandler::Internal::readMachOMetadata(reinterpret_cast<mach_header*>(&image));
    CHECK(PostHog::CrashHandler::Internal::g_moduleSize == 0);
    CHECK(PostHog::CrashHandler::Internal::g_debugId[0] == '\0');
}
#endif

TEST(machine_id_not_empty) {
    std::string id = PostHog::MachineID::getHashedMacId();
    CHECK(!id.empty());
    CHECK(id.length() == 36);  // UUID format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
}

TEST(machine_id_algorithm) {
    // Test with known MAC value to ensure algorithm is consistent across platforms
    // Python: uuid.getnode() = 64512903190309
    // Expected: "5da68340-5f4e-b9d1-f2db-f1533b85c877"
    uint64_t testNode = 64512903190309ULL;
    std::string result = PostHog::MachineID::getHashedMacIdFromNode(testNode);
    CHECK(result == "5da68340-5f4e-b9d1-f2db-f1533b85c877");
}

TEST(stacktrace_capture) {
    std::string trace = PostHog::Stacktrace::capture(10, 0);
    CHECK(!trace.empty());
    CHECK(trace.find("#0") != std::string::npos);  // Should have frame numbers
}

TEST(stacktrace_structured) {
    auto frames = PostHog::Stacktrace::captureStructured(10, 0);
    CHECK(!frames.empty());
    CHECK(!frames[0].function.empty());
}

TEST(stacktrace_offset_frames_not_resolved) {
    auto frames = PostHog::Stacktrace::captureStructured(20, 0);
    CHECK(!frames.empty());
    for (const auto& f : frames) {
        CHECK(f.function.rfind("0x", 0) != 0);
        if (f.function.rfind("<module>+0x", 0) == 0 || f.function == "(unknown)") {
            CHECK(!f.resolved);
        }
    }
}

TEST(stacktrace_stable_wire_frames) {
    using PostHog::Stacktrace::detail::unresolvedFrame;
    using PostHog::detail::exceptionFrames;
    auto a = unresolvedFrame(0x101234, 0x100000, "/install/a/plugin.so");
    auto b = unresolvedFrame(0x701234, 0x700000, "/install/b/plugin.so");
    CHECK(a.function == "<module>+0x1234");
    CHECK(a.module == "plugin.so");
    CHECK(exceptionFrames({a}) == exceptionFrames({b}));
    CHECK(exceptionFrames({a})[0]["resolved"] == false);
    CHECK(exceptionFrames({a}) != exceptionFrames({
        unresolvedFrame(0x701235, 0x700000, "/install/b/plugin.so")}));
    CHECK(exceptionFrames({a}) != exceptionFrames({
        unresolvedFrame(0x701234, 0x700000, "/install/b/other.so")}));
    CHECK(unresolvedFrame(0x1234, 0x1000, "C:\\plugins\\plugin.dll").module == "plugin.dll");
    CHECK(unresolvedFrame(0x1234, 0x1000, "plugin.so").module == "plugin.so");
    auto unknown = unresolvedFrame(0x1234, 0, "");
    CHECK(unknown.function == "(unknown)");
    CHECK(exceptionFrames({unknown}) == exceptionFrames({unresolvedFrame(0x9876, 0, "")}));
    CHECK(unresolvedFrame(0x1234, 0x2000, "").function == "(unknown)");
    a.function = "actual_function";
    a.resolved = true;
    a.filename = "source.cpp";
    a.lineno = 42;
    const auto resolved = exceptionFrames({a})[0];
    CHECK(resolved["resolved"] == true);
    CHECK(resolved["function"] == "actual_function");
    CHECK(resolved["filename"] == "source.cpp");
    CHECK(resolved["lineno"] == 42);
}

TEST(stacktrace_invalid_limits) {
    CHECK(PostHog::Stacktrace::captureStructured(0).empty());
    CHECK(PostHog::Stacktrace::captureStructured(-1).empty());
    CHECK(PostHog::Stacktrace::captureStructured(1, -1).empty());
    CHECK(PostHog::Stacktrace::captureStructured(1, (std::numeric_limits<int>::max)()).empty());
    CHECK(PostHog::Stacktrace::captureStructured(1, 0).size() == 1);
}

TEST(client_init_without_apikey) {
    PostHog::Config config;
    config.apiKey = "";  // Empty API key
    config.appName = "test";
    config.appVersion = "1.0.0";

    PostHog::Client client(config);
    bool result = client.initialize();
    CHECK(result);  // Should initialize even without API key

    // Track should not crash (just no-op)
    client.track("test_event", {{"key", "value"}});

    client.shutdown();
}

TEST(client_distinct_id) {
    PostHog::Config config;
    config.apiKey = "";
    config.appName = "test";

    PostHog::Client client(config);
    client.initialize();

    std::string id = client.getDistinctId();
    CHECK(!id.empty());

    client.shutdown();
}

TEST(client_enable_disable) {
    PostHog::Config config;
    config.apiKey = "";
    config.appName = "test";
    config.enabled = true;

    PostHog::Client client(config);
    client.initialize();

    CHECK(client.isEnabled());

    client.setEnabled(false);
    CHECK(!client.isEnabled());

    client.setEnabled(true);
    CHECK(client.isEnabled());

    client.shutdown();
}

TEST(default_crash_dir) {
    std::string dir = PostHog::Client::getDefaultCrashDir("TestApp");
    CHECK(!dir.empty());
    CHECK(dir.find("TestApp") != std::string::npos);
}

TEST(generate_machine_id) {
    std::string id = PostHog::Client::generateMachineId();
    CHECK(!id.empty());
    CHECK(id.length() == 36);  // UUID format
}

TEST(optout_file_disables) {
    std::string homeDir;
#ifdef _WIN32
    const char* h = std::getenv("USERPROFILE");
    if (h) homeDir = h;
    std::string optOutPath = homeDir + "\\.posthog_optout";
#else
    const char* h = std::getenv("HOME");
    if (h) homeDir = h;
    std::string optOutPath = homeDir + "/.posthog_optout";
#endif

    // Create opt-out marker file
    { std::ofstream f(optOutPath); }

    PostHog::Config config;
    config.apiKey = "";
    config.appName = "test_optout";
    PostHog::Client client(config);
    client.initialize();

    CHECK(!client.isEnabled());
    client.shutdown();

    std::remove(optOutPath.c_str());
}

TEST(no_optout_file_enables) {
    std::string homeDir;
#ifdef _WIN32
    const char* h = std::getenv("USERPROFILE");
    if (h) homeDir = h;
    std::string optOutPath = homeDir + "\\.posthog_optout";
#else
    const char* h = std::getenv("HOME");
    if (h) homeDir = h;
    std::string optOutPath = homeDir + "/.posthog_optout";
#endif

    // Ensure no opt-out file
    std::remove(optOutPath.c_str());

    PostHog::Config config;
    config.apiKey = "";
    config.appName = "test_no_optout";
    PostHog::Client client(config);
    client.initialize();

    CHECK(client.isEnabled());
    client.shutdown();
}

TEST(config_enabled_false_disables) {
    PostHog::Config config;
    config.apiKey = "";
    config.appName = "test_config_disabled";
    config.enabled = false;

    PostHog::Client client(config);
    client.initialize();

    CHECK(!client.isEnabled());
    client.shutdown();
}

TEST(config_from_env) {
#ifdef _WIN32
    _putenv_s("POSTHOG_API_KEY", "phc_env");
    _putenv_s("POSTHOG_HOST", "https://us.i.posthog.com");
    _putenv_s("POSTHOG_APP_NAME", "env_app");
    _putenv_s("POSTHOG_APP_VERSION", "9.9.9");
#else
    setenv("POSTHOG_API_KEY", "phc_env", 1);
    setenv("POSTHOG_HOST", "https://us.i.posthog.com", 1);
    setenv("POSTHOG_APP_NAME", "env_app", 1);
    setenv("POSTHOG_APP_VERSION", "9.9.9", 1);
#endif

    PostHog::Config cfg = PostHog::Config::fromEnv();
    CHECK(cfg.apiKey == "phc_env");
    CHECK(cfg.host == "https://us.i.posthog.com");
    CHECK(cfg.appName == "env_app");
    CHECK(cfg.appVersion == "9.9.9");
}

TEST(log_auto_initialize) {
    PostHog::Config config;
    config.apiKey = "";
    config.appName = "auto_init_test";

    PostHog::Client client(config);
    client.logInfo("hello");
    CHECK(!client.getDistinctId().empty());
    client.shutdown();
}

TEST(log_severity_mapping) {
    using PostHog::LogLevel;
    CHECK(PostHog::toSeverityNumber(LogLevel::Trace) == 1);
    CHECK(PostHog::toSeverityNumber(LogLevel::Debug) == 5);
    CHECK(PostHog::toSeverityNumber(LogLevel::Info) == 9);
    CHECK(PostHog::toSeverityNumber(LogLevel::Warn) == 13);
    CHECK(PostHog::toSeverityNumber(LogLevel::Error) == 17);
    CHECK(PostHog::toSeverityNumber(LogLevel::Fatal) == 21);
}

TEST(log_record_json_serialization) {
    using PostHog::AnyValue;
    using PostHog::KeyValue;
    using PostHog::LogLevel;
    using PostHog::LogRecord;
    using PostHog::ResourceLogs;
    using PostHog::ScopeLogs;
    using PostHog::InstrumentationScope;
    using PostHog::ExportLogsServiceRequest;

    LogRecord record;
    record.time_unix_nano = 1234567890ULL;
    record.severity = LogLevel::Info;
    record.body = AnyValue("User clicked submit");
    record.attributes = {
        KeyValue{"button", AnyValue("submit")},
        KeyValue{"latency_ms", AnyValue(128)},
        KeyValue{"is_internal", AnyValue(true)},
    };

    ScopeLogs scope;
    scope.scope = InstrumentationScope{"posthog-cpp", POSTHOG_VERSION};
    scope.log_records.push_back(record);

    ResourceLogs res;
    res.resource_attributes = {
        KeyValue{"service.name", AnyValue("MyApp")},
        KeyValue{"service.version", AnyValue("1.0.0")},
    };
    res.scope_logs.push_back(scope);

    ExportLogsServiceRequest req;
    req.resource_logs.push_back(res);

    auto j = PostHog::toJson(req);

    CHECK(j["resourceLogs"].is_array());
    CHECK(j["resourceLogs"].size() == 1);
    CHECK(j["resourceLogs"][0]["scopeLogs"].size() == 1);
    CHECK(j["resourceLogs"][0]["scopeLogs"][0]["logRecords"].size() == 1);

    auto lr = j["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    CHECK(lr["severityNumber"] == 9);
    CHECK(lr["severityText"] == "INFO");
    CHECK(lr["body"]["stringValue"] == "User clicked submit");
}

TEST(log_trace_context_serialization) {
    using PostHog::AnyValue;
    using PostHog::LogLevel;
    using PostHog::LogRecord;
    using PostHog::ExportLogsServiceRequest;
    using PostHog::ScopeLogs;
    using PostHog::ResourceLogs;

    LogRecord record;
    record.severity = LogLevel::Error;
    record.body = AnyValue("failure");
    record.trace_id = PostHog::TraceId::fromHex("4bf92f3577b34da6a3ce929d0e0e4736");
    record.span_id = PostHog::SpanId::fromHex("00f067aa0ba902b7");

    ScopeLogs scope;
    scope.log_records.push_back(record);

    ResourceLogs res;
    res.scope_logs.push_back(scope);

    ExportLogsServiceRequest req;
    req.resource_logs.push_back(res);

    auto j = PostHog::toJson(req);
    auto lr = j["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];

    CHECK(lr["traceId"] == "4bf92f3577b34da6a3ce929d0e0e4736");
    CHECK(lr["spanId"] == "00f067aa0ba902b7");
}

TEST(log_request_target_and_auth) {
    PostHog::Config config;
    config.apiKey = "phc_test";
    config.appName = "test";
    config.appVersion = "1.0.0";
    config.host = "https://us.i.posthog.com";

    PostHog::Client client(config);
    client.initialize();

    auto req = client.buildLogRequest(
        PostHog::LogRecord::info("hello", {{"k", PostHog::AnyValue("v")}})
    );

    CHECK(req.url == "https://us.i.posthog.com/i/v1/logs");
    CHECK(req.headers.count("Authorization") == 1);
    CHECK(req.headers.at("Authorization") == "Bearer phc_test");

    client.shutdown();
}

TEST(crash_filter_with_module_addresses) {
    // Crash with 2+ addresses from our module - should be reported
    PostHog::CrashHandler::Report report;
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x100000";  // 1MB module (0x100000000 - 0x100100000)
    report.stacktrace = R"(
  0x100050000
  0x18bc93584
  0x100020000
  0x100030000
)";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == true);
}

TEST(crash_filter_single_address) {
    // Crash with only 1 address from our module (crash handler) - should be filtered
    PostHog::CrashHandler::Report report;
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x100000";
    report.stacktrace = R"(
  0x100050000
  0x18bc93584
  0x200000000
  0x300000000
)";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == false);
}

TEST(crash_filter_no_module_addresses) {
    // Crash with NO addresses from our module - should be filtered
    PostHog::CrashHandler::Report report;
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x100000";
    report.stacktrace = R"(
  0x18bc93584
  0x200000000
  0x300000000
  0x400000000
)";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == false);
}

TEST(crash_filter_terminate_hook_only) {
    // Uncaught exception in another module: only the terminate hook's own
    // frames (lambda + invoker) are ours - should be filtered
    PostHog::CrashHandler::Report report;
    report.signalName = "TERMINATE";
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x100000";
    report.stacktrace = R"(
  0x100050000
  0x100050100
  0x18bc93584
  0x18bc93600
  0x200000000
)";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == false);
}

TEST(crash_filter_terminate_from_our_module) {
    // Uncaught exception thrown in our module: one frame under the hook is enough
    PostHog::CrashHandler::Report report;
    report.signalName = "TERMINATE";
    report.loadAddress = "0x100000000";
    report.moduleSize = "0x100000";
    report.stacktrace = R"(
  0x100050000
  0x100050100
  0x18bc93584
  0x100020000
  0x200000000
)";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == true);
}

TEST(crash_filter_no_load_address) {
    // Crash without load address info - can't filter, assume ours
    PostHog::CrashHandler::Report report;
    report.stacktrace = "0x12345678";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == true);
}

TEST(crash_filter_no_module_size) {
    // Crash with load address but no module size - can't filter, assume ours
    PostHog::CrashHandler::Report report;
    report.loadAddress = "0x100000000";
    report.stacktrace = "0x12345678";
    CHECK(PostHog::CrashHandler::hasAddressesFromOurModule(report) == true);
}

int main() {
    std::cout << "=== PostHog Unit Tests ===" << std::endl;
    RUN_TEST(crash_native_payload);
    RUN_TEST(crash_legacy_and_invalid_metadata);
    RUN_TEST(crash_debug_id_format);
    RUN_TEST(crash_fault_instruction);
#ifdef __APPLE__
    RUN_TEST(crash_macho_preferred_base);
#endif

    RUN_TEST(machine_id_not_empty);
    RUN_TEST(machine_id_algorithm);
    RUN_TEST(stacktrace_capture);
    RUN_TEST(stacktrace_structured);
    RUN_TEST(stacktrace_offset_frames_not_resolved);
    RUN_TEST(stacktrace_stable_wire_frames);
    RUN_TEST(stacktrace_invalid_limits);
    RUN_TEST(client_init_without_apikey);
    RUN_TEST(client_distinct_id);
    RUN_TEST(client_enable_disable);
    RUN_TEST(default_crash_dir);
    RUN_TEST(generate_machine_id);
    RUN_TEST(crash_filter_with_module_addresses);
    RUN_TEST(crash_filter_single_address);
    RUN_TEST(crash_filter_no_module_addresses);
    RUN_TEST(crash_filter_no_load_address);
    RUN_TEST(crash_filter_no_module_size);
    RUN_TEST(optout_file_disables);
    RUN_TEST(no_optout_file_enables);
    RUN_TEST(config_enabled_false_disables);
    RUN_TEST(config_from_env);
    RUN_TEST(log_auto_initialize);
    RUN_TEST(log_severity_mapping);
    RUN_TEST(log_record_json_serialization);
    RUN_TEST(log_trace_context_serialization);
    RUN_TEST(log_request_target_and_auth);

    std::cout << "\n=== All tests passed! ===" << std::endl;
    return 0;
}
