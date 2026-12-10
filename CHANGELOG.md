# Changelog

## [1.8.6] - 2026-12-10

- Add opt-in macOS native crash symbolication. Capture the interrupted instruction, persist the loaded image UUID and range, and emit matching native frames for on-device reports after restart. Existing custom frame grouping and foreign terminate filtering remain in place.

## [1.7.12] - 2026-12-08

### Fixed
- `flush()` now waits for the event the worker thread is still sending. It returned as soon as the queue was empty, so a program that flushed and then exited could drop its last event mid-request.

### Tests
- `flush_waits_for_send` (curl builds): a local server answers after 1 s and `flush()` must not return before it.

## [1.7.11] - 2026-10-24

### Fixed
- Stop attributing uncaught C++ exceptions from the host or other plugins to our module. On macOS and Linux the `std::terminate` hook is process-wide, and its own frames counted as ours in the module filter, so any terminate in the host was reported as a crash of the plugin. TERMINATE records now skip the hook's leading frames and need one module frame after them; signal and Windows exception records keep the previous rule.

### Tests
- Add a terminate scenario with an exception left uncaught on a thread of another shared library (Unix), and unit cases for hook-only and in-module TERMINATE stacks.
- Call `std::terminate` from a nested function in the explicit scenario: libc++abi's `std::terminate` keeps no frame record, so the frame-pointer backtrace drops its direct caller, and a call straight from `main` left no frame of the program.

## [1.7.10] - 2026-10-17

### Fixed
- Include the logical application module name on normalized crash frames, keeping equal offsets from different plugins distinct in frame inputs.
- Bound Mach-O segment-name comparisons and the loopback test timeout.

## [1.7.9] - 2026-10-17

### Fixed
- Use stable module-relative names for raw crash frames inside a validated module range; mark known outside-module frames as external. Keep PostHog automatic grouping and configured rules, without a custom fingerprint override.
- Preserve the raw stack in `crash_stacktrace` for offline symbolization; accept full event JSON and mixed relative/raw frame lists in the symbolizer. Relative frames still require the original load address.
- Capture the Linux loaded-image span and exclude the Mach-O preferred base and `__PAGEZERO` from macOS image sizes.

### Tests
- Cover malformed/overflowing ranges, address boundaries, relocation, legacy frames, mixed symbolizer inputs, real crash/next-launch traces, and complete events over loopback HTTP.

## [1.7.8] - 2026-09-29

### Changed
- Integrate the concurrently merged handled-exception ASLR and installation-path normalization changes, retaining both crash-report preservation and stacktrace stability regressions.

## [1.7.7] - 2026-09-29

### Fixed
- Check Windows native-writer re-entry before inspecting exception pointers or dispatching to the previous filter, preserving PR #11's recursive and concurrent entry protection.

## [1.7.6] - 2026-09-29

### Fixed
- Preserve successfully written TERMINATE records when abort invokes a second crash handler, keeping the exception message separate from the stack trace and exposing it in error descriptions.
- Chain the previous Windows filter for MSVC C++ exceptions so the runtime reaches the terminate hook with the active exception; retain native reporting when no previous filter exists.
- Capture raw terminate frames on Windows and Unix. Use a shared lock-free atomic preservation flag; retain abort fallback on file or stream setup failure.
- Copy bounded exception messages while the exception is alive, flatten line breaks, and preserve UTF-8 character boundaries. Exception class names are not captured.
- Integrate the Windows report integrity and pointer-width fixes from PR #11 without replacing its re-entry guard or fallback writer.

### Tests
- Add isolated crash/next-launch regressions for standard, unknown, and explicit termination; empty, long, multiline, and UTF-8 messages; failed writes; ordinary aborts; and Windows native/fallback handling.

## [1.7.5] - 2026-09-29

### Fixed
- Retain the Windows crash-handler fixes and regression tests merged separately in 1.7.3.
- Use Windows platform unwinding for structured handled-exception stacks; preserve
  stable module-relative offsets and truthful resolution flags from 1.7.4.
- Strip the optimized regression fixture explicitly on Unix platforms so macOS
  local symbols cannot bypass the address-only path under test.
- Reconcile the original PR's provisional 1.7.3 notes with the released crash-fix
  history; this SDK does not enable PostHog native symbolication for custom frames.

## [1.7.4] - 2026-09-29

### Fixed
- Complete handled-exception ASLR normalization: unresolved frames use module-relative
  offsets, unknown-module frames use a stable placeholder, and binary paths use
  basenames so installation directories do not change grouping.
- Preserve real resolution flags in the exception payload. Custom frames are passed
  through by PostHog; this does not enable native server-side symbolication.
- Validate frame capture limits and safely handle long Windows module paths.
- Add deterministic relocation/payload tests and optimized symbol-free capture tests
  across processes, installation directories, and distinct call sites.
- Synchronize the CMake package version with the SDK header.

## [1.7.3] - 2026-09-29

### Fixed
- Preserve full-width Windows instruction, stack, and module addresses when writing raw crash reports.
- Save the exception code and faulting instruction before best-effort stack capture, then append frames without truncating the fallback report.
- Keep the crash buffer and re-entry guard shared across translation units; recursive and competing filter entries leave the first report alone.
- Retain a Windows fallback report when its faulting instruction belongs to our module, even if stack capture fails.
- Use bounded formatting and the Windows clock API in the exception filter, without heap allocation, CRT formatting, or DbgHelp lookups.

### Tests
- Add Windows regression coverage for full-width report parsing, nested and concurrent entry, cross-translation-unit state, interrupted stack capture, and an actual unhandled exception.
- Run CI for pull requests and main pushes as well as tags and manual runs.

## [1.7.2] - 2026-09-08

### Fixed
- Windows crash reports were corrupted when the exception filter ran twice. A fault inside the handler rewound the shared buffer and mixed a second report into the first, so the stack text could not be symbolicated.
- The filter now sets a re-entry guard on entry. A second entry returns at once and leaves the first report intact.
- The filter no longer calls `malloc`, `sprintf`, or DbgHelp while the process faults. These calls are not safe in that state and could make the handler crash inside itself. The filter now writes raw addresses with the same async-safe helpers as the Unix path.
- Resolve Windows crash addresses to function names offline with `scripts/symbolize.py`, the same way as before for Unix crashes.

## [1.7.1] - 2026-02-27

### Changed
- `track()` now accepts `nlohmann::json` instead of `map<string,string>` - supports nested objects, arrays, numbers, booleans
- Backward compatible: existing `{{"key", "value"}}` calls work as before

## [1.7.0] - 2026-02-20

### Added
- Opt-out via `~/.posthog_optout` file: if the file exists, all analytics are disabled
- Cross-platform support (macOS/Linux: `$HOME/.posthog_optout`, Windows: `%USERPROFILE%\.posthog_optout`)

### Fixed
- `config.enabled = false` was ignored during `initialize()` — now properly disables analytics

## [1.6.0] - 2026-01-28

### Added
- Detailed crash descriptions with exception codes and fault addresses
- Windows: Capture exception codes (0xC0000005 = Access Violation, etc) and fault addresses
- Unix/macOS: Capture signal codes (SEGV_MAPERR, SEGV_ACCERR) and fault addresses via siginfo_t with SA_SIGINFO
- `generateCrashDescription()` function to convert crash data into human-readable messages
- Pre-commit hook: auto-update version from CHANGELOG.md (cross-platform)

### Changed
- Crash reports now show specific error descriptions instead of generic "Application crashed (from previous session)"
- Examples: "Access Violation at address 0x00000000", "Segmentation Fault at address 0x12345678 (address not mapped to object)"
- Crashes are now properly grouped by actual cause in PostHog error tracking

## [1.5.0] - 2025-01-16

### Added
- `setLogFile(path, maxLines)` method to include recent log lines in crash reports
- When a crash report is sent from a previous session, the last N lines from the configured log file are automatically attached as `recent_logs` property
- `LogFileConfig` struct and related functions in crash_handler.h for log file path persistence

## [1.4.1] - 2025-12-27

### Fixed
- Actually use `hasAddressesFromOurModule()` filter in `installCrashHandler()` to prevent reporting crashes from other plugins/host app
- Add `MODULE_SIZE` to `std::set_terminate` handler (was missing, causing filter to fail for terminate crashes)

## [1.4.0] - 2025-12-22

### Added
- `setPersonProperties()` method for setting person properties with `$set` or `$set_once`
- Support for setting user properties to enable analytics filtering by internal/external users

## [1.3.0] - 2025-12-19

### Added
- `hasAddressesFromOurModule()` function to filter out host app crashes
- `MODULE_SIZE` field in crash reports for address range filtering
- Module size tracking on macOS (mach-o header parsing) and Windows (MODULEINFO)

### Changed
- Crash filtering requires 2+ frames from our module (1 is always crash handler itself)

## [1.2.0] - 2025-12-15

### Changed
- `generateMachineId()` now uses MAC address + SHA256 hash (Python uuid.getnode() compatible)
- Added `generateMachineId(fallbackPath)` overload for file-based ID persistence
- Added bundled picosha2.h for SHA256 hashing
- CI now compares C++ and Python ID generation to ensure compatibility

### Removed
- Old hardware-based ID generation (IOPlatformUUID, MachineGuid, /etc/machine-id)

## [1.1.2] - 2025-12-15

### Added
- `posthog_cpp_version` property in all events (SDK version tracking)
- README.md with documentation
- GitHub Actions CI (build matrix: Windows, macOS, Linux)
- Unit tests without network (MachineID, Stacktrace, Client init)

### Changed
- Combined platform info into single `$os` field (e.g., "Mac OS X arm64 15.5", "Windows x64 10.0.22631")
- Removed separate `platform` and `os_version` fields
- Default crash directory now uses user-writable paths instead of system paths:
  - Windows: `%APPDATA%/{appName}/CrashReports`
  - macOS: `~/Library/Application Support/{appName}/CrashReports`
  - Linux: `~/.local/share/{appName}/crash_reports`

### Removed
- `POSTHOG_USE_BUNDLED_JSON` CMake option (was non-functional, nlohmann/json is always bundled)
- Added `JSON_SKIP_LIBRARY_VERSION_CHECK` to avoid warnings when parent project uses different nlohmann/json version

## [1.1.1] - 2025-12-13

### Fixed
- Windows crash in `PostHog::Client::Impl::workerLoop()` by adding `_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR` define for MSVC builds

## [1.1.0] - 2024-12-12

### Added
- `setCrashMetadata()` method to include custom properties in crash reports
- `CrashHandler::saveMetadata()` / `loadMetadata()` for persistent crash context
- Crash reports now include metadata from previous session (build info, license, etc.)
- `scripts/symbolize.py` - cross-platform crash stacktrace symbolizer (atos, llvm-symbolizer, addr2line)

## [1.0.1] - 2024-12-10

### Added
- Windows DbgHelp symbolization for crash reports (function names and line numbers)
- Comprehensive testing documentation with symbolization guides
- Platform-specific temp directory handling (%TEMP% on Windows, /tmp on Unix)

### Changed
- Renamed examples/ → tests/ for clarity
- CMake option: POSTHOG_BUILD_EXAMPLES → POSTHOG_BUILD_TESTS
- Improved curl detection: check FetchContent target before system curl
- Fetch curl only for tests if parent project doesn't provide it

### Fixed
- Windows stacktrace now captures full call stack (CaptureStackBackTrace)
- Curl integration works when posthog-cpp is used via FetchContent

## [1.0.0] - 2024-12-10

### Added
- `PostHog::Client` for event tracking
- Cross-platform crash handler (SIGSEGV, SIGABRT, etc.)
- Cross-platform stacktrace capture with `$exception_list` format
- Cross-platform machine ID generation
- Bundled nlohmann/json 3.12.0 (optional via `POSTHOG_USE_BUNDLED_JSON`)
- Async event queue with background worker thread
- Optional libcurl support (`POSTHOG_USE_CURL`)
