# posthog-cpp

Lightweight C++ SDK for [PostHog](https://posthog.com) analytics with crash reporting.

Cross-platform: **macOS** (arm64, x86_64), **Windows** (x64, x86, arm64), **Linux** (x86_64, aarch64)

## Quick Start

### CMake Integration

```cmake
include(FetchContent)

FetchContent_Declare(
    posthog
    GIT_REPOSITORY https://github.com/bskl-xyz/posthog-cpp.git
    GIT_TAG main
)

# Disable bundled curl if your project already provides it
set(POSTHOG_USE_CURL OFF CACHE INTERNAL "")

FetchContent_MakeAvailable(posthog)

target_link_libraries(your_app PRIVATE posthog)
```

### Basic Usage

```cpp
#include <posthog/posthog.h>

int main() {
    PostHog::Config config;
    config.apiKey = "phc_xxx";
    config.appName = "MyApp";
    config.appVersion = "1.0.0";
    config.host = "https://us.i.posthog.com";  // or https://eu.i.posthog.com

    PostHog::Client client(config);
    client.initialize();

    // Track events
    client.track("app_started", {
        {"feature", "analytics"}
    });

    // Track exceptions (captures stack trace with function names)
    try {
        riskyOperation();
    } catch (const std::exception& e) {
        client.trackException("RuntimeError", e.what(), "component_name");
    }

    client.shutdown();
    return 0;
}
```

## Features

- **Event tracking** — custom events with properties
- **Exception tracking** — captures stack traces at runtime (function names resolved)
- **Crash reporting** — intercepts SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL (signal-safe)
- **Machine ID** — unique anonymous identifier per device
- **Async queue** — non-blocking event dispatch with background thread
- **Bundled dependencies** — nlohmann/json included, libcurl optional

## Crash Reporting

Crash handler saves stack trace to disk during crash (network unavailable in signal handlers). On next app launch, the report is sent to PostHog.

### Setup

```cpp
PostHog::Client client(config);
client.initialize();

// Install crash handler (uses default directory based on config.appName)
client.installCrashHandler();

// Or specify custom directory (must exist or parent must exist)
client.installCrashHandler("/path/to/crash/dir");

// Optional: add metadata for crash reports
client.setCrashMetadata({
    {"build_id", "abc123"},
    {"license_type", "pro"},
    {"last_action", "importing_file"}
});
```

### Default Crash Directories

Based on `config.appName`:

| Platform | Path |
|----------|------|
| **Windows** | `%APPDATA%\{appName}\CrashReports` |
| **macOS** | `~/Library/Application Support/{appName}/CrashReports` |
| **Linux** | `~/.local/share/{appName}/crash_reports` |

### How It Works

1. **Crash occurs** → signal handler saves raw addresses to `pending_crash.txt`
2. **Next launch** → `installCrashHandler()` detects the file and sends `$exception` event
3. **PostHog** → shows crash in Error Tracking

A report is sent only when its stack has a frame of our module besides the
crash handler itself. The `std::terminate` hook is process-wide on macOS and
Linux, so its own frames do not count: an uncaught exception in the host
application or another plugin is not reported as ours.

### Windows crash capture

The Windows exception filter admits one writer per SDK module and saves the
exception code, full-width instruction address, and module metadata before
attempting stack capture. Recursive or competing entries return immediately;
additional frames are appended without replacing that initial report. A fault
inside stack capture can therefore leave a minimal report with just the original
instruction address. Reports whose faulting instruction belongs to our module
remain eligible for upload even without additional frames.

The filter avoids heap allocation, CRT formatting, and DbgHelp symbol lookup.
Capture is still best effort: invalid stacks, process corruption, or failed file
I/O can prevent a complete report. Return addresses come from the handler thread,
not an unwind of the supplied exception context. Offline symbolization requires
the matching binary/debug symbols; this change does not add a minidump or fix
unrelated crash grouping and symbolizer limitations.

### Crash frame grouping

For the same binary and call path, raw addresses inside a valid recorded module
range become stable `<module>+0x<offset>` custom frame names, labeled with the
logical application name in `module`. Known outside-module
frames keep their raw text and have `in_app=false`. Missing, zero, malformed or
overflowing ranges retain the legacy frame inputs. The raw trace is also saved in
`crash_stacktrace`, alongside the original `load_address` event property.

This removes ASLR variation from in-module frame names. It does not set
`$exception_fingerprint`: PostHog's automatic grouping and project grouping rules
still apply. Exception messages (including fault addresses), external frames,
different builds and incomplete stacks can still affect grouping. This neither
repairs historical issues nor changes which crashes the SDK attributes to a
plugin; handler-only stacks remain an attribution limitation. Offsets are not
resolved function names and do not enable native server-side symbolication
(the separate work in PR #7).

### Native symbolication (macOS)

On macOS, new crash reports carry the loaded module's Mach-O UUID and native
instruction addresses. PostHog can resolve frames from that module after its
matching dSYM is uploaded (`posthog-cli dsym upload`). The SDK change and symbol
upload are both required. Rebuild and distribute plugins with the updated SDK;
existing installations and old crash files do not gain a debug ID retroactively.
Host/system-library frames keep their raw custom format because this SDK only
captures metadata for its own module. Handled `trackException()` events use a
separate path.

On macOS arm64/x86_64, signal reports save the interrupted instruction separately
from `FAULT_ADDR` (the memory address being accessed). The interrupted PC remains
available even if unwinding stops inside the crash handler. When unwinding reaches
that PC, handler frames are removed from the native stack. Otherwise the saved PC
is appended as the fault-site frame, alongside the best-effort handler stack.

Module attribution still has a legacy stack-count heuristic. A captured PC inside
the plugin confirms that location; a report containing only handler frames does
not prove the plugin caused the crash. In particular, these changes do not make
SIGABRT counts reliable measures of plugin faults or provide a complete signal-
context unwind. Crash capture remains best effort and does not fix crashes.

Baskl's companion upload workflow is
[ai-machine#59](https://github.com/baskl-ai/ai-machine/pull/59). It requires
`POSTHOG_CLI_API_KEY` (a personal key permitted to upload symbols) and
`POSTHOG_CLI_PROJECT_ID` available to the calling plugin workflow. Workflows
using `secrets: inherit` already pass these through; explicit secret mappings
must include them. The ingestion API key cannot authorize symbol uploads.

### Symbolization

Prefer a full event JSON (or its properties object). The script uses its original
raw trace and load address:

```bash
python scripts/symbolize.py --json event.json --binary /path/to/MyApp
```

A copied `$exception_list`, including a mixture of normalized and legacy raw
frames, still needs the original event's load address:

```bash
python scripts/symbolize.py --json exception_list.json \
    --load-addr 0x104504000 --binary /path/to/MyApp
```

The symbolizer reconstructs each relative frame's runtime address separately;
it does not treat system-library addresses as module offsets. Without a load
address it reports that normalized frames need one, rather than guessing a
Mach-O preferred base. As before, resolving system-library frames needs their
own binaries and load addresses.

Requirements: the matching executable and debug symbols (`.dSYM` on macOS,
`.pdb` on Windows, or a debug build on Linux). A raw crash file also works with
`--crash pending_crash.txt`; legacy absolute-address events remain supported.

### Runtime Exceptions vs Crashes

|                      | `trackException()`  | Crash Handler              |
|----------------------|---------------------|----------------------------|
| **When**             | Runtime (try/catch) | Signal (SIGSEGV, etc.)     |
| **Function names**   | ✅ Resolved         | ❌ Addresses only           |
| **Line numbers**     | ❌ No               | ❌ No (needs symbolization) |
| **Sent immediately** | ✅ Yes              | ❌ Next launch              |

### Handled-exception grouping

`trackException()` uses symbol names when available and `<module>+0x<offset>`
with a module basename otherwise. Offsets are stable across ASLR relocations of
**the same binary**, not necessarily across builds or different call paths.
Frames with no module base use `(unknown)`; they cannot distinguish locations.
On macOS/Linux, `dladdr` binary paths are reduced to basenames to avoid grouping
by installation directory. Address-only frames have `resolved=false`.

These are PostHog `custom` frames, which the server passes through; marking a
frame unresolved does **not** enable native symbolication. Grouping still depends
on PostHog's grouping algorithm, exception text, and any custom rules. This fixes
unstable frame inputs, not historical issues or every source of grouping noise.
The crash-reporting path is separate.

## Privacy and Opt-Out

### What data is collected

By default, posthog-cpp sends:
- **Events** you explicitly track via `track()` and `trackException()`
- **OS info** — platform, architecture, OS version (e.g., "Mac OS X arm64 15.5")
- **Machine ID** — SHA256 hash of MAC address, used as `distinct_id`
- **Crash reports** — signal name, stack trace addresses, exception codes
- **SDK version** — `posthog_cpp_version` property

The library does **not** access files, projects, screen content, or keystrokes.

### User opt-out

Users can disable all analytics by creating an empty file:

| Platform | Path |
|----------|------|
| **macOS / Linux** | `~/.posthog_optout` |
| **Windows** | `%USERPROFILE%\.posthog_optout` |

When this file exists, `initialize()` sets `enabled = false` and no events are sent.

You can also disable analytics programmatically:

```cpp
config.enabled = false;          // at init time
client.setEnabled(false);        // at runtime
```

### GDPR / legal considerations

If you distribute software that uses posthog-cpp, you are the **data controller** under GDPR. This means:

- **Disclose** what you collect — add a privacy section to your product page or documentation
- **Provide opt-out** — the `~/.posthog_optout` mechanism is available, mention it in your docs
- **Minimize data** — only track what you need; avoid sending personal information (usernames, emails) as event properties
- **MAC-based machine ID** is a pseudonymized hardware identifier (GDPR Article 4(5)) — it's still considered personal data. Consider using `config.distinctId` with a random persistent UUID if you want to avoid hardware fingerprinting
- **Crash reports** typically fall under "legitimate interest" (GDPR Article 6(1)(f)), but disclosure is still recommended

Example privacy notice for your product:

> *This software collects anonymous usage analytics (launches, crashes, OS version) to improve stability. No personal files or project data is accessed. Data is processed via PostHog (EU servers, GDPR compliant). To disable, create an empty file at `~/.posthog_optout`.*

## Known Issues

### Windows: VS2022 17.10+ mutex crash

Visual Studio 2022 v17.10 introduced a breaking change with `std::mutex`. The library includes a workaround, but it may not work in all scenarios (including GitHub Actions).

**Workaround:** Add to your project:
```cmake
target_compile_definitions(your_app PRIVATE _DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR)
```

### CURL conflicts

If your project already uses libcurl, disable bundled curl:

```cmake
set(POSTHOG_USE_CURL OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(posthog)
```

The library will use whichever curl target is available (`libcurl_static` or `CURL::libcurl`).

## API Reference

See [include/posthog/posthog.h](include/posthog/posthog.h) for full API (Doxygen comments).

**Main classes:**
- `PostHog::Config` — client configuration
- `PostHog::Client` — analytics client

**Header-only utilities:**
- `posthog/machine_id.h` — cross-platform machine ID
- `posthog/stacktrace.h` — stack trace capture
- `posthog/crash_handler.h` — signal handler

## License

See [LICENSE](LICENSE)

## Support our work
If you appreciate this free software and would like to leave a donation, [you can do so here](https://donate.stripe.com/14AcN65uL9J2g6h8UObsc01) (adjust the quantity to change the $ amount)!

Note: PostHog is a trademark of PostHog Inc. This library is not affiliated with, endorsed by, or sponsored by PostHog Inc.