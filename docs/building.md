# Building

## Requirements

- CMake 3.16 or newer (3.21+ to use `CMakePresets.json`)
- A C++17 compiler. Tested in CI:

  | Compiler | Platforms |
  |----------|-----------|
  | MSVC (Visual Studio 2022) | Windows x64, Windows ARM64 |
  | clang-cl (Visual Studio 2022) | Windows x64 |
  | Clang, GCC (Ubuntu 24.04 defaults) | Linux x64, Linux ARM64 |
  | AppleClang (Xcode on macOS 15) | macOS ARM64, macOS x64 |

  Older compilers with C++17 support may work but are not tested.

- The Highway submodule: clone with `--recursive`, or run
  `git submodule update --init --recursive` afterwards.

## With presets

```sh
cmake --preset release            # Ninja, default compiler, Release
cmake --build --preset release
ctest --preset release
```

| Preset | Description |
|--------|-------------|
| `release` | Ninja, Release |
| `debug` | Ninja, Debug (asserts enabled) |
| `sanitize` | Debug with AddressSanitizer + UBSan (GCC/Clang) |
| `msvc` | Visual Studio 2022 generator, x64 |
| `clang-cl` | Ninja + clang-cl; run from a "Developer PowerShell for VS" |

Build trees go to `build/<preset>/`. All presets enable
`HWYSHA_WARNINGS_AS_ERRORS`. To pick a compiler with the Ninja presets, set
`CXX`, e.g. `CXX=clang++ cmake --preset release`.

## Without presets

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
cmake --install build --config Release --prefix /some/prefix
```

## Options

| Option | Default | Meaning |
|--------|---------|---------|
| `HWYSHA_BUILD_TESTS` | ON if top-level | Build `hwysha_tests` |
| `HWYSHA_BUILD_TOOLS` | ON if top-level | Build `hwysum` |
| `HWYSHA_BUILD_BENCHMARKS` | ON if top-level | Build `hwysha_bench` (compares with OpenSSL, which it loads at run time; see [benchmarks.md](benchmarks.md)) |
| `HWYSHA_INSTALL` | ON if top-level | Generate install rules (also installs Highway) |
| `HWYSHA_SYSTEM_HWY` | OFF | Use an installed Highway (`find_package(hwy)`) instead of the submodule |
| `HWYSHA_WARNINGS_AS_ERRORS` | OFF | `-Werror` / `/WX` for hwysha's own targets |
| `HWYSHA_SANITIZE` | OFF | ASan + UBSan (GCC/Clang) |
| `HWYSHA_BUILD_FUZZERS` | OFF | Build the libFuzzer target `hwysha_fuzz` (Clang only; see [testing.md](testing.md#fuzzing)) |
| `BUILD_SHARED_LIBS` | OFF | Build shared libraries (hwysha and Highway) |

"Top-level" means hwysha is the main project, not added with
`add_subdirectory` or `FetchContent` by another project.

## Consuming hwysha

```cmake
# Option A: vendored
add_subdirectory(third_party/hwysha)

# Option B: FetchContent
include(FetchContent)
FetchContent_Declare(hwysha
  GIT_REPOSITORY https://github.com/rhiestan/hwysha.git
  GIT_TAG        v0.1.0
  GIT_SUBMODULES_RECURSE ON)
FetchContent_MakeAvailable(hwysha)

# Option C: installed package (also contains Highway)
find_package(hwysha REQUIRED CONFIG)

target_link_libraries(my_target PRIVATE hwysha::hwysha)
```

`tests/package/` is a minimal consumer project that CI builds against
every installed package.

## Building the documentation

The documentation site (published at <https://rhiestan.github.io/hwysha/>)
is generated with [Doxygen](https://www.doxygen.nl) 1.9.8 or later. From the
repository root:

```sh
doxygen docs/Doxyfile          # writes build/docs/html/index.html
```

CI adds the doxygen-awesome-css theme; without it the site uses Doxygen's
default look. Warnings are errors, so a public symbol without
documentation stops the build.

## Running the tests

```sh
ctest --preset release                       # all tests
ctest --preset release -LE slow              # without the 1 GiB test (~4 s)
build/release/bin/hwysha_tests -tc="*SHA3*"  # doctest filters
build/release/bin/hwysha_tests --help
```

The test binary prints the active kernels first, so logs always show which
code path was tested.
