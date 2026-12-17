# Continuous integration and releases

Builds, tests, benchmarks and releases run in `.github/workflows/ci.yml`;
the documentation site in `.github/workflows/docs.yml`
([below](#documentation-site)); the fuzzers in `.github/workflows/fuzz.yml`
([testing.md](testing.md#fuzzing)).

## Triggers

| Event | What runs |
|-------|-----------|
| Pull request | `build` matrix + `sanitize` + `tsan` + `sde` |
| Push to `main` | `build` matrix + `sanitize` + `tsan` + `sde`; packages uploaded as workflow artifacts |
| Push of a tag `v*` | as above, then `release` creates a draft release with the packages |
| Manual (`workflow_dispatch`) | as for a push |

## Build matrix

| Job | Runner | Compiler | Architecture |
|-----|--------|----------|--------------|
| linux-x64-gcc | ubuntu-24.04 | GCC | x86-64 |
| linux-x64-clang | ubuntu-24.04 | Clang | x86-64 |
| linux-arm64-gcc | ubuntu-24.04-arm | GCC | ARM64 |
| linux-arm64-clang | ubuntu-24.04-arm | Clang | ARM64 |
| windows-x64-msvc | windows-2025 | MSVC | x86-64 |
| windows-x64-clang-cl | windows-2025 | clang-cl | x86-64 |
| windows-arm64-msvc | windows-11-arm | MSVC | ARM64 |
| macos-arm64 | macos-15 | AppleClang | ARM64 |
| macos-x64 | macos-15-intel | AppleClang | x86-64 |
| sanitize | ubuntu-24.04 | Clang, ASan + UBSan | x86-64 |
| tsan | ubuntu-24.04 | Clang, ThreadSanitizer | x86-64 |
| linux-x64-sde-&lt;cpu&gt; | ubuntu-24.04 | Clang, run under Intel SDE (four CPUs, below) | x86-64 |

The `sde` jobs run the tests under Intel's Software Development Emulator,
emulating CPUs that the hosted runners are not. Each job first checks with
`hwysum --info` that hwysha chooses the expected kernels automatically and
Highway the expected best target, then runs the whole test suite:

| Job | SDE flag | Why | SHA-256 | SHA-512 | Best Highway target |
|-----|----------|-----|---------|---------|---------------------|
| arrowlake | `-arl` | x86 SHA512 extension, which no runner has | `SHA-NI` | `x86-SHA512` | AVX2 |
| haswell | `-hsw` | AVX2 without SHA-NI (Intel client CPUs before Ice Lake) | `Highway` | `Highway` | AVX2 |
| skylake-x | `-skx` | AVX-512 without SHA-NI | `Highway` | `Highway` | AVX3 |
| westmere | `-wsm` | no AVX at all | `Highway` | `Highway` | SSE4 |

Keccak uses `unrolled` on all of them. The emulator is installed by the
`petarpetrovt/setup-sde` action; using it means accepting Intel's SDE
license.

Each matrix job:

1. checks out the repository including the Highway submodule;
2. configures a Release build with warnings as errors;
3. builds, prints `hwysum --info` (active kernels and Highway targets) and
   `hwysum --bench` (throughput of every kernel on the runner's CPU; hosted
   runners are shared, so treat the numbers as indicative);
4. runs the full test suite (NIST vectors + API tests);
5. runs `hwysha_bench` against the runner's OpenSSL (see
   [benchmarks.md](benchmarks.md)), appends the table to the job summary and
   uploads it as artifact `bench-<job>`;
6. installs, then builds and runs `tests/package` against the installation,
   proving that `find_package(hwysha)` works;
7. zips the installation as `hwysha-<version>-<job>.zip` and uploads it.

The `bench-report` job combines the benchmark tables of all platforms into
`benchmarks.md`, shown in its job summary, uploaded as artifact
`benchmarks` and attached to releases.

## Package contents

```
bin/hwysum[.exe]                 command line tool
include/hwysha/*.h               public headers
include/hwy/...                  Highway headers (needed by the CMake package)
lib/(lib)hwysha.(a|lib)          static library
lib/(lib)hwy.(a|lib)             Highway static library
lib/cmake/hwysha, lib/cmake/hwy  CMake package configuration
share/doc/hwysha                 LICENSE, README.md
```

## Making a release

1. Update the version in `include/hwysha/version.h` (CMake reads it from there).
2. Commit, then tag and push:

   ```sh
   git tag -a v0.1.0 -m "hwysha 0.1.0"
   git push origin v0.1.0
   ```

3. CI builds all platforms; if every job passes, the `release` job creates
   a **draft** GitHub release with generated notes, all nine zip files and
   `benchmarks.md` attached.
4. Edit the notes on the release page (or `gh release edit vX.Y.Z
   --notes-file notes.md`), then publish it there or with
   `gh release edit vX.Y.Z --draft=false`.

## Documentation site

`docs.yml` builds this documentation with Doxygen and publishes it at
<https://rhiestan.github.io/hwysha/>:

1. installs a pinned Doxygen release and the pinned
   [doxygen-awesome-css](https://github.com/jothepro/doxygen-awesome-css)
   theme;
2. runs `docs/Doxyfile` with the theme added. The site has `README.md` as
   its front page, the pages in `docs/`, and the API reference generated
   from the public headers. Any Doxygen warning, for example an
   undocumented public symbol or a broken reference, fails the job;
3. on pushes to `main` (and manual runs), deploys the result to GitHub
   Pages. Pull requests only build the site.

The repository's Pages source must be set to "GitHub Actions"
(Settings, Pages).
