# OSS-Fuzz integration

These are the files for a `projects/libpqc-dyber/` directory in
[google/oss-fuzz](https://github.com/google/oss-fuzz). They reuse
`.clusterfuzzlite/build.sh`, so OSS-Fuzz builds the same targets
(`tests/fuzz/fuzz_sig_verify.c`, `tests/fuzz/fuzz_kem.c`) that
ClusterFuzzLite already fuzzes in this repository's CI
(`.github/workflows/cflite_pr.yml`, `cflite_batch.yml`).

To apply:

1. Fork google/oss-fuzz and copy `project.yaml` and `Dockerfile` from here
   into `projects/libpqc-dyber/` (`build.sh` is taken from this repository
   at build time).
2. Check the build locally:
   `python infra/helper.py build_fuzzers libpqc-dyber` and
   `python infra/helper.py check_build libpqc-dyber`.
3. Open a pull request against google/oss-fuzz. OSS-Fuzz accepts projects
   that are widely used or critical to infrastructure; see
   https://google.github.io/oss-fuzz/getting-started/accepting-new-projects/.
   Bug reports go to `primary_contact` and, with `file_github_issue`, to
   this repository's issues once disclosed.

Until then, ClusterFuzzLite gives continuous fuzzing on GitHub Actions:
10 minutes on every pull request that touches the library and an hour a
day per sanitizer (ASan, UBSan, MSan) on `main`.
