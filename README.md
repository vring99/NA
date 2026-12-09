# NA kernel builds

Public GitHub Actions build repository for the NA CPU provider and file-view kernel modules.

The initial supported target is **android16-6.12, KMI generation 6**. The workflow restores official GKI build **15072794**, checks the original configuration, symbol table, modpost source and release header, and uses the exact pinned compiler image. The existing module builders retain normal export, CRC and CFI/KCFI checks.

Open **Actions → NA kernel build → Run workflow** and select `both`, `cpu`, or `file-view`. Download the `NA-android16-6.12-gen6-<run>` artifact after completion. It includes modules, build logs, compiler identity, source provenance and ABI verification evidence. Failed runs retain available diagnostics.

`ci/source-origin.json` records the owning source revision and exact uploaded file hashes. Source files preserve their existing license notices. This repository contains the kernel build inputs; it does not contain application configuration or signing material.

A successful cloud build establishes compilation for the pinned target. It does not establish device loading, correct application behavior, or resolution of the pending CPU mount and startup-timing regressions.

