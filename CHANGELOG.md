# Changelog

## [0.2.1]

- Prepare public npm package `@nobadwords/pi-sandbox` under the MIT license for `pi.dev/packages`.

## [0.2.0]

- Reject `$HOME` and `/home` as writable sandbox workspaces and expand hidden credential/history paths.
- Prevent empty `.git/` creation in non-Git workspaces and remove pre-approval secret existence checks.
- Block `io_uring_setup` and `userfaultfd` in seccomp, add `LANDLOCK_SCOPE_SIGNAL`, and execute file workers directly without `/bin/bash`.

## [0.1.0]

- Initial standalone `pi-sandbox` package for Fedora x86-64.
