# Dirty Wrap — C Implementation

**A C99 port of the original Python Proof of Concept**

![Language](https://img.shields.io/badge/Language-C99-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)
![Architecture](https://img.shields.io/badge/Architecture-x86__64-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)
![Security Research](https://img.shields.io/badge/Research-Kernel%20Exploitation-red)

## Overview

**Dirty Wrap** is a Linux kernel exploitation Proof of Concept demonstrating a page-cache corruption issue in the kernel's software kTLS implementation.

This repository contains a native **C99 implementation** of the original Python PoC.

The vulnerability involves copy-cursor handling in the `sk_msg_clone()` path, potentially allowing carefully constructed socket operations to overwrite data in the page cache of a target file without performing a conventional filesystem write.

The demonstration targets `/bin/su`, a root-owned setuid binary, to illustrate the potential security impact of page-cache corruption.

## Technical Background

The PoC explores interactions between several Linux kernel mechanisms:

- Kernel TLS (kTLS) and its software transmit path.
- `sk_msg_clone()` and scatter-gather message handling.
- Socket-based data transmission.
- `splice()` and `vmsplice()` operations.
- Pipe buffers and page-cache references.
- Concurrent execution and thread synchronization.

The implementation provides two approaches to reaching the same underlying corruption primitive.

### Execution Routes

| Route | Description |
|---|---|
| Deterministic | Attempts the `splice_to_socket`-based path, associated with Linux kernels 6.5 and newer. |
| Race-based | Uses a helper thread and coordinated socket operations to reproduce the required scatter-gather behavior on older kernel paths. |

The implementation initially attempts the deterministic route and switches to the race-based approach when no progress is detected.

## Implementation Details

The C port uses native Linux system interfaces and POSIX threading primitives.

Notable components include:

- **kTLS configuration:** Initializes a TCP socket with the TLS transmit interface.
- **Page-cache interaction:** Uses file-backed pages as part of the socket transmission pipeline.
- **Scatter-gather handling:** Coordinates data placement through socket and pipe operations.
- **Thread synchronization:** Uses C11 atomic operations to coordinate the race-based execution path.
- **ELF inspection:** Reads the ELF64 entry-point field to determine the target offset.
- **Payload execution:** Demonstrates the security impact through the targeted setuid binary.

## Requirements

The implementation is intended for:

- Linux systems.
- x86-64 architecture.
- GCC with C99 support.
- POSIX threads.
- A kernel exposing the required kTLS functionality.
- A kernel affected by the underlying vulnerability.
- An environment containing `/bin/su`.

The deterministic route depends on kernel implementation details associated with Linux 6.5 and later.

Actual behavior depends on the kernel version, configuration, and relevant code paths.

## Compilation

Compile using GCC:

```bash
gcc -O2 -Wall -Wextra -pthread dirty_wrap.c -o dirty_wrap
```

## Security Considerations

This PoC demonstrates a potentially serious local privilege-escalation impact.

Its target is a privileged system binary, and successful exploitation can result in elevated privileges.

**Important:**

- Intended exclusively for authorized security research.
- Use only in isolated, disposable virtual machines.
- Do not execute on production systems.
- Do not test against systems without explicit authorization.
- Understand the potential impact before running the program.

The behavior demonstrated by this PoC is specific to vulnerable kernel implementations and should not be interpreted as a universal Linux vulnerability.

## Original Implementation

This project is a native C99 port of the original Python Proof of Concept.

The objective is to reproduce the original exploitation logic using C, Linux system interfaces, native socket APIs, and POSIX threading.

## Author

**Dan Maluma**

Security Researcher | Linux Internals | Digital Forensics | Cybersecurity

- GitHub: [@dan-codeScript](https://github.com/dan-codeScript)
- Email: danmaluma83@gmail.com

## License

This project is distributed under the MIT License.

Copyright (c) 2026 Dan Maluma.