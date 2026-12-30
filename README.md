# sflock

![example workflow](https://github.com/doomedraven/sflock/actions/workflows/test.yml/badge.svg)

Sample staging &amp; detonation utility to be used as unpacking engine for
other analysis tools. Since version 0.3.14 sflock is compatible with Python >= 3.6

Birds tend to move around in flocks, therefore the sflock utility can digest a
flock of samples, but also inverse flocks, i.e., sflock unpacks various
archive file formats to extract embedded samples.

Simply put, sflock provides a staging area where binary data is investigated
and split into one or more files to be analyzed further by other tools. In
particular sflock focuses on integration and usage with Cuckoo Sandbox.

Installation
============

As-is sflock has been designed to be used to its full extent on
Ubuntu/Debian-like systems. For optimal usage it is recommended to install the
following packages alongside sflock. It is currently not possible to run the
unpackers that require native tooling support on non-Linux platforms.

On Ubuntu/Debian-like systems, the following packages are required:

```bash
$ sudo apt-get install rar unace-nonfree cabextract lzip libjpeg8-dev zlib1g-dev zpaq gnupg
```

On macOS, the following packages can be installed with Homebrew:

```bash
$ brew install rar unar cabextract lzip jpeg zlib zpaq gnupg
```

Installation of sflock itself may be done as follows.

On Linux:
```bash
$ sudo pip install -U "sflock2[linux]"
```

Or in a virtualenv environment.

```bash
(venv)$ pip install -U "sflock2[linux]"
```

Installation (Linux ARM64 / aarch64)
====================================

By default, sflock ships a prebuilt `x86_64` `zipjail` binary (`sflock/data/zipjail.elf`).
To run sflock with native unpackers on Linux `aarch64` (kernel 5.13+ with Landlock LSM
and seccomp enabled), recompile `zipjail` as a static `aarch64` binary and replace
`zipjail.elf`.

1. Build a static `aarch64` `zipjail` binary:

   **On a Linux ARM64 host:**
   ```bash
   git clone https://github.com/doomedraven/tracy.git
   cd tracy/src/zipjail
   make
   ```

   **Or via Docker (e.g., from macOS Apple Silicon or an x86_64 host):**
   ```bash
   git clone https://github.com/doomedraven/tracy.git
   cd tracy/src/zipjail
   make docker-build-arm64
   # Optional: verify Landlock + seccomp sandbox tests
   make docker-test-arm64
   ```

2. Deploy the compiled binary into sflock:

   **Into a local sflock checkout (before installing):**
   ```bash
   cp /path/to/tracy/src/zipjail/zipjail sflock/data/zipjail.elf
   chmod +x sflock/data/zipjail.elf
   pip install .
   ```

   **Or into an existing sflock installation:**
   ```bash
   ZIPJAIL_DST="$(python3 -c 'from sflock.misc import data_file; print(data_file("zipjail.elf"))')"
   cp /path/to/tracy/src/zipjail/zipjail "$ZIPJAIL_DST"
   chmod +x "$ZIPJAIL_DST"
   ```

3. Verify the deployed binary:
   ```bash
   file "$ZIPJAIL_DST"
   # Expected: ELF 64-bit LSB executable, ARM aarch64, ..., statically linked
   ```

Note: `.daa` extraction relies on the bundled `x86_64` `poweriso` binary and is not
supported natively on ARM64.


Supported archives
==================

SFlock supports a number of (semi-)archive types, sorted by extension:

* .7z (7-Zip archive, `requires native tooling`)
* .ace (ACE archive, `requires native tooling`)
* .bup (McAfee quarantine files)
* .cab (Microsoft Cabinet archive, `requires native tooling`)
* .daa (PowerISO, `requires included Linux native tooling`)
* .eml (MIME RFC 822 email representation)
* .gzip (gzip compressed data, `requires native tooling`)
* .iso (ISO file container, `requires native tooling`)
* .lzh (LZH/LHA archive, `requires native tooling`)
* .lz (Lzip compressed data, `requires native tooling`)
* .msg (Outlook mail message)
* .mso (Microsoft Office Macro reference file)
* .pdf (Attachments embedded in PDF files)
* .rar (RAR archive, `requires native tooling`)
* .tar (Unix file archive)
* .tar.bz2 (bzip2 compressed Unix file archive)
* .tar.gz (gzip compressed Unix file archive)
* .zip (ZIP archive)
* .win (Windows imaging (WIM) image)

Security
========

Due to its nature of unpacking malicious archives with, depending on the
extension, native tools (i.e., *.7z*, *.ace*, *.cab*, *.daa*, *.gzip*, *.iso*,
*.lzh*, and *.rar*), it is important that such operations happen securely.
SFlock therefore wraps execution of the native tools in [zipjail][], a
usermode sandbox written exactly for this purpose.

[zipjail]: https://github.com/doomedraven/tracy/tree/main/src/zipjail

Documentation
=============
[deepwiki]

[deepwiki]: https://deepwiki.com/CAPESandbox/sflock
