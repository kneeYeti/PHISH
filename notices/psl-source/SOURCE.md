# MPL Public Suffix List source

The [text PSL](public_suffix_list.dat) is the official revision named in the installed Oracle JDK 25.0.1 notice:

https://raw.githubusercontent.com/publicsuffix/list/823beb1425def931c8b0b170a6bc33b424c3f9b0/public_suffix_list.dat

The [JDK copy](jdk-public_suffix_list.dat) is the exact ZIP-format data input used by CF.5 (SHA-256 `37e71e43c8605f29b9072f152d0ea4708735cdf335a5b68b2bc2f875760806c3`). No Java code or binaries other than this data container are included. Both forms are covered by the attached [MPL 2.0](../MPL-2.0.txt); see the [original Oracle notice](../ORACLE-PSL-NOTICE.md).

Run `python -B derive_psl.py public_suffix_list.dat` or `python -B derive_psl.py jdk-public_suffix_list.dat` from this directory using Python 3.14.4. The output is the three sorted lists (exact, wildcard, exception) used in the release's `core/dist/references.mjs`. The script only reads local files, includes ICANN and PRIVATE categories, encodes rule labels with Python's pinned IDNA implementation, and does not change the runtime.
