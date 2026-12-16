# Checksum notes

Checked 16 December 2026 at commit `15c9fc7`, as part of an internal check of every checksum list in the public CAIN-42 repositories.

Some checksum lists here name files that are not in this repository, or whose contents differ from the listed checksum. The lists and the files have been left exactly as they were. This note only records the differences.

| | Entries |
|---|---:|
| Entries in all checksum lists | 830 |
| Present here, but different from the listed checksum | 0 |
| Not in this repository; identical copy in another public CAIN-42 repository | 4 |
| Not in any public CAIN-42 repository | 0 |

## Listed files that are not here

| List | Copy in another public repository | No public copy |
|---|---:|---:|
| `sia5/bundle/MANIFEST.json` | 1 | 0 |
| `sia7/bundle/MANIFEST.json` | 1 | 0 |
| `sia7c/bundle/MANIFEST.json` | 1 | 0 |
| `sia7f/bundle/MANIFEST.json` | 1 | 0 |

Every entry, with its full checksum and the location of any public copy, is in [`CHECKSUM_GAPS.csv`](CHECKSUM_GAPS.csv).

## Limits of this check

It compares checksums only. It does not test whether any result is correct, and archives such as `.zip` files were not opened. The private archive was searched by file name, so a renamed copy could have been missed. It was run by the project itself and is not an external review.
