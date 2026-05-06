# Day Fourteen: PE Resource Extractor

A Zig-based PE resource parser that enumerates embedded resources and can dump raw resource blobs to disk.

## Features

- Parses PE32 and PE32+ resource directory trees
- Lists resource type, name/id, language, size, RVA, and file offset
- Supports common resource type name mapping (`ICON`, `VERSION`, `MANIFEST`, etc.)
- Optional dump mode to extract resource data blobs

## Build

```bash
# Standard build
zig build-exe resxtract.zig -O ReleaseSmall

# Optimized Windows build
zig build-exe resxtract.zig -target x86_64-windows-gnu -O ReleaseSmall -fstrip -femit-bin="resxtract.exe"
```

## Usage

```bash
# List resources
resxtract sample.exe

# Dump resource blobs to folder
resxtract sample.exe --dump out_resources

# Help
resxtract --help
```

## Example Output

```text
=== PE Resource Extractor ===
File:        C:\Windows\System32\notepad.exe
ResourceRVA: 0x3A000
ResourceSize:126976 bytes

Idx Type           Name           Lang   Size     DataRVA    Offset
--- -------------- -------------- ------ -------- ---------- --------
  1 MANIFEST       ID_1             1033      742 0x00057A10 0x056E10
  2 VERSION        ID_1             1033     1024 0x00057D00 0x057100
  3 GROUP_ICON     ID_1             1033      112 0x00058000 0x057400
  4 ICON           ID_1             1033      296 0x00058100 0x057500

Total resources: 4
```

## Why It Matters

Malware and installers often embed key artifacts in resources:

- encrypted configs and payloads (RCDATA)
- fake/real metadata (VERSION)
- launch settings and elevation requests (MANIFEST)
- decoy assets (icons, dialogs, strings)

Resource extraction is a practical pivot for static triage.

## Related Tools

- Day Four: PE Parser (`peparse`)
- Day Eight: Imports Lister (`implist`)
- Day Nine: Section Analyzer (`secana`)
- Day Thirteen: Packer Detector (`packcheck`)

## License

MIT License - See LICENSE file
