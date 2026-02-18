# analyze.py — PE Malware Static Analysis Tool

A static analysis script for Windows PE (Portable Executable) files. It prints raw data for each methodology step so the analyst can evaluate each criterion manually. No execution of the target file is required.

## Requirements

```bash
pip install pefile
```

## Usage

```bash
python analyze.py <PE_file> [sections] [all_strings]
```

| Argument | Description |
|---|---|
| `<PE_file>` | Path to the PE file to analyze |
| `[sections]` | Comma-separated step IDs to display (e.g. `1.1,1.5`). Omit to show all. |
| `[all_strings]` | Pass `all_strings` to also dump every printable string (≥ 5 chars) |

### Examples

```bash
# Full analysis
python analyze.py sample.exe

# Only steps 1.1 and 1.5
python analyze.py sample.exe 1.1,1.5

# Full analysis with all strings dumped
python analyze.py sample.exe 1.1,1.2,1.3,1.4,1.5,2.1 all_strings
```

## Analysis Steps

| Step | Name | What it checks |
|---|---|---|
| **1.1** | Binary Structure Anomalies | Section names, RWX permissions, entry point location |
| **1.2** | Packing / Obfuscation Evidence | Shannon entropy per section, import count, packer tool hints |
| **1.3** | Sensitive API Imports | Network, File I/O, Process/Injection, Crypto, Registry, Nt*/Zw* APIs |
| **1.4** | API Combination Risk | Dangerous API pairs (e.g. Network + Process → download & execute) |
| **1.5** | Suspicious Embedded Strings | Hardcoded URLs, IP addresses, registry paths, Base64 blobs |
| **2.1** | Behavioral Intent Inference | Persistence, C2/network, and dropper clues inferred from static data |

## Output Format

The script prints a structured, human-readable report to stdout. Warnings are prefixed with `[!!!]` and notes with `[NOTE]`. Sections can be piped or redirected:

```bash
python analyze.py sample.exe > report.txt
```

## Notes

- This tool performs **static analysis only** — the target file is never executed.
- Entropy ≥ 7.0 on a section is flagged as suspicious (possible packing or encryption).
- API categorisation is based on a predefined set of known sensitive Windows APIs.
- For packer/protector identification, the script suggests running external tools: `peid`, `diec` (Detect-It-Easy), or `binwalk`.
- All analyst conclusions must be validated manually; inferences (especially in step 2.1) are indicative, not definitive.
