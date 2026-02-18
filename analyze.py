#!/usr/bin/env python3
"""
Malware Analysis Data Printer
==============================
Prints raw data for every step of the methodology so the analyst
can evaluate each criterion manually.

Usage:
    pip install pefile
    python analyze.py <PE_file>
"""

import sys
import re
import math
import base64
from collections import defaultdict

try:
    import pefile
except ImportError:
    print("[!] pefile not installed. Run: pip install pefile")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# Known API sets (for categorisation)
# ─────────────────────────────────────────────────────────────────────────────

NETWORK_APIS = {
    "InternetOpen", "InternetConnect", "InternetOpenUrl", "HttpOpenRequest",
    "HttpSendRequest", "InternetReadFile", "WSAStartup", "connect", "send",
    "recv", "socket", "bind", "listen", "accept", "URLDownloadToFile",
    "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest",
    "WSAConnect", "getaddrinfo", "gethostbyname", "WSASend", "WSARecv",
}

FILE_APIS = {
    "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
    "DeleteFileA", "DeleteFileW", "CopyFileA", "CopyFileW",
    "MoveFileA", "MoveFileW", "FindFirstFileA", "FindFirstFileW",
    "FindNextFileA", "FindNextFileW", "GetTempPathA", "GetTempPathW",
    "SetFileAttributesA", "SetFileAttributesW",
}

PROCESS_APIS = {
    "CreateProcessA", "CreateProcessW", "CreateRemoteThread",
    "WriteProcessMemory", "ReadProcessMemory", "VirtualAllocEx",
    "OpenProcess", "TerminateProcess", "CreateThread", "VirtualAlloc",
    "VirtualProtect", "SetThreadContext", "GetThreadContext",
    "NtCreateThread", "NtWriteVirtualMemory", "NtAllocateVirtualMemory",
    "ShellExecuteA", "ShellExecuteW", "WinExec",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
}

CRYPTO_APIS = {
    "CryptEncrypt", "CryptDecrypt", "CryptCreateHash", "CryptHashData",
    "CryptDeriveKey", "CryptGenRandom", "CryptAcquireContextA",
    "CryptAcquireContextW", "BCryptEncrypt", "BCryptDecrypt",
    "BCryptGenerateSymmetricKey", "BCryptOpenAlgorithmProvider",
}

REGISTRY_APIS = {
    "RegOpenKeyA", "RegOpenKeyW", "RegOpenKeyExA", "RegOpenKeyExW",
    "RegSetValueA", "RegSetValueW", "RegSetValueExA", "RegSetValueExW",
    "RegCreateKeyA", "RegCreateKeyW", "RegCreateKeyExA", "RegCreateKeyExW",
    "RegDeleteKeyA", "RegDeleteKeyW",
    "RegQueryValueA", "RegQueryValueW", "RegQueryValueExA", "RegQueryValueExW",
}

SUBSYSTEM_APIS = {
    "NtQuerySystemInformation", "ZwQuerySystemInformation",
    "NtSetSystemInformation", "NtCreateFile", "ZwCreateFile",
    "NtOpenProcess", "ZwOpenProcess", "NtTerminateProcess",
    "ZwTerminateProcess", "LdrLoadDll",
    "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
    "NtMapViewOfSection", "ZwMapViewOfSection",
}

STANDARD_SECTION_NAMES = {
    ".text", ".data", ".rdata", ".bss", ".rsrc", ".reloc",
    ".idata", ".edata", ".tls", ".debug", ".pdata", ".xdata",
}

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

URL_RE  = re.compile(r'https?://[^\s"\'<>\x00]+', re.IGNORECASE)
IP_RE   = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b')
REG_RE  = re.compile(
    r'(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|'
    r'HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR)'
    r'(?:\\[^\s\x00"\\]{1,80})+',
    re.IGNORECASE,
)
B64_RE  = re.compile(
    r'(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = defaultdict(int)
    for b in data:
        freq[b] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def extract_ascii_strings(data: bytes, min_len: int = 5) -> list:
    return [
        s.decode("ascii", errors="replace")
        for s in re.findall(rb'[ -~]{' + str(min_len).encode() + rb',}', data)
    ]


def section_perms(characteristics: int) -> str:
    flags = []
    if characteristics & 0x20000000:
        flags.append("EXECUTE")
    if characteristics & 0x40000000:
        flags.append("READ")
    if characteristics & 0x80000000:
        flags.append("WRITE")
    return " | ".join(flags) if flags else "---"


def is_rwx(characteristics: int) -> bool:
    return bool(
        (characteristics & 0x20000000) and
        (characteristics & 0x40000000) and
        (characteristics & 0x80000000)
    )


def entropy_bar(e: float) -> str:
    return "█" * int(e) + "░" * (8 - int(e))

def should_display(step : str, sections: list[str]):
    if sections is None or step in sections:
        return True
    return False

# ─────────────────────────────────────────────────────────────────────────────
# Print helpers
# ─────────────────────────────────────────────────────────────────────────────

W = 66


def sep(char="═"):
    print(char * W)


def h1(title: str):
    print()
    sep("═")
    print(f"  {title}")
    sep("═")


def h2(title: str):
    print()
    sep("─")
    print(f"  {title}")
    sep("─")


def h3(title: str):
    print(f"\n  ┌─ {title}")


def bullet(text: str, indent: int = 4):
    print(" " * indent + "•  " + text)


def note(text: str):
    print(f"  [NOTE] {text}")


def warn(text: str):
    print(f"  [!!!]  {text}")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(
            f"Usage: {sys.argv[0]} <PE_file> "
            "[sections] "
            "[all_strings]\n\n"
            "  <PE_file>     : Path to the PE file to analyze\n"
            "  sections      : Comma-separated section IDs (e.g. 1.1,1.2,1.5)\n"
            "                   Example: 1.1,1.5\n"
            "  all_strings   : Optional flag. If set to 'all_strings',\n"
            "                   displays every printable string (>=5 chars)\n\n"
            "Example:\n"
            f"  {sys.argv[0]} sample.exe 1.1,1.5 all_strings"
        )
        sys.exit(1)


    path = sys.argv[1]
    sections = sys.argv[2].split(",") if len(sys.argv) >= 3 else None
    all_strings = sys.argv[3] == 'all_strings' if len(sys.argv) >= 4 else False

    try:
        pe  = pefile.PE(path)
        raw = open(path, "rb").read()
    except pefile.PEFormatError as e:
        print(f"[!] Not a valid PE file: {e}")
        sys.exit(1)
    except FileNotFoundError:
        print(f"[!] File not found: {path}")
        sys.exit(1)

    # ── Pre-compute imports ───────────────────────────────────────────────────
    imports_by_dll  = {}
    found_network   = set()
    found_file      = set()
    found_process   = set()
    found_crypto    = set()
    found_registry  = set()
    found_subsystem = set()

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll  = entry.dll.decode("utf-8", errors="replace") if entry.dll else "?"
            funcs = []
            for imp in entry.imports:
                name = (
                    imp.name.decode("utf-8", errors="replace")
                    if imp.name
                    else f"ord_{imp.ordinal}"
                )
                funcs.append(name)
                if name in NETWORK_APIS:    found_network.add(name)
                if name in FILE_APIS:       found_file.add(name)
                if name in PROCESS_APIS:    found_process.add(name)
                if name in CRYPTO_APIS:     found_crypto.add(name)
                if name in REGISTRY_APIS:   found_registry.add(name)
                if name in SUBSYSTEM_APIS:  found_subsystem.add(name)
            imports_by_dll[dll] = funcs

    total_imports = sum(len(v) for v in imports_by_dll.values())

    # ── Pre-compute strings ───────────────────────────────────────────────────
    strings_all = extract_ascii_strings(raw)

    urls = [s for s in strings_all if URL_RE.search(s)]
    ips  = sorted({m for s in strings_all for m in IP_RE.findall(s)})
    regs = [s for s in strings_all if REG_RE.search(s)]
    b64s = [m for s in strings_all for m in B64_RE.findall(s) if len(m) >= 20 and len(base64.b64decode(m, validate=True)) > 0]

    # ─────────────────────────────────────────────────────────────────────────
    # HEADER
    # ─────────────────────────────────────────────────────────────────────────
    sep("═")
    print(f"  MALWARE ANALYSIS — DATA DUMP")
    print(f"  File : {path}")
    print(f"  Size : {len(raw)} bytes")
    sep("═")

    if should_display("1.1", sections) :

        # =========================================================================
        # 1.1  Binary Structure Anomalies
        # =========================================================================
        h1("STEP 1.1 — Binary Structure Anomalies")
        note("Check: non-standard section names, RWX permissions, unusual entry point")

        h2("Sections")
        print(f"  {'Name':<14} {'VA':>12} {'RawSize':>10}  Permissions")
        sep("─")
        for s in pe.sections:
            name  = s.Name.decode("utf-8", errors="replace").rstrip("\x00")
            chars = s.Characteristics
            perms = section_perms(chars)
            rwx_flag   = "  <── RWX!" if is_rwx(chars) else ""
            nonst_flag = "  <── non-standard name" if name.lower() not in STANDARD_SECTION_NAMES else ""
            print(f"  {name:<14} 0x{s.VirtualAddress:08X}  {s.SizeOfRawData:>8}  {perms}{rwx_flag}{nonst_flag}")

        h2("Entry Point")
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_section = None
        for s in pe.sections:
            start = s.VirtualAddress
            end   = start + s.Misc_VirtualSize
            if start <= ep < end:
                ep_section = s.Name.decode("utf-8", errors="replace").rstrip("\x00")
                break

        print(f"  RVA  : 0x{ep:08X}")
        if ep_section:
            print(f"  Lands in section : {ep_section}")
            if ep_section.lower() not in STANDARD_SECTION_NAMES:
                warn("Entry point is inside a non-standard section!")
        else:
            warn("Entry point does NOT fall inside any known section!")

    if should_display("1.2", sections) :

        # =========================================================================
        # 1.2  Packing / Obfuscation Evidence
        # =========================================================================
        h1("STEP 1.2 — Packing / Obfuscation Evidence")
        note("Check: high entropy, packer signature, very few imports")

        h2("Entropy per section  (>= 7.0 is suspicious)")
        for s in pe.sections:
            name = s.Name.decode("utf-8", errors="replace").rstrip("\x00")
            data = s.get_data()
            ent  = shannon_entropy(data)
            bar  = entropy_bar(ent)
            flag = "  <── HIGH ENTROPY" if ent >= 7.0 else ""
            print(f"  {name:<14} {ent:.4f}  [{bar}]{flag}")

        h2("Overall file entropy")
        fe = shannon_entropy(raw)
        print(f"  {fe:.4f}  [{entropy_bar(fe)}]{'  <── HIGH' if fe >= 7.0 else ''}")

        h2(f"Import table — {total_imports} functions across {len(imports_by_dll)} DLL(s)")
        if total_imports == 0:
            warn("Import table is EMPTY — strong packing indicator")
        elif total_imports <= 5:
            warn(f"Very few imports ({total_imports}) — possible packing/IAT obfuscation")
        else:
            print(f"  Import count looks normal ({total_imports})")

        h2("Packer / Protector detection — run these externally")
        print("  PEiD :  peid <file>")
        print("  DIE  :  diec <file>   (Detect-It-Easy CLI)")
        print("  Binwalk  : binwalk <file> (Easy to use on Linux)")

    if should_display("1.3", sections) :

        # =========================================================================
        # 1.3  Sensitive API Imports
        # =========================================================================
        h1("STEP 1.3 — Sensitive API Imports")
        note("Identify which dangerous capability categories are imported")

        def print_group(label: str, found: set):
            status = f"  ({len(found)} found)" if found else "  (none found)"
            h3(f"{label}{status}")
            if found:
                for fn in sorted(found):
                    bullet(fn)
            else:
                print("     —")

        print_group("Network APIs",              found_network)
        print_group("File I/O APIs",             found_file)
        print_group("Process / Injection APIs",  found_process)
        print_group("Cryptographic APIs",        found_crypto)
        print_group("Registry APIs",             found_registry)
        print_group("Subsystem (Nt*/Zw*) APIs",  found_subsystem)

        h2("Full import table (all DLLs)")
        for dll, funcs in imports_by_dll.items():
            print(f"\n  [{dll}]")
            for fn in funcs:
                print(f"      {fn}")

    if should_display("1.4", sections) :

        # =========================================================================
        # 1.4  API Combination Risk
        # =========================================================================
        h1("STEP 1.4 — API Combination Risk")
        note("Each combination suggests a specific behavioral intent")

        combos = [
            ("Network  +  Registry",  found_network,  found_registry,
            "→ Persistence with remote control"),
            ("Network  +  Process",   found_network,  found_process,
            "→ Payload download and execution"),
            ("Registry +  Process",   found_registry, found_process,
            "→ Local persistence mechanism"),
            ("File I/O +  Process",   found_file,     found_process,
            "→ Dropper / staged payload"),
            ("File I/O +  Crypto",    found_file,     found_crypto,
            "→ Data encryption / ransomware-like"),
        ]
        print()
        for label, setA, setB, meaning in combos:
            present = bool(setA and setB)
            mark    = "[YES]" if present else "[ no]"
            print(f"  {mark}  {label:<30}  {meaning if present else ''}")

    if should_display("1.5", sections) :
        # =========================================================================
        # 1.5  Suspicious Embedded Strings
        # =========================================================================
        h1("STEP 1.5 — Suspicious Embedded Strings")
        note("URLs/IPs, registry paths, and encoded blobs found in the binary")

        h2(f"URLs  ({len(urls)} found)")
        if urls:
            for s in urls:
                m = URL_RE.search(s)
                if m:
                    bullet(m.group())
        else:
            print("  (none)")

        h2(f"IP addresses  ({len(ips)} unique)")
        if ips:
            for ip in ips:
                bullet(ip)
        else:
            print("  (none)")

        h2(f"Registry paths  ({len(regs)} found)")
        if regs:
            seen = set()
            for s in regs:
                m = REG_RE.search(s)
                if m and m.group() not in seen:
                    seen.add(m.group())
                    bullet(m.group())
        else:
            print("  (none)")

        h2(f"Potential Base64 blobs  ({len(b64s)} found, showing up to 200)")
        if b64s:
            for b in b64s[:200]:
                bullet(b[:90] + ("…" if len(b) > 90 else ""))
            if len(b64s) > 200:
                print(f"  … and {len(b64s) - 200} more")
        else:
            print("  (none)")

        if all_strings:
            h2(f"All printable strings  (>= 5 chars, {len(strings_all)} total)")
            print()
            for s in strings_all:
                print(f"  {s}")

    if should_display("2.1", sections) :
        # =========================================================================
        # 2.1  Behavioral Intent Inference
        # =========================================================================
        h1("STEP 2.1 — Behavioral Intent Inference  (no execution, static clues only)")
        note("Inferred from API presence and embedded strings — analyst must validate")

        h2("Persistence clues")
        pers_apis = found_registry | (found_process & {
            "CreateThread", "CreateRemoteThread", "CreateProcessA", "CreateProcessW"
        })
        if pers_apis:
            for fn in sorted(pers_apis):
                bullet(fn)
        if regs:
            bullet(f"{len(regs)} registry path string(s) found in binary (see 1.5)")
        if not pers_apis and not regs:
            print("  (no obvious persistence clues detected)")

        h2("C2 / network communication clues")
        if found_network:
            for fn in sorted(found_network):
                bullet(fn)
        if urls:
            bullet(f"{len(urls)} hardcoded URL string(s) found (see 1.5)")
        if ips:
            bullet(f"{len(ips)} hardcoded IP address(es) found (see 1.5)")
        if not found_network and not urls and not ips:
            print("  (no obvious C2 clues detected)")

        h2("Secondary payload / dropper clues")
        drop_apis = found_file | (found_process & {
            "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
            "WinExec", "LoadLibraryA", "LoadLibraryW", "WriteProcessMemory",
            "VirtualAllocEx", "CreateRemoteThread",
        })
        if drop_apis:
            for fn in sorted(drop_apis):
                bullet(fn)
        if not drop_apis:
            print("  (no obvious dropper clues detected)")

    # ─────────────────────────────────────────────────────────────────────────
    print()
    sep("═")
    print("  END OF DATA DUMP")
    sep("═")
    print()


if __name__ == "__main__":
    main()