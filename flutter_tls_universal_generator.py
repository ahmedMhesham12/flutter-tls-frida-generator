#!/usr/bin/env python3
"""
Flutter TLS Frida Generator
=====================================

Generates a Frida JavaScript agent for authorized Flutter/mobile application
security testing. The generated agent uses layered discovery:

1. Exact local/dynamic ELF symbols from the supplied libflutter.so.
2. File-specific offsets and prologue fingerprints.
3. Optional user-provided byte signatures for stripped Flutter engines.
4. Runtime symbol discovery.
5. Optional generic native and Java TLS fallbacks.
6. Optional transparent TCP redirection to Burp/HTTP Toolkit, including
   non-standard ports, IPv4, IPv6, DNS diagnostics, and QUIC diagnostics.

The generator itself has no third-party Python dependencies.

Supported input:
  * Android ELF libflutter.so (best support)
  * APK/ZIP containing one or more lib/<abi>/libflutter.so files
  * Other raw Flutter engine binaries (signature-only runtime agent)

No program can guarantee support for every future or privately modified Flutter
engine. Unknown stripped builds may require adding a new signature or performing
manual semantic identification. This tool reports that condition explicitly.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import ipaddress
import json
import pathlib
import re
import struct
import textwrap
import zipfile
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

VERSION = "1.0.0"
SIGNATURE_DB_LABEL = "user-supplied-or-empty"
MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BINARY_BYTES = 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10_000

# Signature corpora must be supplied by users who own or can redistribute them.
# No third-party byte patterns are bundled with this repository.
PATTERN_DB: Dict[str, Dict[str, List[dict]]] = {
    "android": {},
    "ios": {},
    "windows": {},
    "linux": {},
}

ROLE_SPECS = {
    "ssl_verify_peer_cert": {
        "retval": 0,
        "argtypes": ["pointer"],
        "name_fragments": ["ssl_verify_peer_cert"],
    },
    "ssl_crypto_x509_session_verify_cert_chain": {
        "retval": 1,
        "argtypes": ["pointer", "pointer", "pointer"],
        "name_fragments": ["ssl_crypto_x509_session_verify_cert_chain"],
    },
    "X509_verify_cert": {
        "retval": 1,
        "argtypes": ["pointer"],
        "name_fragments": ["X509_verify_cert"],
    },
}

EM_ARCH = {
    3: "x86",       # EM_386
    40: "arm",      # EM_ARM
    62: "x64",      # EM_X86_64
    183: "arm64",   # EM_AARCH64
}

PT_LOAD = 1
PT_NOTE = 4
PF_X = 1
SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHT_NOTE = 7
SHN_UNDEF = 0
STT_FUNC = 2


class GeneratorError(RuntimeError):
    pass


@dataclasses.dataclass
class ProgramHeader:
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int
    p_align: int


@dataclasses.dataclass
class SectionHeader:
    index: int
    name_offset: int
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int
    name: str = ""


@dataclasses.dataclass
class ELFSymbol:
    name: str
    value: int
    size: int
    info: int
    other: int
    shndx: int
    section: str

    @property
    def symbol_type(self) -> int:
        return self.info & 0x0F


@dataclasses.dataclass
class HookCandidate:
    role: str
    offset: int
    retval: int
    argtypes: List[str]
    source: str
    confidence: str
    symbol: Optional[str] = None
    fingerprint: Optional[str] = None
    thumb: bool = False


@dataclasses.dataclass
class BinaryProfile:
    source_name: str
    module_name: str
    platform: str
    arch: str
    file_size: int
    image_size: Optional[int]
    sha256: str
    build_id: Optional[str]
    hooks: List[HookCandidate]
    warnings: List[str]


class ELFLite:
    """Small dependency-free ELF parser sufficient for Flutter shared objects."""

    def __init__(self, data: bytes, source_name: str = "<memory>") -> None:
        self.data = data
        self.source_name = source_name
        if len(data) < 0x34 or data[:4] != b"\x7fELF":
            raise GeneratorError(f"{source_name}: not an ELF binary")

        self.elf_class = data[4]
        self.data_encoding = data[5]
        if self.elf_class not in (1, 2):
            raise GeneratorError(f"{source_name}: unsupported ELF class {self.elf_class}")
        if self.data_encoding not in (1, 2):
            raise GeneratorError(f"{source_name}: unsupported ELF endianness {self.data_encoding}")

        self.endian = "<" if self.data_encoding == 1 else ">"
        self.is_64 = self.elf_class == 2
        self._parse_header()
        self.program_headers = self._parse_program_headers()
        self.sections = self._parse_section_headers()
        self._resolve_section_names()

    def _unpack_from(self, fmt: str, offset: int) -> tuple:
        size = struct.calcsize(self.endian + fmt)
        if offset < 0 or offset + size > len(self.data):
            raise GeneratorError(f"{self.source_name}: truncated ELF structure at 0x{offset:x}")
        return struct.unpack_from(self.endian + fmt, self.data, offset)

    def _parse_header(self) -> None:
        if self.is_64:
            values = self._unpack_from("16sHHIQQQIHHHHHH", 0)
        else:
            values = self._unpack_from("16sHHIIIIIHHHHHH", 0)
        (
            _ident,
            self.e_type,
            self.e_machine,
            self.e_version,
            self.e_entry,
            self.e_phoff,
            self.e_shoff,
            self.e_flags,
            self.e_ehsize,
            self.e_phentsize,
            self.e_phnum,
            self.e_shentsize,
            self.e_shnum,
            self.e_shstrndx,
        ) = values

    def _parse_program_headers(self) -> List[ProgramHeader]:
        result: List[ProgramHeader] = []
        for index in range(self.e_phnum):
            off = self.e_phoff + index * self.e_phentsize
            if self.is_64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = self._unpack_from(
                    "IIQQQQQQ", off
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, p_align = self._unpack_from(
                    "IIIIIIII", off
                )
            result.append(
                ProgramHeader(
                    p_type=p_type,
                    p_flags=p_flags,
                    p_offset=p_offset,
                    p_vaddr=p_vaddr,
                    p_filesz=p_filesz,
                    p_memsz=p_memsz,
                    p_align=p_align,
                )
            )
        return result

    def _parse_section_headers(self) -> List[SectionHeader]:
        result: List[SectionHeader] = []
        if self.e_shoff == 0 or self.e_shnum == 0:
            return result
        for index in range(self.e_shnum):
            off = self.e_shoff + index * self.e_shentsize
            if self.is_64:
                values = self._unpack_from("IIQQQQIIQQ", off)
            else:
                values = self._unpack_from("IIIIIIIIII", off)
            result.append(SectionHeader(index, *values))
        return result

    def _resolve_section_names(self) -> None:
        if not self.sections or self.e_shstrndx >= len(self.sections):
            return
        table = self.sections[self.e_shstrndx]
        blob = self._slice(table.sh_offset, table.sh_size)
        for section in self.sections:
            section.name = read_c_string(blob, section.name_offset)

    def _slice(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise GeneratorError(
                f"{self.source_name}: invalid file range 0x{offset:x}+0x{size:x}"
            )
        return self.data[offset : offset + size]

    @property
    def arch(self) -> str:
        return EM_ARCH.get(self.e_machine, f"elf-machine-{self.e_machine}")

    @property
    def executable_segments(self) -> List[ProgramHeader]:
        return [
            ph
            for ph in self.program_headers
            if ph.p_type == PT_LOAD and (ph.p_flags & PF_X) and ph.p_filesz > 0
        ]

    @property
    def image_base(self) -> Optional[int]:
        loads = [ph for ph in self.program_headers if ph.p_type == PT_LOAD]
        if not loads:
            return None
        return min(ph.p_vaddr for ph in loads)

    @property
    def image_size(self) -> Optional[int]:
        low = self.image_base
        if low is None:
            return None
        loads = [ph for ph in self.program_headers if ph.p_type == PT_LOAD]
        high = max(ph.p_vaddr + ph.p_memsz for ph in loads)
        return high - low

    def vaddr_to_offset(self, vaddr: int) -> Optional[int]:
        for ph in self.program_headers:
            if ph.p_type != PT_LOAD:
                continue
            if ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                return ph.p_offset + (vaddr - ph.p_vaddr)
        return None

    def bytes_at_vaddr(self, vaddr: int, size: int) -> Optional[bytes]:
        off = self.vaddr_to_offset(vaddr)
        if off is None or off + size > len(self.data):
            return None
        return self.data[off : off + size]

    def is_executable_vaddr(self, vaddr: int) -> bool:
        for ph in self.executable_segments:
            if ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                return True
        return False

    def iter_symbols(self) -> Iterator[ELFSymbol]:
        for section in self.sections:
            if section.sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if section.sh_entsize == 0 or section.sh_link >= len(self.sections):
                continue
            string_section = self.sections[section.sh_link]
            strings = self._slice(string_section.sh_offset, string_section.sh_size)
            count = section.sh_size // section.sh_entsize
            for index in range(count):
                off = section.sh_offset + index * section.sh_entsize
                if self.is_64:
                    st_name, st_info, st_other, st_shndx, st_value, st_size = self._unpack_from(
                        "IBBHQQ", off
                    )
                else:
                    st_name, st_value, st_size, st_info, st_other, st_shndx = self._unpack_from(
                        "IIIBBH", off
                    )
                name = read_c_string(strings, st_name)
                yield ELFSymbol(
                    name=name,
                    value=st_value,
                    size=st_size,
                    info=st_info,
                    other=st_other,
                    shndx=st_shndx,
                    section=section.name,
                )

    def build_id(self) -> Optional[str]:
        note_ranges: List[Tuple[int, int]] = []
        for section in self.sections:
            if section.sh_type == SHT_NOTE and section.sh_size:
                note_ranges.append((section.sh_offset, section.sh_size))
        for ph in self.program_headers:
            if ph.p_type == PT_NOTE and ph.p_filesz:
                note_ranges.append((ph.p_offset, ph.p_filesz))

        visited = set()
        for offset, size in note_ranges:
            if (offset, size) in visited:
                continue
            visited.add((offset, size))
            blob = self._slice(offset, size)
            cursor = 0
            while cursor + 12 <= len(blob):
                namesz, descsz, note_type = struct.unpack_from(self.endian + "III", blob, cursor)
                cursor += 12
                name = blob[cursor : cursor + namesz].rstrip(b"\x00")
                cursor = align_up(cursor + namesz, 4)
                desc = blob[cursor : cursor + descsz]
                cursor = align_up(cursor + descsz, 4)
                if name == b"GNU" and note_type == 3 and desc:
                    return desc.hex()
        return None


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def read_c_string(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def compile_pattern(pattern: str) -> Tuple[List[int], List[int]]:
    values: List[int] = []
    masks: List[int] = []
    for token in pattern.strip().split():
        token = token.upper()
        if len(token) != 2 or any(ch not in "0123456789ABCDEF?" for ch in token):
            raise GeneratorError(f"invalid byte-pattern token: {token!r}")
        value = 0
        mask = 0
        for ch in token:
            value <<= 4
            mask <<= 4
            if ch != "?":
                value |= int(ch, 16)
                mask |= 0xF
        values.append(value)
        masks.append(mask)
    if not values:
        raise GeneratorError("empty byte pattern")
    return values, masks


def load_signature_db(path: pathlib.Path) -> Dict[str, Dict[str, List[dict]]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GeneratorError(f"invalid signature database JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise GeneratorError("signature database root must be an object")

    allowed_platforms = {"android", "ios", "windows", "linux"}
    allowed_arches = {"arm64", "arm", "x64", "x86"}
    normalized: Dict[str, Dict[str, List[dict]]] = {
        platform: {} for platform in sorted(allowed_platforms)
    }
    seen_ids = set()

    for platform, architectures in raw.items():
        if platform not in allowed_platforms:
            raise GeneratorError(f"unsupported signature platform: {platform!r}")
        if not isinstance(architectures, dict):
            raise GeneratorError(f"signature platform {platform!r} must contain an object")
        for arch, entries in architectures.items():
            if arch not in allowed_arches:
                raise GeneratorError(f"unsupported signature architecture: {arch!r}")
            if not isinstance(entries, list):
                raise GeneratorError(f"signature list for {platform}/{arch} must be an array")
            normalized_entries: List[dict] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    raise GeneratorError(f"signature entry for {platform}/{arch} must be an object")
                identifier = entry.get("id")
                role = entry.get("role")
                pattern = entry.get("pattern")
                if not isinstance(identifier, str) or not identifier.strip():
                    raise GeneratorError(f"signature for {platform}/{arch} has invalid id")
                if identifier in seen_ids:
                    raise GeneratorError(f"duplicate signature id: {identifier!r}")
                if role not in ROLE_SPECS:
                    raise GeneratorError(f"signature {identifier!r} has unknown role: {role!r}")
                if not isinstance(pattern, str):
                    raise GeneratorError(f"signature {identifier!r} has invalid pattern")
                compile_pattern(pattern)
                expected_retval = int(ROLE_SPECS[role]["retval"])
                if entry.get("retval", expected_retval) != expected_retval:
                    raise GeneratorError(
                        f"signature {identifier!r} return value must be {expected_retval} for {role}"
                    )
                thumb = entry.get("thumb", False)
                if not isinstance(thumb, bool):
                    raise GeneratorError(f"signature {identifier!r} thumb value must be boolean")
                normalized_entry = {
                    "id": identifier,
                    "role": role,
                    "retval": expected_retval,
                    "pattern": pattern,
                }
                if thumb:
                    normalized_entry["thumb"] = True
                normalized_entries.append(normalized_entry)
                seen_ids.add(identifier)
            normalized[platform][arch] = normalized_entries
    return normalized


def longest_exact_anchor(values: Sequence[int], masks: Sequence[int]) -> Tuple[int, bytes]:
    best_start = 0
    best = b""
    index = 0
    while index < len(values):
        if masks[index] != 0xFF:
            index += 1
            continue
        start = index
        chunk = bytearray()
        while index < len(values) and masks[index] == 0xFF:
            chunk.append(values[index])
            index += 1
        if len(chunk) > len(best):
            best_start = start
            best = bytes(chunk)
    return best_start, best


def pattern_matches(blob: bytes, start: int, values: Sequence[int], masks: Sequence[int]) -> bool:
    if start < 0 or start + len(values) > len(blob):
        return False
    for index, (value, mask) in enumerate(zip(values, masks)):
        if blob[start + index] & mask != value & mask:
            return False
    return True


def scan_pattern(blob: bytes, pattern: str) -> List[int]:
    values, masks = compile_pattern(pattern)
    anchor_offset, anchor = longest_exact_anchor(values, masks)
    results: List[int] = []

    if anchor:
        cursor = 0
        while True:
            found = blob.find(anchor, cursor)
            if found < 0:
                break
            candidate = found - anchor_offset
            if pattern_matches(blob, candidate, values, masks):
                results.append(candidate)
            cursor = found + 1
        return results

    max_start = len(blob) - len(values)
    for candidate in range(max_start + 1):
        if pattern_matches(blob, candidate, values, masks):
            results.append(candidate)
    return results


def bytes_to_pattern(blob: bytes) -> str:
    return " ".join(f"{byte:02X}" for byte in blob)


def identify_role(symbol_name: str) -> Optional[str]:
    for role, spec in ROLE_SPECS.items():
        if any(fragment in symbol_name for fragment in spec["name_fragments"]):
            return role
    return None


def analyze_elf(
    data: bytes,
    source_name: str,
    scan_patterns: bool = True,
    pattern_db: Optional[Dict[str, Dict[str, List[dict]]]] = None,
) -> BinaryProfile:
    elf = ELFLite(data, source_name)
    warnings: List[str] = []
    hooks: List[HookCandidate] = []
    seen = set()

    for symbol in elf.iter_symbols():
        if not symbol.name or symbol.shndx == SHN_UNDEF:
            continue
        role = identify_role(symbol.name)
        if role is None:
            continue
        address = symbol.value
        thumb = bool(elf.arch == "arm" and (address & 1))
        address &= ~1 if thumb else address
        if not elf.is_executable_vaddr(address):
            continue
        key = (role, address)
        if key in seen:
            continue
        seen.add(key)
        spec = ROLE_SPECS[role]
        fingerprint_blob = elf.bytes_at_vaddr(address, 32)
        hooks.append(
            HookCandidate(
                role=role,
                offset=address - (elf.image_base or 0),
                retval=int(spec["retval"]),
                argtypes=list(spec["argtypes"]),
                source=f"ELF symbol ({symbol.section})",
                confidence="exact",
                symbol=symbol.name,
                fingerprint=bytes_to_pattern(fingerprint_blob) if fingerprint_blob else None,
                thumb=thumb,
            )
        )

    found_primary = any(
        hook.role in ("ssl_verify_peer_cert", "ssl_crypto_x509_session_verify_cert_chain")
        for hook in hooks
    )

    # Offline pattern matching helps stripped binaries and makes the emitted
    # profile more precise than a runtime-only scanner.
    signatures = pattern_db if pattern_db is not None else PATTERN_DB
    android_signatures = signatures.get("android", {})
    if scan_patterns and not found_primary and elf.arch in android_signatures:
        for entry in android_signatures[elf.arch]:
            for segment in elf.executable_segments:
                segment_blob = data[segment.p_offset : segment.p_offset + segment.p_filesz]
                matches = scan_pattern(segment_blob, entry["pattern"])
                for local_offset in matches:
                    vaddr = segment.p_vaddr + local_offset
                    key = (entry["role"], vaddr)
                    if key in seen:
                        continue
                    seen.add(key)
                    spec = ROLE_SPECS[entry["role"]]
                    fingerprint_blob = elf.bytes_at_vaddr(vaddr, 32)
                    hooks.append(
                        HookCandidate(
                            role=entry["role"],
                            offset=vaddr - (elf.image_base or 0),
                            retval=int(entry["retval"]),
                            argtypes=list(spec["argtypes"]),
                            source=f"known signature {entry['id']}",
                            confidence="signature",
                            fingerprint=bytes_to_pattern(fingerprint_blob) if fingerprint_blob else None,
                            thumb=bool(entry.get("thumb", False)),
                        )
                    )
                if len(matches) > 1:
                    warnings.append(
                        f"signature {entry['id']} matched {len(matches)} locations in one executable segment"
                    )

    if not hooks:
        warnings.append(
            "No exact verifier symbol or known offline signature was found. "
            "The generated agent will still use runtime signatures and generic fallbacks."
        )
    elif not any(
        hook.role in ("ssl_verify_peer_cert", "ssl_crypto_x509_session_verify_cert_chain")
        for hook in hooks
    ):
        warnings.append(
            "Only X509_verify_cert was found. This normally bypasses chain validation, "
            "but a custom callback or extra application pin may still require a second hook."
        )

    return BinaryProfile(
        source_name=source_name,
        module_name="libflutter.so",
        platform="android",
        arch=elf.arch,
        file_size=len(data),
        image_size=elf.image_size,
        sha256=hashlib.sha256(data).hexdigest(),
        build_id=elf.build_id(),
        hooks=sorted(hooks, key=lambda item: (item.offset, item.role)),
        warnings=warnings,
    )


def analyze_raw(data: bytes, source_name: str) -> BinaryProfile:
    warnings = [
        "The input is not an Android ELF file. No file-specific symbol/offset profile "
        "was generated; runtime platform signatures and generic hooks remain enabled."
    ]
    module_name = pathlib.Path(source_name).name
    platform = "unknown"
    if module_name == "Flutter":
        platform = "ios"
    elif module_name.lower().endswith(".dll"):
        platform = "windows"
    elif "linux" in module_name.lower():
        platform = "linux"
    return BinaryProfile(
        source_name=source_name,
        module_name=module_name,
        platform=platform,
        arch="unknown",
        file_size=len(data),
        image_size=None,
        sha256=hashlib.sha256(data).hexdigest(),
        build_id=None,
        hooks=[],
        warnings=warnings,
    )


def analyze_binary(
    data: bytes,
    source_name: str,
    scan_patterns: bool = True,
    pattern_db: Optional[Dict[str, Dict[str, List[dict]]]] = None,
) -> BinaryProfile:
    if data.startswith(b"\x7fELF"):
        return analyze_elf(
            data,
            source_name,
            scan_patterns=scan_patterns,
            pattern_db=pattern_db,
        )
    return analyze_raw(data, source_name)


def _read_binary_file(path: pathlib.Path) -> bytes:
    if path.is_symlink():
        raise GeneratorError(f"refusing symbolic-link input: {path}")
    if not path.is_file():
        raise GeneratorError(f"input is not a regular file: {path}")
    size = path.stat().st_size
    if size > MAX_BINARY_BYTES:
        raise GeneratorError(
            f"binary exceeds {MAX_BINARY_BYTES}-byte size limit: {path} ({size} bytes)"
        )
    return path.read_bytes()


def _read_archive_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.flag_bits & 0x1:
        raise GeneratorError(f"encrypted archive member is unsupported: {info.filename}")
    if info.file_size > MAX_BINARY_BYTES:
        raise GeneratorError(
            f"binary exceeds {MAX_BINARY_BYTES}-byte size limit: {info.filename} "
            f"({info.file_size} bytes)"
        )
    with archive.open(info, "r") as member:
        data = member.read(MAX_BINARY_BYTES + 1)
    if len(data) > MAX_BINARY_BYTES:
        raise GeneratorError(f"decompressed binary exceeds size limit: {info.filename}")
    return data


def collect_binaries(path: pathlib.Path) -> List[Tuple[str, bytes]]:
    if not path.exists():
        raise GeneratorError(f"input does not exist: {path}")
    if path.is_symlink():
        raise GeneratorError(f"refusing symbolic-link input: {path}")
    if path.is_dir():
        results: List[Tuple[str, bytes]] = []
        for candidate in sorted(path.rglob("libflutter.so")):
            if candidate.is_symlink() or not candidate.is_file():
                continue
            results.append((str(candidate), _read_binary_file(candidate)))
        for candidate in sorted(path.rglob("Flutter")):
            if candidate.is_file() and not candidate.is_symlink():
                results.append((str(candidate), _read_binary_file(candidate)))
        if not results:
            raise GeneratorError(f"no Flutter engine binaries found below directory: {path}")
        return results

    if zipfile.is_zipfile(path):
        results = []
        total_size = 0
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise GeneratorError(
                    f"archive has {len(infos)} members; limit is {MAX_ARCHIVE_MEMBERS}"
                )
            for info in infos:
                normalized = info.filename.replace("\\", "/")
                basename = normalized.rsplit("/", 1)[-1]
                if basename == "libflutter.so" or basename == "Flutter":
                    data = _read_archive_member(archive, info)
                    total_size += len(data)
                    if total_size > MAX_TOTAL_BINARY_BYTES:
                        raise GeneratorError(
                            f"selected archive binaries exceed {MAX_TOTAL_BINARY_BYTES}-byte total limit"
                        )
                    results.append((f"{path}!/{normalized}", data))
        if not results:
            raise GeneratorError(f"archive contains no libflutter.so/Flutter binary: {path}")
        return results

    return [(str(path), _read_binary_file(path))]


def parse_proxy(value: Optional[str]) -> Tuple[bool, str, int]:
    if not value:
        return False, "127.0.0.1", 8080
    host: str
    port_text: str
    if value.startswith("["):
        match = re.fullmatch(r"\[([^]]+)\]:(\d+)", value)
        if not match:
            raise GeneratorError("IPv6 proxy must use [address]:port syntax")
        host, port_text = match.group(1), match.group(2)
    else:
        if value.count(":") != 1:
            raise GeneratorError("proxy must use HOST:PORT syntax")
        host, port_text = value.rsplit(":", 1)
    if host.lower() == "localhost":
        host = "127.0.0.1"
    try:
        proxy_ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise GeneratorError(
            "transparent connect() redirection requires a literal IPv4/IPv6 address, "
            f"not {host!r}"
        ) from exc
    if proxy_ip.version != 4:
        raise GeneratorError(
            "transparent socket redirection requires an IPv4 proxy address; "
            "IPv6 destination sockets use an IPv4-mapped proxy address"
        )
    try:
        port = int(port_text)
    except ValueError as exc:
        raise GeneratorError(f"proxy port must be an integer, not {port_text!r}") from exc
    if not 1 <= port <= 65535:
        raise GeneratorError("proxy port must be between 1 and 65535")
    return True, host, port


def parse_ports(value: str) -> List[int]:
    ports: List[int] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError as exc:
            raise GeneratorError(f"invalid redirect port: {item!r}") from exc
        if not 1 <= port <= 65535:
            raise GeneratorError(f"invalid redirect port: {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise GeneratorError("at least one redirect port is required")
    return ports


def profile_to_json(profile: BinaryProfile) -> dict:
    return {
        "sourceName": profile.source_name,
        "moduleName": profile.module_name,
        "platform": profile.platform,
        "arch": profile.arch,
        "fileSize": profile.file_size,
        "imageSize": profile.image_size,
        "sha256": profile.sha256,
        "buildId": profile.build_id,
        "hooks": [
            {
                "role": hook.role,
                "offset": hook.offset,
                "offsetHex": f"0x{hook.offset:x}",
                "retval": hook.retval,
                "argtypes": hook.argtypes,
                "source": hook.source,
                "confidence": hook.confidence,
                "symbol": hook.symbol,
                "fingerprint": hook.fingerprint,
                "thumb": hook.thumb,
            }
            for hook in profile.hooks
        ],
        "warnings": profile.warnings,
    }


def profile_to_agent_json(profile: BinaryProfile) -> dict:
    report_profile = profile_to_json(profile)
    return {
        "sourceName": profile.module_name,
        "moduleName": profile.module_name,
        "arch": profile.arch,
        "imageSize": profile.image_size,
        "hooks": report_profile["hooks"],
    }


def generate_agent(
    profiles: Sequence[BinaryProfile],
    *,
    proxy_enabled: bool,
    proxy_host: str,
    proxy_port: int,
    redirect_ports: Sequence[int],
    redirect_all_tcp: bool,
    block_quic: bool,
    enable_java: bool,
    aggressive_java: bool,
    enable_native_fallbacks: bool,
    verbose_network: bool,
    pattern_db: Optional[Dict[str, Dict[str, List[dict]]]] = None,
) -> str:
    profile_json = json.dumps([profile_to_agent_json(p) for p in profiles], indent=2)
    pattern_json = json.dumps(pattern_db if pattern_db is not None else PATTERN_DB, indent=2)
    config_json = json.dumps(
        {
            "version": VERSION,
            "signatureDb": SIGNATURE_DB_LABEL,
            "proxy": {
                "enabled": proxy_enabled,
                "host": proxy_host,
                "port": proxy_port,
                "redirectPorts": list(redirect_ports),
                "redirectAllTcp": redirect_all_tcp,
            },
            "network": {
                "logConnections": verbose_network,
                "logDns": verbose_network,
                "blockQuic": block_quic,
                "quicPorts": [443, 8443],
            },
            "fallbacks": {
                "java": enable_java,
                "aggressiveJavaSslContext": aggressive_java,
                "genericNative": enable_native_fallbacks,
            },
        },
        indent=2,
    )

    template = r'''
'use strict';

/*
 * Generated by Flutter TLS Frida Generator __VERSION__.
 * Signature database: __SIG_LABEL__.
 *
 * Authorized security testing only.
 *
 * Layer order:
 *   1. Generated file-specific offsets with prologue validation.
 *   2. Runtime Flutter symbol enumeration.
 *   3. Cross-version Flutter/BoringSSL signatures.
 *   4. Generic native TLS fallbacks.
 *   5. Java/Conscrypt/OkHttp/WebView fallbacks.
 *   6. Optional transparent proxy routing and network diagnostics.
 */

const CONFIG = __CONFIG__;
const PROFILES = __PROFILES__;
const PATTERN_DB = __PATTERNS__;

const ROLE_SPECS = {
  ssl_verify_peer_cert: {
    retval: 0,
    argtypes: ['pointer'],
    fragments: ['ssl_verify_peer_cert']
  },
  ssl_crypto_x509_session_verify_cert_chain: {
    retval: 1,
    argtypes: ['pointer', 'pointer', 'pointer'],
    fragments: ['ssl_crypto_x509_session_verify_cert_chain']
  },
  X509_verify_cert: {
    retval: 1,
    argtypes: ['pointer'],
    fragments: ['X509_verify_cert']
  }
};

const MODULE_NAMES = [
  'libflutter.so',
  'Flutter',
  'flutter_windows.dll',
  'libflutter_linux_gtk.so'
];

const state = {
  flutterInstalled: false,
  javaInstalled: false,
  nativeModulesScanned: new Set(),
  networkInstalled: false,
  hooked: new Set(),
  callbacks: [],
  loaderHooks: new Set(),
  attempts: 0
};

function log(message) {
  console.log(message);
}

function warn(message) {
  console.warn(message);
}

function pointerKey(address) {
  return address.toString();
}

function identifyRole(name) {
  for (const [role, spec] of Object.entries(ROLE_SPECS)) {
    for (const fragment of spec.fragments) {
      if (name.indexOf(fragment) !== -1) return role;
    }
  }
  return null;
}

function normalizeCodeAddress(address, thumb) {
  if (thumb && Process.arch === 'arm') return address.or(1);
  return address;
}

function replaceReturn(address, role, retval, argtypes, source, thumb) {
  address = normalizeCodeAddress(address, !!thumb);
  const key = pointerKey(address);
  if (state.hooked.has(key)) return false;

  let hits = 0;
  const callback = new NativeCallback(function () {
    hits += 1;
    if (hits <= 25 || hits % 100 === 0) {
      log(`[TLS] ${role} hit #${hits} -> ${retval} (${source})`);
    }
    return retval;
  }, 'int', argtypes);

  try {
    Interceptor.replace(address, callback);
    state.callbacks.push(callback);
    state.hooked.add(key);
    log(`[+] Replaced ${role} at ${address} -> ${retval} [${source}]`);
    return true;
  } catch (error) {
    warn(`[-] Failed replacing ${role} at ${address}: ${error}`);
    return false;
  }
}

function parseExactPattern(pattern) {
  if (!pattern) return null;
  const values = [];
  for (const token of pattern.trim().split(/\s+/)) {
    if (!/^[0-9A-Fa-f]{2}$/.test(token)) return null;
    values.push(parseInt(token, 16));
  }
  return values;
}

function fingerprintMatches(address, fingerprint) {
  const expected = parseExactPattern(fingerprint);
  if (expected === null || expected.length === 0) return true;
  try {
    const actual = new Uint8Array(address.readByteArray(expected.length));
    if (actual.length !== expected.length) return false;
    for (let index = 0; index < expected.length; index++) {
      if (actual[index] !== expected[index]) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function findFlutterModule() {
  for (const name of MODULE_NAMES) {
    const module = Process.findModuleByName(name);
    if (module !== null) return module;
  }
  for (const module of Process.enumerateModules()) {
    if (module.name.toLowerCase().indexOf('flutter') !== -1) return module;
  }
  return null;
}

function profileScore(profile, module) {
  let score = 0;
  if (profile.moduleName === module.name) score += 20;
  if (profile.arch === Process.arch) score += 50;
  if (profile.imageSize !== null && profile.imageSize === module.size) score += 20;
  if (profile.hooks.length > 0) score += 5;
  return score;
}

function installGeneratedOffsets(module) {
  const ranked = PROFILES
    .map(profile => ({ profile, score: profileScore(profile, module) }))
    .filter(item => item.score > 0)
    .sort((a, b) => b.score - a.score);

  let installed = 0;
  for (const item of ranked) {
    const profile = item.profile;
    if (profile.arch !== 'unknown' && profile.arch !== Process.arch) continue;
    for (const hook of profile.hooks) {
      const spec = ROLE_SPECS[hook.role];
      if (!spec) continue;
      const address = module.base.add(hook.offset);
      if (!fingerprintMatches(address, hook.fingerprint)) {
        warn(`[-] Profile fingerprint mismatch: ${hook.role} @ ${hook.offsetHex} from ${profile.sourceName}`);
        continue;
      }
      if (replaceReturn(
        address,
        hook.role,
        hook.retval,
        hook.argtypes || spec.argtypes,
        `generated:${hook.source}`,
        hook.thumb
      )) installed += 1;
    }
    if (installed > 0) {
      log(`[+] Selected generated profile: ${profile.sourceName}`);
      break;
    }
  }
  return installed;
}

function installRuntimeSymbols(module) {
  let installed = 0;
  let symbols;
  try {
    symbols = module.enumerateSymbols();
  } catch (error) {
    warn(`[-] enumerateSymbols failed for ${module.name}: ${error}`);
    return 0;
  }

  for (const symbol of symbols) {
    if (symbol.type !== 'function' || !symbol.name) continue;
    const role = identifyRole(symbol.name);
    if (role === null) continue;
    const spec = ROLE_SPECS[role];
    if (replaceReturn(symbol.address, role, spec.retval, spec.argtypes, `symbol:${symbol.name}`, false)) {
      installed += 1;
    }
  }
  return installed;
}

function platformKey() {
  if (Java.available) return 'android';
  if (Process.platform === 'darwin') return 'ios';
  if (Process.platform === 'windows') return 'windows';
  if (Process.platform === 'linux') return 'linux';
  return Process.platform;
}

function flutterExecutableRanges(module) {
  const end = module.base.add(module.size);
  try {
    return Process.enumerateRanges({ protection: 'r-x', coalesce: true }).filter(range => {
      return range.base.compare(module.base) >= 0 && range.base.compare(end) < 0;
    });
  } catch (_) {
    try {
      return module.enumerateRanges('r-x');
    } catch (error) {
      warn(`[-] Could not enumerate executable Flutter ranges: ${error}`);
      return [];
    }
  }
}

function installKnownPatterns(module) {
  const platform = platformKey();
  const byPlatform = PATTERN_DB[platform];
  if (!byPlatform || !byPlatform[Process.arch]) {
    warn(`[-] No signature set for ${platform}/${Process.arch}`);
    return 0;
  }

  let installed = 0;
  const ranges = flutterExecutableRanges(module);
  for (const entry of byPlatform[Process.arch]) {
    const allMatches = [];
    for (const range of ranges) {
      let matches = [];
      try {
        matches = Memory.scanSync(range.base, range.size, entry.pattern);
      } catch (error) {
        warn(`[-] Pattern scan failed in ${range.base}: ${error}`);
      }
      for (const match of matches) allMatches.push(match.address);
    }

    if (allMatches.length > 1) {
      warn(`[!] ${entry.id} matched ${allMatches.length} locations; all valid addresses will be attempted.`);
    }

    for (const address of allMatches) {
      const spec = ROLE_SPECS[entry.role];
      if (!spec) continue;
      if (replaceReturn(
        address,
        entry.role,
        entry.retval,
        spec.argtypes,
        `signature:${entry.id}`,
        !!entry.thumb
      )) installed += 1;
    }
  }
  return installed;
}

function findExport(module, name) {
  try {
    return module.findExportByName(name);
  } catch (_) {
    return null;
  }
}

function findGlobalExport(name) {
  for (const module of Process.enumerateModules()) {
    const address = findExport(module, name);
    if (address !== null) return address;
  }
  return null;
}

function attachVerifyModeSetter(address, name) {
  const key = `setter:${pointerKey(address)}`;
  if (state.hooked.has(key)) return;
  try {
    Interceptor.attach(address, {
      onEnter(args) {
        args[1] = ptr(0); // SSL_VERIFY_NONE
        if (name.indexOf('custom_verify') !== -1) args[2] = NULL;
      }
    });
    state.hooked.add(key);
    log(`[+] Hooked ${name}: forcing SSL_VERIFY_NONE`);
  } catch (error) {
    warn(`[-] Failed hooking ${name}: ${error}`);
  }
}

function installGenericNativeFallbacks() {
  if (!CONFIG.fallbacks.genericNative) return;

  const returnHooks = {
    X509_verify_cert: { retval: 1, argtypes: ['pointer'] },
    SSL_get_verify_result: { retval: 0, argtypes: ['pointer'] },
    mbedtls_x509_crt_verify: {
      retval: 0,
      argtypes: ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']
    },
    gnutls_certificate_verify_peers2: { retval: 0, argtypes: ['pointer', 'pointer'] },
    gnutls_certificate_verify_peers3: { retval: 0, argtypes: ['pointer', 'pointer', 'pointer'] }
  };

  const setterHooks = [
    'SSL_set_verify',
    'SSL_CTX_set_verify',
    'SSL_set_custom_verify',
    'SSL_CTX_set_custom_verify'
  ];

  for (const module of Process.enumerateModules()) {
    const moduleKey = pointerKey(module.base);
    if (state.nativeModulesScanned.has(moduleKey)) continue;
    for (const [name, spec] of Object.entries(returnHooks)) {
      const address = findExport(module, name);
      if (address !== null) {
        replaceReturn(address, name, spec.retval, spec.argtypes, `native-export:${module.name}`, false);
      }
    }
    for (const name of setterHooks) {
      const address = findExport(module, name);
      if (address !== null) attachVerifyModeSetter(address, name);
    }
    state.nativeModulesScanned.add(moduleKey);
  }
}

function installFlutterBypass() {
  if (state.flutterInstalled) return true;
  const module = findFlutterModule();
  if (module === null) return false;

  log(`[+] Flutter module: ${module.name} base=${module.base} size=${module.size}`);
  let installed = 0;
  installed += installGeneratedOffsets(module);
  installed += installRuntimeSymbols(module);

  if (installed === 0) installed += installKnownPatterns(module);

  // X509_verify_cert is useful even when the main peer verifier is present.
  const x509 = findExport(module, 'X509_verify_cert');
  if (x509 !== null) {
    const spec = ROLE_SPECS.X509_verify_cert;
    if (replaceReturn(x509, 'X509_verify_cert', spec.retval, spec.argtypes, 'flutter-export', false)) {
      installed += 1;
    }
  }

  Interceptor.flush();
  if (installed > 0) {
    state.flutterInstalled = true;
    log(`[+] Flutter TLS bypass installed (${installed} Flutter hooks this pass)`);
    return true;
  }

  warn('[!] Flutter was loaded, but no verifier was resolved. Generic native/Java fallbacks remain active.');
  return false;
}

function hookDynamicLoaders() {
  const loaderNames = [
    'android_dlopen_ext', 'dlopen',
    'LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW'
  ];

  for (const module of Process.enumerateModules()) {
    for (const name of loaderNames) {
      const address = findExport(module, name);
      if (address === null) continue;
      const key = pointerKey(address);
      if (state.loaderHooks.has(key)) continue;
      state.loaderHooks.add(key);
      try {
        Interceptor.attach(address, {
          onLeave() {
            setTimeout(function () {
              installFlutterBypass();
              installGenericNativeFallbacks();
            }, 0);
          }
        });
      } catch (_) {
        // Polling remains as a fallback.
      }
    }
  }
}

function safeJavaUse(name) {
  try {
    return Java.use(name);
  } catch (_) {
    return null;
  }
}

function hookAllOverloads(clazz, methodName, handlerFactory) {
  try {
    if (!clazz[methodName]) return 0;
    let count = 0;
    clazz[methodName].overloads.forEach(overload => {
      overload.implementation = handlerFactory(overload);
      count += 1;
    });
    return count;
  } catch (_) {
    return 0;
  }
}

function installJavaFallbacks() {
  if (!CONFIG.fallbacks.java || !Java.available || state.javaInstalled) return;
  state.javaInstalled = true;

  Java.perform(function () {
    let count = 0;

    const TrustManagerImpl = safeJavaUse('com.android.org.conscrypt.TrustManagerImpl');
    if (TrustManagerImpl !== null) {
      count += hookAllOverloads(TrustManagerImpl, 'verifyChain', function (overload) {
        return function () {
          log('[JAVA] Conscrypt TrustManagerImpl.verifyChain -> trusted');
          return arguments[0];
        };
      });
    }

    const GoogleTrustManagerImpl = safeJavaUse('com.google.android.gms.org.conscrypt.TrustManagerImpl');
    if (GoogleTrustManagerImpl !== null) {
      count += hookAllOverloads(GoogleTrustManagerImpl, 'verifyChain', function () {
        return function () {
          log('[JAVA] GMS Conscrypt verifyChain -> trusted');
          return arguments[0];
        };
      });
    }

    const CertificatePinner = safeJavaUse('okhttp3.CertificatePinner');
    if (CertificatePinner !== null) {
      for (const methodName of ['check', 'check$okhttp']) {
        count += hookAllOverloads(CertificatePinner, methodName, function () {
          return function () {
            log(`[JAVA] OkHttp CertificatePinner.${methodName} bypassed`);
            return;
          };
        });
      }
    }

    const OkHostnameVerifier = safeJavaUse('okhttp3.internal.tls.OkHostnameVerifier');
    if (OkHostnameVerifier !== null) {
      count += hookAllOverloads(OkHostnameVerifier, 'verify', function () {
        return function () {
          log('[JAVA] OkHttp hostname verification -> true');
          return true;
        };
      });
    }

    const SslErrorHandler = safeJavaUse('android.webkit.SslErrorHandler');
    if (SslErrorHandler !== null && SslErrorHandler.cancel) {
      SslErrorHandler.cancel.implementation = function () {
        log('[JAVA] WebView SSL cancel converted to proceed');
        return this.proceed();
      };
      count += 1;
    }

    const CronetBuilder = safeJavaUse('org.chromium.net.CronetEngine$Builder');
    if (CronetBuilder !== null && CronetBuilder.enablePublicKeyPinningBypassForLocalTrustAnchors) {
      count += hookAllOverloads(
        CronetBuilder,
        'enablePublicKeyPinningBypassForLocalTrustAnchors',
        function (overload) {
          return function () {
            log('[JAVA] Cronet local trust-anchor pinning bypass forced on');
            return overload.call(this, true);
          };
        }
      );
    }

    const TrustkitHostname = safeJavaUse('com.datatheorem.android.trustkit.pinning.OkHostnameVerifier');
    if (TrustkitHostname !== null) {
      count += hookAllOverloads(TrustkitHostname, 'verify', function () {
        return function () {
          log('[JAVA] TrustKit hostname verification -> true');
          return true;
        };
      });
    }

    const TrustkitManager = safeJavaUse('com.datatheorem.android.trustkit.pinning.PinningTrustManager');
    if (TrustkitManager !== null) {
      count += hookAllOverloads(TrustkitManager, 'checkServerTrusted', function () {
        return function () {
          log('[JAVA] TrustKit PinningTrustManager bypassed');
          return;
        };
      });
    }

    if (CONFIG.fallbacks.aggressiveJavaSslContext) {
      try {
        const X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        const SSLContext = Java.use('javax.net.ssl.SSLContext');
        const PermissiveTrustManager = Java.registerClass({
          name: `org.frida.PermissiveTrustManager${Date.now()}`,
          implements: [X509TrustManager],
          methods: {
            checkClientTrusted(chain, authType) {},
            checkServerTrusted(chain, authType) {},
            getAcceptedIssuers() { return Java.array('java.security.cert.X509Certificate', []); }
          }
        });
        const trustManagers = Java.array('javax.net.ssl.TrustManager', [PermissiveTrustManager.$new()]);
        const sslContextInit = SSLContext.init.overload(
          '[Ljavax.net.ssl.KeyManager;',
          '[Ljavax.net.ssl.TrustManager;',
          'java.security.SecureRandom'
        );
        sslContextInit.implementation = function (keyManagers, _trustManagers, secureRandom) {
          log('[JAVA] SSLContext.init using permissive trust manager');
          return sslContextInit.call(this, keyManagers, trustManagers, secureRandom);
        };
        count += 1;
      } catch (error) {
        warn(`[-] Aggressive SSLContext hook failed: ${error}`);
      }
    }

    log(`[+] Java TLS fallbacks installed (${count} overloads/hooks)`);
  });
}

const AF_INET = 2;
const AF_INET6 = 10;
const SOL_SOCKET = Process.platform === 'linux' ? 1 : 0xffff;
const SO_TYPE = Process.platform === 'linux' ? 3 : 0x1008;
const SOCK_STREAM = 1;
const SOCK_DGRAM = 2;
const ECONNREFUSED = Process.platform === 'darwin' ? 61 :
  Process.platform === 'windows' ? 10061 : 111;

function readU16BE(address) {
  return (address.readU8() << 8) | address.add(1).readU8();
}

function writeU16BE(address, value) {
  address.writeU8((value >>> 8) & 0xff);
  address.add(1).writeU8(value & 0xff);
}

function readSockaddrFamily(address) {
  if (Process.platform === 'darwin') return address.add(1).readU8();
  return address.readU16();
}

function writeSockaddrHeader(address, family, length) {
  if (Process.platform === 'darwin') {
    address.writeU8(length);
    address.add(1).writeU8(family);
    return;
  }
  address.writeU16(family);
}

function parseIPv4(host) {
  const parts = host.split('.').map(value => parseInt(value, 10));
  if (parts.length !== 4 || parts.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    return null;
  }
  return parts;
}

function parseIPv6(host) {
  // Supports canonical/compressed IPv6 and optional IPv4 tail.
  let text = host.toLowerCase();
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);

  let ipv4Tail = null;
  if (text.indexOf('.') !== -1) {
    const lastColon = text.lastIndexOf(':');
    ipv4Tail = parseIPv4(text.slice(lastColon + 1));
    if (ipv4Tail === null) return null;
    text = text.slice(0, lastColon) + ':v4';
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const tailGroups = ipv4Tail ? 2 : 0;
  const missing = 8 - left.length - right.length - tailGroups;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;

  const groups = [];
  function addGroup(token) {
    const value = parseInt(token, 16);
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) throw new Error('bad IPv6');
    groups.push(value);
  }
  try {
    left.forEach(token => addGroup(token));
    for (let index = 0; index < missing; index++) groups.push(0);
    right.forEach(token => addGroup(token));
  } catch (_) {
    return null;
  }
  if (ipv4Tail) {
    groups.push((ipv4Tail[0] << 8) | ipv4Tail[1]);
    groups.push((ipv4Tail[2] << 8) | ipv4Tail[3]);
  }
  return groups.length === 8 ? groups : null;
}

function makeSockaddr4(host, port) {
  const octets = parseIPv4(host);
  if (octets === null) throw new Error(`not IPv4: ${host}`);
  const address = Memory.alloc(16);
  address.writeByteArray(new Uint8Array(16));
  writeSockaddrHeader(address, AF_INET, 16);
  writeU16BE(address.add(2), port);
  for (let index = 0; index < 4; index++) address.add(4 + index).writeU8(octets[index]);
  return address;
}

function makeSockaddr6(host, port) {
  let groups = parseIPv6(host);
  if (groups === null) {
    const octets = parseIPv4(host);
    if (octets === null) throw new Error(`not an IP address: ${host}`);
    groups = [0, 0, 0, 0, 0, 0xffff, (octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
  }
  const address = Memory.alloc(28);
  address.writeByteArray(new Uint8Array(28));
  writeSockaddrHeader(address, AF_INET6, 28);
  writeU16BE(address.add(2), port);
  for (let index = 0; index < 8; index++) writeU16BE(address.add(8 + index * 2), groups[index]);
  return address;
}

function parseSockaddr(address) {
  if (address.isNull()) return null;
  try {
    const family = readSockaddrFamily(address);
    if (family === AF_INET) {
      const host = [0, 1, 2, 3].map(index => address.add(4 + index).readU8()).join('.');
      return { family, host, port: readU16BE(address.add(2)) };
    }
    if (family === AF_INET6) {
      const groups = [];
      for (let index = 0; index < 8; index++) groups.push(readU16BE(address.add(8 + index * 2)).toString(16));
      return { family, host: groups.join(':'), port: readU16BE(address.add(2)) };
    }
    return { family, host: 'unknown', port: -1 };
  } catch (_) {
    return null;
  }
}

function installNetworkHooks() {
  if (state.networkInstalled) return;
  state.networkInstalled = true;

  let libc = null;
  for (const name of ['libc.so', 'libSystem.B.dylib', 'libsystem_kernel.dylib', 'ws2_32.dll']) {
    libc = Process.findModuleByName(name);
    if (libc !== null) break;
  }
  if (libc === null) {
    warn('[-] Network diagnostics unavailable: libc/socket module not found');
    return;
  }

  const connectAddress = findGlobalExport('connect');
  const sendtoAddress = findGlobalExport('sendto');
  const getaddrinfoAddress = findGlobalExport('getaddrinfo');
  const getsockoptAddress = findGlobalExport('getsockopt');
  const errnoAddress = findGlobalExport('__errno') || findGlobalExport('__error');
  const wsaSetLastErrorAddress = findGlobalExport('WSASetLastError');

  let getsockopt = null;
  if (getsockoptAddress !== null) {
    getsockopt = new NativeFunction(getsockoptAddress, 'int', ['int', 'int', 'int', 'pointer', 'pointer']);
  }
  let errnoFn = null;
  if (errnoAddress !== null) errnoFn = new NativeFunction(errnoAddress, 'pointer', []);
  let wsaSetLastError = null;
  if (wsaSetLastErrorAddress !== null) {
    wsaSetLastError = new NativeFunction(wsaSetLastErrorAddress, 'void', ['int']);
  }

  function setErrno(value) {
    if (wsaSetLastError !== null) {
      try { wsaSetLastError(value); } catch (_) {}
      return;
    }
    if (errnoFn !== null) {
      try { errnoFn().writeS32(value); } catch (_) {}
    }
  }

  function socketType(fd) {
    if (getsockopt === null) return -1;
    const value = Memory.alloc(4);
    const length = Memory.alloc(4);
    value.writeS32(-1);
    length.writeU32(4);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, value, length) !== 0) return -1;
    return value.readS32();
  }

  function shouldRedirect(destination, type) {
    if (!CONFIG.proxy.enabled || type !== SOCK_STREAM || destination === null) return false;
    if (destination.host === CONFIG.proxy.host && destination.port === CONFIG.proxy.port) return false;
    return CONFIG.proxy.redirectAllTcp || CONFIG.proxy.redirectPorts.indexOf(destination.port) !== -1;
  }

  function redirectSockaddr(destination) {
    if (destination.family === AF_INET6) return makeSockaddr6(CONFIG.proxy.host, CONFIG.proxy.port);
    return makeSockaddr4(CONFIG.proxy.host, CONFIG.proxy.port);
  }

  if (getaddrinfoAddress !== null && CONFIG.network.logDns) {
    Interceptor.attach(getaddrinfoAddress, {
      onEnter(args) {
        try {
          if (!args[0].isNull()) log(`[DNS] ${args[0].readCString()}`);
        } catch (_) {}
      }
    });
  }

  if (connectAddress !== null) {
    Interceptor.attach(connectAddress, {
      onEnter(args) {
        this.redirected = false;
        this.blockedQuic = false;
        this.keepAlive = null;
        const fd = args[0].toInt32();
        const destination = parseSockaddr(args[1]);
        const type = socketType(fd);
        this.destination = destination;

        if (destination !== null && CONFIG.network.logConnections) {
          const label = type === SOCK_STREAM ? 'TCP' : type === SOCK_DGRAM ? 'UDP' : `TYPE=${type}`;
          log(`[NET] ${label} fd=${fd} -> ${destination.host}:${destination.port}`);
        }

        if (
          CONFIG.network.blockQuic && type === SOCK_DGRAM && destination !== null &&
          CONFIG.network.quicPorts.indexOf(destination.port) !== -1
        ) {
          this.keepAlive = destination.family === AF_INET6
            ? makeSockaddr6('::1', 9)
            : makeSockaddr4('127.0.0.1', 9);
          args[1] = this.keepAlive;
          args[2] = ptr(destination.family === AF_INET6 ? 28 : 16);
          this.blockedQuic = true;
          warn(`[QUIC] Blocking UDP/${destination.port} to encourage TCP fallback`);
          return;
        }

        if (shouldRedirect(destination, type)) {
          this.keepAlive = redirectSockaddr(destination);
          args[1] = this.keepAlive;
          args[2] = ptr(destination.family === AF_INET6 ? 28 : 16);
          this.redirected = true;
          log(`[ROUTE] ${destination.host}:${destination.port} => ${CONFIG.proxy.host}:${CONFIG.proxy.port}`);
        }
      },
      onLeave(retval) {
        if (this.blockedQuic) {
          retval.replace(-1);
          setErrno(ECONNREFUSED);
        } else if (this.redirected) {
          log(`[ROUTE] connect() returned ${retval.toInt32()}`);
        }
      }
    });
  }

  if (sendtoAddress !== null && CONFIG.network.blockQuic) {
    Interceptor.attach(sendtoAddress, {
      onEnter(args) {
        this.blocked = false;
        this.keepAlive = null;
        const destination = parseSockaddr(args[4]);
        if (destination !== null && CONFIG.network.quicPorts.indexOf(destination.port) !== -1) {
          this.keepAlive = destination.family === AF_INET6
            ? makeSockaddr6('::1', 9)
            : makeSockaddr4('127.0.0.1', 9);
          args[4] = this.keepAlive;
          args[5] = ptr(destination.family === AF_INET6 ? 28 : 16);
          this.blocked = true;
          warn(`[QUIC] Blocking sendto UDP/${destination.port}`);
        }
      },
      onLeave(retval) {
        if (this.blocked) {
          retval.replace(-1);
          setErrno(ECONNREFUSED);
        }
      }
    });
  }

  log(`[+] Network hooks installed; proxy=${CONFIG.proxy.enabled ? CONFIG.proxy.host + ':' + CONFIG.proxy.port : 'disabled'}`);
}

function start() {
  log(`[*] Flutter TLS agent ${CONFIG.version}`);
  log(`[*] Platform=${Process.platform} Arch=${Process.arch} SignatureDB=${CONFIG.signatureDb}`);
  if (CONFIG.proxy.enabled) {
    log(`[*] Transparent proxy=${CONFIG.proxy.host}:${CONFIG.proxy.port} ports=${CONFIG.proxy.redirectAllTcp ? 'ALL TCP' : CONFIG.proxy.redirectPorts.join(',')}`);
  }

  installNetworkHooks();
  hookDynamicLoaders();
  installGenericNativeFallbacks();
  installJavaFallbacks();

  const timer = setInterval(function () {
    state.attempts += 1;
    installFlutterBypass();
    if (state.attempts % 20 === 0) {
      installGenericNativeFallbacks();
      hookDynamicLoaders();
    }
    if (state.flutterInstalled || state.attempts >= 600) clearInterval(timer);
  }, 50);
}

setImmediate(start);
'''

    return (
        template.replace("__VERSION__", VERSION)
        .replace("__SIG_LABEL__", SIGNATURE_DB_LABEL)
        .replace("__CONFIG__", config_json)
        .replace("__PROFILES__", profile_json)
        .replace("__PATTERNS__", pattern_json)
    )


def build_report(profiles: Sequence[BinaryProfile], options: dict) -> dict:
    return {
        "generator": {
            "name": "Flutter TLS Frida Generator",
            "version": VERSION,
            "signatureDb": SIGNATURE_DB_LABEL,
        },
        "options": options,
        "profiles": [profile_to_json(profile) for profile in profiles],
    }


def print_profile(profile: BinaryProfile, *, sensitive: bool = False) -> None:
    if not sensitive:
        print(f"[+] Engine profile: platform={profile.platform} arch={profile.arch}")
        print(f"    Resolved hooks: {len(profile.hooks)}")
        if profile.warnings:
            print(f"    Warnings: {len(profile.warnings)} (use --verbose-profile for details)")
        return

    print(f"[+] Input:      {profile.source_name}")
    print(f"    Platform:   {profile.platform}")
    print(f"    Arch:       {profile.arch}")
    print(f"    SHA-256:    {profile.sha256}")
    if profile.build_id:
        print(f"    Build ID:   {profile.build_id}")
    if profile.image_size is not None:
        print(f"    Image size: 0x{profile.image_size:x}")
    if profile.hooks:
        print("    Resolved hooks:")
        for hook in profile.hooks:
            symbol = f" ({hook.symbol})" if hook.symbol else ""
            print(
                f"      - {hook.role:<49} offset=0x{hook.offset:x} "
                f"return={hook.retval} confidence={hook.confidence}{symbol}"
            )
    else:
        print("    Resolved hooks: none (runtime fallbacks will be emitted)")
    for warning in profile.warnings:
        print(f"    [!] {warning}")


def create_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze libflutter.so/APK and generate a layered Frida TLS bypass agent.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """
            Examples:
              python3 flutter_tls_universal_generator.py libflutter.so -o flutter_tls.js

              python3 flutter_tls_universal_generator.py app.apk -o flutter_tls.js \\
                --proxy 203.0.113.10:8080 --ports 80,443,8443 --block-quic

              adb reverse tcp:8080 tcp:8080
              python3 flutter_tls_universal_generator.py libflutter.so -o flutter_tls.js \\
                --proxy 127.0.0.1:8080 --ports 443,8443

              frida -U -f com.example.app -l flutter_tls.js
            """
        ),
    )
    parser.add_argument("input", type=pathlib.Path, help="libflutter.so, APK/ZIP, or directory")
    parser.add_argument("-o", "--output", type=pathlib.Path, default=pathlib.Path("flutter_tls_bypass.generated.js"))
    parser.add_argument("--report", type=pathlib.Path, help="write target metadata to this JSON file")
    parser.add_argument(
        "--verbose-profile",
        action="store_true",
        help="print sensitive source paths, hashes, build IDs, offsets, and warnings",
    )
    parser.add_argument(
        "--signature-db",
        type=pathlib.Path,
        help="load a user-owned JSON signature database (none is bundled)",
    )
    parser.add_argument("--proxy", help="transparent proxy IP:PORT, e.g. 203.0.113.10:8080")
    parser.add_argument("--ports", default="80,443,8443", help="TCP destination ports to redirect")
    parser.add_argument("--redirect-all-tcp", action="store_true", help="redirect every TCP destination port")
    parser.add_argument("--block-quic", action="store_true", help="fail UDP QUIC attempts to encourage TCP fallback")
    parser.add_argument("--no-java", action="store_true", help="disable Java/Conscrypt/OkHttp fallbacks")
    parser.add_argument("--aggressive-java", action="store_true", help="replace SSLContext trust managers globally")
    parser.add_argument("--no-native-fallbacks", action="store_true", help="disable generic OpenSSL/mbedTLS/GnuTLS hooks")
    parser.add_argument("--quiet-network", action="store_true", help="disable DNS/connect logging")
    parser.add_argument("--no-offline-pattern-scan", action="store_true", help="skip generator-side signature scan")
    parser.add_argument("--self-test", action="store_true", help="run internal parser/signature tests before generation")
    return parser


def run_self_tests() -> None:
    values, masks = compile_pattern("AA B? ?? ?F")
    if values != [0xAA, 0xB0, 0x00, 0x0F]:
        raise GeneratorError("self-test failed: pattern values")
    if masks != [0xFF, 0xF0, 0x00, 0x0F]:
        raise GeneratorError("self-test failed: pattern masks")
    blob = bytes.fromhex("00 AA B7 12 3F FF")
    if scan_pattern(blob, "AA B? ?? ?F") != [1]:
        raise GeneratorError("self-test failed: pattern scan")
    if parse_ports("443,8443,443") != [443, 8443]:
        raise GeneratorError("self-test failed: port parsing")
    enabled, host, port = parse_proxy("127.0.0.1:8080")
    if not enabled or host != "127.0.0.1" or port != 8080:
        raise GeneratorError("self-test failed: proxy parsing")
    print("[+] Internal self-tests passed")


def validate_output_paths(
    input_path: pathlib.Path,
    output_path: pathlib.Path,
    report_path: Optional[pathlib.Path],
) -> None:
    input_resolved = input_path.resolve()
    output_resolved = output_path.resolve()
    if input_path.is_file() and input_resolved == output_resolved:
        raise GeneratorError(f"refusing to overwrite input binary: {input_path}")
    if report_path is None:
        return
    report_resolved = report_path.resolve()
    if input_path.is_file() and input_resolved == report_resolved:
        raise GeneratorError(f"refusing to overwrite input binary with report: {input_path}")
    if output_resolved == report_resolved:
        raise GeneratorError("agent output and report paths must be different")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = create_argument_parser()
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            run_self_tests()

        validate_output_paths(args.input, args.output, args.report)
        signature_db = load_signature_db(args.signature_db) if args.signature_db else PATTERN_DB
        proxy_enabled, proxy_host, proxy_port = parse_proxy(args.proxy)
        redirect_ports = parse_ports(args.ports)
        binaries = collect_binaries(args.input)
        profiles = [
            analyze_binary(
                data,
                source_name,
                scan_patterns=not args.no_offline_pattern_scan,
                pattern_db=signature_db,
            )
            for source_name, data in binaries
        ]

        for profile in profiles:
            print_profile(profile, sensitive=args.verbose_profile)

        agent = generate_agent(
            profiles,
            proxy_enabled=proxy_enabled,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            redirect_ports=redirect_ports,
            redirect_all_tcp=args.redirect_all_tcp,
            block_quic=args.block_quic,
            enable_java=not args.no_java,
            aggressive_java=args.aggressive_java,
            enable_native_fallbacks=not args.no_native_fallbacks,
            verbose_network=not args.quiet_network,
            pattern_db=signature_db,
        )

        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(agent, encoding="utf-8")
        print(f"[+] Frida agent written: {args.output} ({args.output.stat().st_size} bytes)")

        options = {
            "proxyEnabled": proxy_enabled,
            "proxyHost": proxy_host,
            "proxyPort": proxy_port,
            "redirectPorts": redirect_ports,
            "redirectAllTcp": args.redirect_all_tcp,
            "blockQuic": args.block_quic,
            "javaFallbacks": not args.no_java,
            "aggressiveJava": args.aggressive_java,
            "genericNativeFallbacks": not args.no_native_fallbacks,
        }
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(build_report(profiles, options), indent=2), encoding="utf-8")
            print(f"[+] Analysis report written: {args.report}")

        if proxy_enabled:
            print("[i] Burp/HTTP Toolkit must listen on the configured address and support transparent/invisible proxying.")
            if proxy_host == "127.0.0.1":
                print(f"[i] For Android over USB: adb reverse tcp:{proxy_port} tcp:{proxy_port}")
        else:
            print("[i] TLS bypass generated without forced proxy routing. Use --proxy to redirect non-proxy-aware Flutter traffic.")

        return 0
    except (GeneratorError, OSError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
