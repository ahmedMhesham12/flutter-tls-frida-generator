import importlib.util
import io
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "flutter_tls_universal_generator.py"
SPEC = importlib.util.spec_from_file_location("flutter_tls_generator", MODULE_PATH)
generator = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = generator
SPEC.loader.exec_module(generator)


def build_elf64(symbol_name="ssl_verify_peer_cert", text_prefix=b"\xAA\xBB\xCC\xDD"):
    blob = bytearray(0x500)
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        blob,
        0,
        ident,
        3,
        183,
        1,
        0,
        64,
        0x300,
        0,
        64,
        56,
        1,
        64,
        6,
        5,
    )
    struct.pack_into("<IIQQQQQQ", blob, 64, 1, 5, 0x100, 0x1000, 0, 0x80, 0x80, 0x1000)

    text = bytearray(0x80)
    text[0x10 : 0x10 + len(text_prefix)] = text_prefix
    blob[0x100:0x180] = text

    strings = b"\0" + symbol_name.encode() + b"\0"
    blob[0x1C0 : 0x1C0 + len(strings)] = strings
    struct.pack_into("<IBBHQQ", blob, 0x180 + 24, 1, 2, 0, 1, 0x1010, 16)

    note = struct.pack("<III", 4, 4, 3) + b"GNU\0" + bytes.fromhex("01020304")
    blob[0x200 : 0x200 + len(note)] = note

    section_names = b"\0.text\0.symtab\0.strtab\0.note.gnu.build-id\0.shstrtab\0"
    blob[0x240 : 0x240 + len(section_names)] = section_names
    name_offsets = {
        ".text": section_names.index(b".text"),
        ".symtab": section_names.index(b".symtab"),
        ".strtab": section_names.index(b".strtab"),
        ".note.gnu.build-id": section_names.index(b".note.gnu.build-id"),
        ".shstrtab": section_names.index(b".shstrtab"),
    }

    def section(index, name, kind, flags, address, offset, size, link=0, info=0, align=1, entsize=0):
        struct.pack_into(
            "<IIQQQQIIQQ",
            blob,
            0x300 + index * 64,
            name_offsets.get(name, 0),
            kind,
            flags,
            address,
            offset,
            size,
            link,
            info,
            align,
            entsize,
        )

    section(1, ".text", 1, 6, 0x1000, 0x100, 0x80, align=16)
    section(2, ".symtab", 2, 0, 0, 0x180, 48, link=3, info=1, align=8, entsize=24)
    section(3, ".strtab", 3, 0, 0, 0x1C0, len(strings))
    section(4, ".note.gnu.build-id", 7, 0, 0, 0x200, len(note), align=4)
    section(5, ".shstrtab", 3, 0, 0, 0x240, len(section_names))
    return bytes(blob)


class ParserTests(unittest.TestCase):
    def test_pattern_compilation_supports_nibble_wildcards(self):
        values, masks = generator.compile_pattern("AA B? ?? ?F")
        self.assertEqual(values, [0xAA, 0xB0, 0x00, 0x0F])
        self.assertEqual(masks, [0xFF, 0xF0, 0x00, 0x0F])

    def test_pattern_scan_returns_all_matches(self):
        blob = bytes.fromhex("AA B7 12 3F 00 AA BF FF 0F")
        self.assertEqual(generator.scan_pattern(blob, "AA B? ?? ?F"), [0, 5])

    def test_invalid_pattern_is_rejected(self):
        with self.assertRaises(generator.GeneratorError):
            generator.compile_pattern("GG")

    def test_proxy_accepts_ipv4(self):
        self.assertEqual(generator.parse_proxy("127.0.0.1:8080"), (True, "127.0.0.1", 8080))

    def test_proxy_rejects_ipv6_listener(self):
        with self.assertRaisesRegex(generator.GeneratorError, "IPv4"):
            generator.parse_proxy("[::1]:8080")

    def test_proxy_rejects_non_numeric_port_with_domain_error(self):
        with self.assertRaisesRegex(generator.GeneratorError, "proxy port"):
            generator.parse_proxy("127.0.0.1:nope")

    def test_ports_reject_non_numeric_value_with_domain_error(self):
        with self.assertRaisesRegex(generator.GeneratorError, "redirect port"):
            generator.parse_ports("443,nope")

    def test_ports_are_deduplicated(self):
        self.assertEqual(generator.parse_ports("443,8443,443"), [443, 8443])

    def test_elf64_symbols_build_id_and_load_bias(self):
        profile = generator.analyze_binary(build_elf64(), "libflutter.so")
        self.assertEqual(profile.arch, "arm64")
        self.assertEqual(profile.build_id, "01020304")
        self.assertEqual(profile.image_size, 0x80)
        self.assertEqual(len(profile.hooks), 1)
        self.assertEqual(profile.hooks[0].offset, 0x10)
        self.assertTrue(profile.hooks[0].fingerprint.startswith("AA BB CC DD"))

    def test_stripped_elf_uses_user_signature_database(self):
        database = {
            "android": {
                "arm64": [
                    {
                        "id": "synthetic",
                        "role": "ssl_verify_peer_cert",
                        "retval": 0,
                        "pattern": "AA BB CC DD",
                    }
                ]
            }
        }
        profile = generator.analyze_binary(
            build_elf64(symbol_name="ignored_symbol"),
            "libflutter.so",
            pattern_db=database,
        )
        self.assertEqual(profile.hooks[0].source, "known signature synthetic")
        self.assertEqual(profile.hooks[0].offset, 0x10)


class InputSafetyTests(unittest.TestCase):
    def test_raw_binary_size_limit_is_enforced_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "libflutter.so"
            path.write_bytes(b"12345")
            with mock.patch.object(generator, "MAX_BINARY_BYTES", 4):
                with self.assertRaisesRegex(generator.GeneratorError, "size limit"):
                    generator.collect_binaries(path)

    def test_archive_member_size_limit_is_enforced_before_decompression(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = pathlib.Path(tmp) / "app.apk"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("lib/arm64-v8a/libflutter.so", b"12345")
            with mock.patch.object(generator, "MAX_BINARY_BYTES", 4):
                with self.assertRaisesRegex(generator.GeneratorError, "size limit"):
                    generator.collect_binaries(archive_path)

    def test_directory_scan_does_not_follow_binary_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            outside = root / "outside.bin"
            outside.write_bytes(b"not-an-engine")
            app = root / "app"
            app.mkdir()
            (app / "libflutter.so").symlink_to(outside)
            with self.assertRaisesRegex(generator.GeneratorError, "no Flutter engine"):
                generator.collect_binaries(app)

    def test_archive_collects_each_flutter_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = pathlib.Path(tmp) / "app.apk"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("lib/arm64-v8a/libflutter.so", b"arm64")
                archive.writestr("lib/x86_64/libflutter.so", b"x64")
                archive.writestr("assets/ignored.txt", b"ignored")
            binaries = generator.collect_binaries(archive_path)
            self.assertEqual([data for _, data in binaries], [b"arm64", b"x64"])

    def test_archive_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archive_path = root / "app.apk"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("lib/arm64-v8a/libflutter.so", b"arm64")
            linked_archive = root / "linked.apk"
            linked_archive.symlink_to(archive_path)
            with self.assertRaisesRegex(generator.GeneratorError, "symbolic-link"):
                generator.collect_binaries(linked_archive)


class GenerationTests(unittest.TestCase):
    def test_raw_profile_and_report_are_serializable(self):
        profile = generator.analyze_binary(b"not-elf", "Flutter")
        report = generator.build_report([profile], {"proxyEnabled": False})
        self.assertEqual(profile.platform, "ios")
        json.dumps(report)

    def test_generated_agent_contains_darwin_sockaddr_handling(self):
        profile = generator.analyze_binary(b"not-elf", "Flutter")
        agent = generator.generate_agent(
            [profile],
            proxy_enabled=False,
            proxy_host="127.0.0.1",
            proxy_port=8080,
            redirect_ports=[443],
            redirect_all_tcp=False,
            block_quic=False,
            enable_java=True,
            aggressive_java=False,
            enable_native_fallbacks=True,
            verbose_network=True,
        )
        self.assertIn("function readSockaddrFamily", agent)
        self.assertIn("Process.platform === 'darwin'", agent)
        self.assertIn("nativeModulesScanned: new Set()", agent)
        self.assertNotIn("nativeFallbacksInstalled", agent)
        self.assertNotIn(profile.sha256, agent)
        self.assertNotIn('"buildId"', agent)

    def test_cli_generates_agent_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            binary = root / "Flutter"
            output = root / "agent.generated.js"
            binary.write_bytes(b"not-elf")
            result = subprocess.run(
                [sys.executable, str(MODULE_PATH), str(binary), "-o", str(output), "--self-test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(output.is_file())
            self.assertFalse(output.with_suffix(".js.report.json").exists())

    def test_cli_writes_report_only_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            binary = root / "Flutter"
            output = root / "agent.generated.js"
            report = root / "analysis.json"
            binary.write_bytes(b"not-elf")
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    str(binary),
                    "-o",
                    str(output),
                    "--report",
                    str(report),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(report.is_file())

    def test_cli_refuses_to_overwrite_input_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = pathlib.Path(tmp) / "Flutter"
            original = b"not-elf"
            binary.write_bytes(original)
            result = subprocess.run(
                [sys.executable, str(MODULE_PATH), str(binary), "-o", str(binary)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(binary.read_bytes(), original)
            self.assertIn("overwrite input", result.stderr)

    def test_custom_signature_database_is_validated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "signatures.json"
            path.write_text(
                json.dumps(
                    {
                        "android": {
                            "arm64": [
                                {
                                    "id": "owned-pattern",
                                    "role": "ssl_verify_peer_cert",
                                    "retval": 0,
                                    "pattern": "AA BB ?? CC",
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            database = generator.load_signature_db(path)
            self.assertEqual(database["android"]["arm64"][0]["id"], "owned-pattern")

    def test_custom_signature_database_rejects_unknown_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "signatures.json"
            path.write_text(
                json.dumps(
                    {
                        "android": {
                            "arm64": [
                                {
                                    "id": "bad-pattern",
                                    "role": "unknown_role",
                                    "retval": 0,
                                    "pattern": "AA BB CC",
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(generator.GeneratorError, "unknown role"):
                generator.load_signature_db(path)

    def test_main_direct_flow_covers_full_option_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            binary = root / "Flutter"
            output = root / "agent.generated.js"
            report = root / "analysis.json"
            signatures = root / "signatures.json"
            binary.write_bytes(b"not-elf")
            signatures.write_text("{}", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                result = generator.main(
                    [
                        str(binary),
                        "-o",
                        str(output),
                        "--report",
                        str(report),
                        "--signature-db",
                        str(signatures),
                        "--proxy",
                        "127.0.0.1:8080",
                        "--ports",
                        "443,8443",
                        "--redirect-all-tcp",
                        "--block-quic",
                        "--aggressive-java",
                        "--no-java",
                        "--no-native-fallbacks",
                        "--quiet-network",
                        "--no-offline-pattern-scan",
                        "--self-test",
                    ]
                )
            self.assertEqual(result, 0)
            self.assertTrue(output.is_file())
            self.assertTrue(report.is_file())
            self.assertIn("Internal self-tests passed", stdout.getvalue())
            self.assertIn("adb reverse tcp:8080", stdout.getvalue())
            self.assertNotIn(str(binary), stdout.getvalue())
            self.assertNotIn(generator.analyze_binary(b"not-elf", "Flutter").sha256, stdout.getvalue())

    def test_verbose_profile_output_is_explicit(self):
        profile = generator.analyze_binary(b"not-elf", "/private/client/Flutter")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            generator.print_profile(profile, sensitive=True)
        self.assertIn("/private/client/Flutter", stdout.getvalue())
        self.assertIn(profile.sha256, stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
