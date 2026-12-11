#Run:
# python -m unittest test_security -v
import hashlib
import logging
import os
import tempfile
import unittest
from pathlib import Path

import security
from security import (
    ALLOWED_COMMANDS, PathSecurityError, ReceiveLimiter, SecurityError,
    TransferLimitExceeded, calculate_hash, get_upload_paths, normalize_command,
    resolve_safe_path, validate_file_size, validate_filename,
    validate_hash_format, validate_message, validate_run_command,
    validate_upload, validate_username, verify_file_integrity,
)

MB = 1024 * 1024
LIMIT_50MB = 50 * MB
GOOD_HASH = "a" * 64
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name).resolve()

    def make_file(self, name, data=b""):
        path = self.dir / name
        path.write_bytes(data)
        return path


# usernames
class TestUsername(unittest.TestCase):
    def test_valid(self):
        for name in ["Mazen", "zema222", "user_123", "abc", "a" * 20, "___", "123"]:
            with self.subTest(name=name):
                self.assertIsNone(validate_username(name))

    def test_invalid(self):
        bad = ["ab", "a", "", "   ", "a" * 21, "user@123", "user name", "user-name",
               "us|er", "a,b,c", "user\n", "\nuser", "user\x00", "مازن", "user\u0663\u0663",
               "usér", "<script>", "../x"]
        for name in bad:
            with self.subTest(name=name):
                self.assertIsInstance(validate_username(name), str)

    def test_wrong_types(self):
        for value in [None, 123, 1.5, True, b"abc", ["abc"], {"a": 1}, object()]:
            with self.subTest(value=value):
                self.assertEqual(validate_username(value), "Username must be a string")

    def test_boundaries(self):
        self.assertIsNotNone(validate_username("a" * 2))
        self.assertIsNone(validate_username("a" * 3))
        self.assertIsNone(validate_username("a" * 20))
        self.assertIsNotNone(validate_username("a" * 21))


#messages
class TestMessage(unittest.TestCase):
    def test_valid(self):
        for text in ["hello", "hi | there", "مرحبا", "a" * security.MAX_MESSAGE_LENGTH]:
            with self.subTest(text=text[:20]):
                self.assertIsNone(validate_message(text))

    def test_invalid(self):
        for text in ["", "   ", "a" * (security.MAX_MESSAGE_LENGTH + 1),
                     "bad\x00text", "line\nbreak", "tab\there", "\x7f", None, 5, b"x"]:
            with self.subTest(text=repr(text)[:20]):
                self.assertIsInstance(validate_message(text), str)


#commands
class TestRunCommand(unittest.TestCase):
    def test_allow_list_contents(self):
        self.assertEqual(ALLOWED_COMMANDS,
                         {"TIME", "HOSTNAME", "SERVER_INFO", "LIST_FILES"})

    def test_allowed(self):
        for cmd in ["TIME", "HOSTNAME", "SERVER_INFO", "LIST_FILES", "time",
                    " Time ", "server_info"]:
            with self.subTest(cmd=cmd):
                self.assertIsNone(validate_run_command(cmd))

    def test_rejected(self):
        bad = ["", "   ", "DELETE", "rm -rf /", "ls", "cmd.exe", "TIME;ls", "TIME && ls",
               "TIME now", "TIME|HOSTNAME", "$(whoami)", "`id`", "TIM", "TIMES",
               "TIME\x00", "TIME\nHOSTNAME", "SHUTDOWN", "os.system('ls')", "../TIME"]
        for cmd in bad:
            with self.subTest(cmd=cmd):
                self.assertIsInstance(validate_run_command(cmd), str)

    def test_wrong_types(self):
        for value in [None, 1, ["TIME"], b"TIME"]:
            with self.subTest(value=value):
                self.assertIsInstance(validate_run_command(value), str)

    def test_normalize(self):
        self.assertEqual(normalize_command("  time "), "TIME")
        self.assertEqual(normalize_command(None), "")


#filenames
class TestFilename(unittest.TestCase):
    def test_valid(self):
        for name in ["report.txt", "My File.pdf", "photo-1.JPG", "data_2026.csv",
                     "notes (1).md", "a.zip", "sample_upload.txt", "x" * 96 + ".txt"]:
            with self.subTest(name=name):
                self.assertIsNone(validate_filename(name))

    def test_path_traversal(self):
        attacks = ["../secret.txt", "..\\secret.txt", "../../etc/passwd",
                   "a/../../b.txt", "/etc/passwd", "\\windows\\system32\\x.txt",
                   "C:\\Windows\\x.txt", "C:/x.txt", "..", ".", "....//x.txt",
                   "..%2fx.txt", "%2e%2e/x.txt", "sub/file.txt", "sub\\file.txt",
                   "~/x.txt", "file.txt/..", "a..b.txt", "\\\\server\\share\\x.txt"]
        for name in attacks:
            with self.subTest(name=name):
                self.assertIsInstance(validate_filename(name), str)

    def test_dangerous_characters(self):
        for name in ["a.txt\x00.exe", "a.txt\n", "a\r.txt", "a|b.txt", "a,b.txt",
                     "a;b.txt", "a<b>.txt", "a:b.txt", "a*.txt", "a?.txt", 'a"b.txt',
                     "$(id).txt", "`id`.txt", "تقرير.txt", "café.txt"]:
            with self.subTest(name=name):
                self.assertIsInstance(validate_filename(name), str)

    def test_extensions(self):
        for name in ["a.TXT", "a.Pdf", "a.PNG"]:
            self.assertIsNone(validate_filename(name))
        for name in ["a.exe", "a.bat", "a.sh", "a.py", "a.dll", "a.php", "a.js",
                     "a.txt.exe", "a", "a.", ".txt", "a.part", "a.txt.part", "a.html"]:
            with self.subTest(name=name):
                self.assertIsInstance(validate_filename(name), str)

    def test_windows_reserved_and_spacing(self):
        for name in ["CON.txt", "nul.txt", "COM1.txt", "lpt9.txt", "aux.tar.txt",
                     " a.txt", "a.txt ", "a.txt.", "   ", ""]:
            with self.subTest(name=name):
                self.assertIsInstance(validate_filename(name), str)

    def test_length(self):
        self.assertIsNone(validate_filename("a" * (security.MAX_FILENAME_LENGTH - 4) + ".txt"))
        self.assertIsInstance(
            validate_filename("a" * (security.MAX_FILENAME_LENGTH - 3) + ".txt"), str)

    def test_wrong_types(self):
        for value in [None, 5, b"a.txt", ["a.txt"], Path("a.txt"), True]:
            with self.subTest(value=value):
                self.assertEqual(validate_filename(value), "Filename must be a string")

    def test_error_message_does_not_echo_input(self):
        self.assertNotIn("secret", validate_filename("../secret.txt"))


#sizes
class TestFileSize(unittest.TestCase):
    def test_valid(self):
        for size in [1, 1024, LIMIT_50MB - 1, LIMIT_50MB]:
            with self.subTest(size=size):
                self.assertIsNone(validate_file_size(size, max_size=LIMIT_50MB))

    def test_default_limit_matches_module_constant(self):
        self.assertIsNone(validate_file_size(security.MAX_FILE_SIZE))
        self.assertIsInstance(validate_file_size(security.MAX_FILE_SIZE + 1), str)

    def test_above_50mb(self):
        self.assertIsInstance(validate_file_size(LIMIT_50MB + 1, max_size=LIMIT_50MB), str)
        self.assertIsInstance(validate_file_size(10 ** 12, max_size=LIMIT_50MB), str)

    def test_invalid_values(self):
        for size in [0, -1, -LIMIT_50MB, "100", "1e3", 1.5, None, True, False, [1], b"1"]:
            with self.subTest(size=size):
                self.assertIsInstance(validate_file_size(size, max_size=LIMIT_50MB), str)


class TestHashFormat(unittest.TestCase):
    def test_valid(self):
        for h in [GOOD_HASH, ABC_SHA256, ABC_SHA256.upper(), f"  {ABC_SHA256}  "]:
            self.assertIsNone(validate_hash_format(h))

    def test_invalid(self):
        for h in ["", "abc", "a" * 63, "a" * 65, "g" * 64, ABC_SHA256 + "\n" + "a",
                  None, 123, b"a" * 64]:
            with self.subTest(h=repr(h)[:20]):
                self.assertIsInstance(validate_hash_format(h), str)


class TestValidateUpload(unittest.TestCase):
    def test_valid(self):
        self.assertIsNone(validate_upload("a.txt", 100, GOOD_HASH, max_size=LIMIT_50MB))

    def test_each_field_checked(self):
        self.assertIsInstance(validate_upload("../a.txt", 100, GOOD_HASH), str)
        self.assertIsInstance(validate_upload("a.exe", 100, GOOD_HASH), str)
        self.assertIsInstance(validate_upload("a.txt", LIMIT_50MB + 1, GOOD_HASH,
                                              max_size=LIMIT_50MB), str)
        self.assertIsInstance(validate_upload("a.txt", 0, GOOD_HASH), str)
        self.assertIsInstance(validate_upload("a.txt", 100, "xyz"), str)
        self.assertIsInstance(validate_upload(None, None, None), str)


#safe file paths
class TestSafePaths(TempDirTestCase):
    def test_resolve_inside_base(self):
        path = resolve_safe_path("hello.txt", self.dir)
        self.assertEqual(path, self.dir / "hello.txt")
        self.assertEqual(path.parent, self.dir)

    def test_traversal_raises(self):
        for name in ["../x.txt", "..\\x.txt", "/etc/passwd", "C:\\x.txt",
                     "sub/x.txt", "a/../../x.txt", "..", ""]:
            with self.subTest(name=name):
                with self.assertRaises(SecurityError):
                    resolve_safe_path(name, self.dir)

    def test_nothing_created_outside_base(self):
        outside = self.dir.parent / "evil_should_not_exist.txt"
        with self.assertRaises(SecurityError):
            resolve_safe_path("../evil_should_not_exist.txt", self.dir)
        self.assertFalse(outside.exists())

    def test_symlink_escape_is_blocked(self):
        target = self.dir.parent / "outside_target.txt"
        target.write_text("secret")
        self.addCleanup(lambda: target.unlink(missing_ok=True))
        link = self.dir / "link.txt"
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")
        with self.assertRaises(PathSecurityError):
            resolve_safe_path("link.txt", self.dir)
        with self.assertRaises(PathSecurityError):
            get_upload_paths("link.txt", self.dir)

    def test_upload_paths(self):
        final, temp = get_upload_paths("a.txt", self.dir)
        self.assertEqual(final, self.dir / "a.txt")
        self.assertEqual(temp.parent, self.dir)
        self.assertTrue(temp.name.startswith("a.txt."))
        self.assertTrue(temp.name.endswith(".part"))

    def test_temp_paths_are_unique(self):
        temps = {get_upload_paths("a.txt", self.dir)[1] for _ in range(20)}
        self.assertEqual(len(temps), 20)

    def test_overwrite_policy(self):
        self.make_file("exists.txt", b"old")
        final, _ = get_upload_paths("exists.txt", self.dir, overwrite=True)
        self.assertEqual(final.name, "exists.txt")
        with self.assertRaises(FileExistsError):
            get_upload_paths("exists.txt", self.dir, overwrite=False)

    def test_directory_target_rejected(self):
        (self.dir / "folder.txt").mkdir()
        with self.assertRaises(PathSecurityError):
            get_upload_paths("folder.txt", self.dir)

    def test_bad_extension_rejected(self):
        with self.assertRaises(SecurityError):
            get_upload_paths("evil.exe", self.dir)


#receive limiter
class TestReceiveLimiter(unittest.TestCase):
    def test_exact_transfer(self):
        limiter = ReceiveLimiter(10)
        limiter.add(4)
        limiter.add(6)
        self.assertTrue(limiter.complete)
        limiter.finish()

    def test_too_many_bytes(self):
        limiter = ReceiveLimiter(10)
        limiter.add(10)
        with self.assertRaises(TransferLimitExceeded):
            limiter.add(1)

    def test_incomplete(self):
        limiter = ReceiveLimiter(10)
        limiter.add(3)
        with self.assertRaises(SecurityError):
            limiter.finish()

    def test_declared_size_validated(self):
        for size in [0, -5, "10", None, LIMIT_50MB + 1]:
            with self.subTest(size=size):
                with self.assertRaises(SecurityError):
                    ReceiveLimiter(size, max_size=LIMIT_50MB)

    def test_declared_size_above_limit_rejected_up_front(self):
        with self.assertRaises(SecurityError):
            ReceiveLimiter(100, max_size=50)

    def test_limit_is_enforced_on_actual_bytes(self):
        limiter = ReceiveLimiter(50, max_size=50)
        limiter.add(50)
        with self.assertRaises(TransferLimitExceeded):
            limiter.add(1)

    def test_size_error_message_is_readable(self):
        self.assertIn("50 MB", validate_file_size(LIMIT_50MB + 1, max_size=LIMIT_50MB))
        self.assertIn("50 bytes", validate_file_size(51, max_size=50))


#SHA-256
class TestCalculateHash(TempDirTestCase):
    def test_known_vectors(self):
        self.assertEqual(calculate_hash(self.make_file("abc.txt", b"abc")), ABC_SHA256)
        self.assertEqual(calculate_hash(self.make_file("empty.txt", b"")), EMPTY_SHA256)

    def test_matches_hashlib_for_multi_chunk_file(self):
        data = os.urandom(300_000) + b"tail"
        path = self.make_file("big.zip", data)
        expected = hashlib.sha256(data).hexdigest()
        self.assertEqual(calculate_hash(path), expected)
        self.assertEqual(calculate_hash(path, chunk_size=7), expected)
        self.assertEqual(calculate_hash(str(path), chunk_size=len(data) * 2), expected)

    def test_lowercase_hex_64(self):
        digest = calculate_hash(self.make_file("a.txt", b"x"))
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_errors(self):
        with self.assertRaises(FileNotFoundError):
            calculate_hash(self.dir / "missing.txt")
        with self.assertRaises(OSError):
            calculate_hash(self.dir) 
        for bad in [None, 5, b"x.txt"]:
            with self.assertRaises(TypeError):
                calculate_hash(bad)
        path = self.make_file("a.txt", b"x")
        for chunk in [0, -1, "4", True]:
            with self.assertRaises(ValueError):
                calculate_hash(path, chunk_size=chunk)


class TestVerifyIntegrity(TempDirTestCase):
    def test_success(self):
        path = self.make_file("abc.txt", b"abc")
        result = verify_file_integrity(path, ABC_SHA256)
        self.assertTrue(result.ok)
        self.assertTrue(result)
        self.assertEqual(result.actual_hash, ABC_SHA256)
        self.assertIsNone(result.error)

    def test_case_and_whitespace_insensitive(self):
        path = self.make_file("abc.txt", b"abc")
        self.assertTrue(verify_file_integrity(path, ABC_SHA256.upper()))
        self.assertTrue(verify_file_integrity(path, f" {ABC_SHA256}\n"))

    def test_mismatch(self):
        path = self.make_file("abc.txt", b"abc")
        result = verify_file_integrity(path, GOOD_HASH)
        self.assertFalse(result.ok)
        self.assertFalse(result)
        self.assertEqual(result.actual_hash, ABC_SHA256)
        self.assertIn("mismatch", result.error)

    def test_tampered_file(self):
        path = self.make_file("doc.txt", b"original")
        declared = hashlib.sha256(b"original").hexdigest()
        self.assertTrue(verify_file_integrity(path, declared))
        path.write_bytes(b"original!")
        self.assertFalse(verify_file_integrity(path, declared))

    def test_size_check(self):
        path = self.make_file("abc.txt", b"abc")
        self.assertTrue(verify_file_integrity(path, ABC_SHA256, expected_size=3))
        result = verify_file_integrity(path, ABC_SHA256, expected_size=4)
        self.assertFalse(result)
        self.assertIn("size", result.error)

    def test_never_raises_for_bad_inputs(self):
        path = self.make_file("abc.txt", b"abc")
        cases = [
            (self.dir / "missing.txt", ABC_SHA256),
            (self.dir, ABC_SHA256),
            (path, "not-a-hash"),
            (path, ""),
            (path, None),
            (path, 12345),
            (None, ABC_SHA256),
            (12345, ABC_SHA256),
        ]
        for file_path, expected in cases:
            with self.subTest(file=file_path, expected=expected):
                result = verify_file_integrity(file_path, expected)
                self.assertFalse(result.ok)
                self.assertIsInstance(result.error, str)


#logging
class TestSecurityLogging(TempDirTestCase):
    def test_rejections_are_logged(self):
        with self.assertLogs("security", level="WARNING") as logs:
            validate_username("a@b")
            validate_filename("../x.txt")
            validate_file_size(LIMIT_50MB + 1, max_size=LIMIT_50MB)
            validate_run_command("rm -rf /")
        text = "\n".join(logs.output)
        for kind in ["USERNAME", "PATH", "SIZE", "COMMAND"]:
            self.assertIn(kind, text)

    def test_valid_input_is_not_logged_as_rejection(self):
        with self.assertNoLogs("security", level="WARNING"):
            validate_username("Mazen")
            validate_filename("a.txt")
            validate_run_command("TIME")

    def test_failed_integrity_is_logged(self):
        path = self.make_file("abc.txt", b"abc")
        with self.assertLogs("security", level="ERROR") as logs:
            verify_file_integrity(path, GOOD_HASH)
        self.assertIn("INTEGRITY FAILED", logs.output[0])

    def test_log_injection_is_neutralised(self):
        with self.assertLogs("security", level="WARNING") as logs:
            validate_username("evil\n2026-01-01 [INFO] fake entry")
        self.assertEqual(len(logs.output[0].splitlines()), 1)

    def test_setup_writes_security_log_file(self):
        log_path = self.dir / "security.log"
        logger = security.setup_security_logging(log_path, level=logging.INFO)
        handlers = [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
        try:
            self.assertEqual(len(handlers), 1)
            security.setup_security_logging(log_path)          
            self.assertEqual(
                len([h for h in logger.handlers if isinstance(h, logging.FileHandler)]), 1)
            validate_filename("../x.txt")
            for handler in handlers:
                handler.flush()
            self.assertIn("REJECTED [PATH]", log_path.read_text(encoding="utf-8"))
        finally:
            for handler in handlers:
                logger.removeHandler(handler)
                handler.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)