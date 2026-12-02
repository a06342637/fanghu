import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
import re
import subprocess
from unittest import mock

if os.name != "posix":
    sys.modules["fcntl"] = types.SimpleNamespace()
spec = importlib.util.spec_from_file_location("fanghu", Path(__file__).resolve().parents[1] / "src/fanghu.py")
fh = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fh
spec.loader.exec_module(fh)


class SecurityTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "Linux root entry test")
    def test_one_line_download_discards_partial_content(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        command = re.search(r"```sh\n(.*?)\n```", readme, re.S).group(1)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            def downloader(name, content, result):
                path = base / name
                path.write_text("#!/bin/sh\nprintf '%s' '" + content + "'\nexit " + str(result) + "\n")
                os.chmod(str(path), 0o700)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""))
            env.pop("FANGHU_SOURCE_DIR", None)
            downloader("curl", 'echo PARTIAL_SHOULD_NEVER_RUN;', 1)
            downloader("wget", 'echo FULL_DOWNLOAD_OK', 0)
            result = subprocess.run(["sh", "-c", command], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "FULL_DOWNLOAD_OK")
            downloader("wget", 'echo SECOND_PARTIAL_SHOULD_NEVER_RUN;', 1)
            result = subprocess.run(["sh", "-c", command], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("PARTIAL_SHOULD_NEVER_RUN", result.stdout)
            self.assertIn("下载失败", result.stderr)

    def test_ip_and_cidr_validation(self):
        for bad in ("1.2.3.4;touch /tmp/pwn", "$(id)", "--help", "::1%eth0", "1.2.3.999", "", "1.2.3.4\n"):
            with self.subTest(bad=bad), self.assertRaises(fh.Error):
                fh.address(bad)
        self.assertEqual(str(fh.address("::ffff:198.51.100.1")), "198.51.100.1")
        self.assertEqual(str(fh.address("198.51.100.7/24", True)), "198.51.100.0/24")

    def test_marker_removal_preserves_later_changes(self):
        text = fh.SSH_BLOCK + "Port 2222\n# administrator addition\n"
        self.assertEqual(fh.remove_ssh_block(text), "Port 2222\n# administrator addition\n")
        for bad in ("", fh.SSH_BLOCK * 2, fh.SSH_BLOCK.replace("Include", "# Include")):
            with self.assertRaises(fh.Error):
                fh.remove_ssh_block(bad)

    def test_nft_foreign_table_is_never_accepted(self):
        response = types.SimpleNamespace(returncode=0, stdout='{"nftables":[{"chain":{"name":"someone_else"}}]}', stderr="")
        with mock.patch.object(fh, "run", return_value=response), mock.patch.object(fh, "executable", return_value="nft"):
            with self.assertRaises(fh.Error):
                fh.nft_description()

    def test_subprocess_uses_argv_and_no_shell(self):
        with mock.patch.object(fh.subprocess, "run", return_value=types.SimpleNamespace(returncode=0)) as called:
            fh.run(["printf", "$(id)"])
            self.assertEqual(called.call_args[0][0], ["printf", "$(id)"])
            self.assertNotIn("shell", called.call_args[1])

    def test_parser_errors_are_chinese(self):
        with self.assertRaisesRegex(fh.Error, "命令参数错误"):
            fh.parser().parse_args(["unknown"])

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "Linux root filesystem test")
    def test_symlink_and_writable_directories_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="fanghu-security-", dir="/run") as directory:
            base = Path(directory)
            target = base / "target"
            target.write_text("original")
            link = base / "link"
            link.symlink_to(target)
            with self.assertRaises(fh.Error):
                fh.atomic_write(link, "bad")
            self.assertEqual(target.read_text(), "original")
            os.chmod(directory, 0o777)
            with self.assertRaises(fh.Error):
                fh.atomic_write(base / "new", "bad")


if __name__ == "__main__":
    unittest.main()
