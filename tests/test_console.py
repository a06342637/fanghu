import contextlib
import importlib.util
import io
from pathlib import Path
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("control_test", Path(__file__).resolve().parents[1] / "src/console.py")
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)


class ControlTests(unittest.TestCase):
    def test_upgrade_check_does_not_execute_installer_or_downgrade(self):
        core = types.SimpleNamespace(read_manifest=lambda: {"version": "1.9.0"})
        with mock.patch.object(ui, "fetch_installer", return_value=("1.10.0", b"unused")), mock.patch.object(ui.subprocess, "run") as execute, contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(ui.upgrade(core, True))
            execute.assert_not_called()
        with mock.patch.object(ui, "fetch_installer", return_value=("1.2.0", b"unused")), mock.patch.object(ui.subprocess, "run") as execute, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(ui.upgrade(core, True))
            execute.assert_not_called()

    def test_multiple_firewalld_zones_require_explicit_target(self):
        class Error(Exception):
            pass
        core = types.SimpleNamespace(Error=Error, read_manifest=lambda: {})
        with mock.patch.object(ui, "manager", return_value="firewalld"), mock.patch.object(ui, "active_zones", return_value=["public", "internal"]), self.assertRaises(Error):
            ui.open_ports(core, "443")

    def test_ports_validate_before_any_firewall_change(self):
        self.assertEqual(ui.parse_ports("80,443,080,8000-8010"), ["80", "443", "8000-8010"])
        for value in ("22;id", "$(id)", "0", "65536", "100-1", "--help", "80/udp", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ui.parse_ports(value)

    def test_console_exit_does_not_stop_daemon(self):
        core = types.SimpleNamespace(read_manifest=lambda: {"version": "1.1.0"}, uninstall=mock.Mock())
        with mock.patch("builtins.input", return_value="0"), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(ui.console(core), 0)
        core.uninstall.assert_not_called()
        self.assertIn("后台防护继续运行", output.getvalue())

    def test_console_uninstall_requires_explicit_choice(self):
        core = types.SimpleNamespace(read_manifest=lambda: {"version": "1.1.0"}, uninstall=mock.Mock())
        with mock.patch("builtins.input", side_effect=["99", "卸载"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ui.console(core), 0)
        core.uninstall.assert_called_once_with()

    def test_terminal_control_characters_are_removed(self):
        self.assertNotIn("\x1b", ui.safe_text("\x1b[31mtest\nmessage"))
        self.assertNotIn("\n", ui.safe_text("test\nmessage"))

    def test_no_new_firewall_is_enabled_to_open_ports(self):
        class Error(Exception):
            pass
        core = types.SimpleNamespace(Error=Error, read_manifest=lambda: {})
        with mock.patch.object(ui, "manager", return_value=None), self.assertRaises(Error):
            ui.open_ports(core, "80,443")

    def test_firewalld_zone_and_protocol_use_argv(self):
        class Error(Exception):
            pass
        called = []
        def run(args, **kwargs):
            called.append(args)
            text = "public internal" if "--get-zones" in args else "public"
            return types.SimpleNamespace(returncode=0, stdout=text)
        core = types.SimpleNamespace(Error=Error, read_manifest=lambda: {}, run=run)
        with mock.patch.object(ui, "manager", return_value="firewalld"), mock.patch.object(ui, "restore_filters") as repaired, mock.patch.object(ui, "audit"), contextlib.redirect_stdout(io.StringIO()):
            ui.open_ports(core, "443", "tcp", "public")
        self.assertIn(["firewall-cmd", "--zone=public", "--permanent", "--add-port=443/tcp"], called)
        self.assertFalse(any("--enable" in arg for args in called for arg in args))
        repaired.assert_called_once_with(core)


if __name__ == "__main__":
    unittest.main()
