"""Tests never access real disks or a real TPM."""

import copy
import json
import os
import subprocess
import types
import unittest
from unittest.mock import patch

import tpm_unlock_gui as app


def helper_module():
    module = types.ModuleType("test_helper")
    exec(compile(app.HELPER, "<privileged-helper>", "exec"), module.__dict__)
    return module


BEFORE = {"keyslots": {"0": {"type": "luks2"}, "1": {"type": "luks2"}},
          "tokens": {"0": {"type": "systemd-tpm2", "keyslots": ["1"],
                            "tpm2-pcrs": [7, 14], "tpm2-pcr-bank": "sha256"}}}
AFTER = {"keyslots": {"0": {"type": "luks2"}, "2": {"type": "luks2"}},
         "tokens": {"1": {"type": "systemd-tpm2", "keyslots": ["2"],
                           "tpm2-pcrs": [7, 14], "tpm2-pcr-bank": "sha256",
                           "tpm2-pin": False}}}
INFO = {"device": "/dev/testdisk", "uuid": "test-uuid", "secure_boot": True,
        "tpm_present": True, "crypttab_ready": True, "advanced_policy": False}


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.h = helper_module()
        self.info = copy.deepcopy(INFO)
        self.before = copy.deepcopy(BEFORE)
        self.after = copy.deepcopy(AFTER)
        self.calls = []
        self.secret = " a tricky '$ passphrase 🐧  "
        self.pass_ok = True
        self.update_ok = True
        self.checked_key = None

    def fake_run(self, args, *, fd=None, check=True):
        self.calls.append(list(args))
        if "open" in args:
            self.assertIn("--test-passphrase", args)
            self.assertIn("--disable-external-tokens", args)
            self.assertIn("--key-slot=0", args)
            self.assertIsNotNone(fd)
            self.checked_key = os.pread(fd, 65536, 0)
            return subprocess.CompletedProcess(args, 0 if self.pass_ok else 2, "", "wrong key")
        if args[0].endswith("systemd-cryptenroll"):
            self.assertEqual(os.pread(fd, 65536, 0), self.secret.encode())
            if not self.update_ok:
                raise RuntimeError("TPM refused enrollment")
            return subprocess.CompletedProcess(args, 0, "", "")
        raise AssertionError("Unexpected command " + repr(args))

    def perform(self, uuid="test-uuid", secret=None):
        with patch.object(self.h, "inspect", return_value=(self.info, self.before)), \
             patch.object(self.h, "metadata", return_value=self.after), \
             patch.object(self.h, "tool", side_effect=lambda n: "/usr/bin/" + n), \
             patch.object(self.h, "run", side_effect=self.fake_run):
            return self.h.enroll("/dev/testdisk", uuid, self.secret if secret is None else secret)

    def assert_no_update(self):
        self.assertFalse(any("--wipe-slot=tpm2" in c for c in self.calls))

    def test_success_preserves_recovery_and_exact_unicode_whitespace(self):
        result = self.perform()
        self.assertIn("slot 0", result["message"])
        self.assertEqual(self.checked_key, self.secret.encode())
        update = [c for c in self.calls if "--wipe-slot=tpm2" in c][0]
        self.assertIn("--tpm2-pcrs=7:sha256+14:sha256", update)
        self.assertIn("--tpm2-with-pin=no", update)
        self.assertNotIn(self.secret, " ".join(update))
        self.assertFalse(any("--wipe-slot=all" in c or "--wipe-slot=password" in c for c in self.calls))

    def test_wrong_passphrase_cannot_update(self):
        self.pass_ok = False
        with self.assertRaisesRegex(RuntimeError, "did not unlock"):
            self.perform()
        self.assert_no_update()

    def test_changed_uuid_cannot_update(self):
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            self.perform(uuid="different")
        self.assertEqual(self.calls, [])

    def test_disabled_secure_boot_cannot_update(self):
        self.info["secure_boot"] = False
        with self.assertRaisesRegex(RuntimeError, "Enable Secure Boot"):
            self.perform()
        self.assert_no_update()

    def test_missing_tpm_cannot_update(self):
        self.info["tpm_present"] = False
        with self.assertRaisesRegex(RuntimeError, "No TPM"):
            self.perform()
        self.assert_no_update()

    def test_missing_boot_configuration_cannot_update(self):
        self.info["crypttab_ready"] = False
        with self.assertRaisesRegex(RuntimeError, "crypttab"):
            self.perform()
        self.assert_no_update()

    def test_advanced_policy_cannot_update(self):
        self.info["advanced_policy"] = True
        with self.assertRaisesRegex(RuntimeError, "custom signed"):
            self.perform()
        self.assert_no_update()

    def test_no_recovery_slot_cannot_update(self):
        del self.before["keyslots"]["0"]
        with self.assertRaisesRegex(RuntimeError, "No recovery"):
            self.perform()
        self.assert_no_update()

    def test_empty_passphrase_cannot_update(self):
        with self.assertRaisesRegex(RuntimeError, "nonempty"):
            self.perform(secret="")
        self.assert_no_update()

    def test_missing_recovery_slot_after_update_is_reported(self):
        del self.after["keyslots"]["0"]
        with self.assertRaisesRegex(RuntimeError, "command succeeded.*recovery slot"):
            self.perform()

    def test_wrong_pcr_policy_after_update_is_reported(self):
        self.after["tokens"]["1"]["tpm2-pcrs"] = [7]
        with self.assertRaisesRegex(RuntimeError, "command succeeded.*TPM token"):
            self.perform()

    def test_enrollment_error_does_not_retry_or_wipe_separately(self):
        self.update_ok = False
        with self.assertRaisesRegex(RuntimeError, "TPM refused"):
            self.perform()
        self.assertEqual(sum("--wipe-slot=tpm2" in c for c in self.calls), 1)

    def test_memory_descriptor_is_closed_after_failure(self):
        self.pass_ok = False
        with patch.object(self.h.os, "close", wraps=os.close) as close:
            with self.assertRaises(RuntimeError):
                self.perform()
            close.assert_called_once()
            with self.assertRaises(OSError):
                os.fstat(close.call_args.args[0])

    def test_relative_device_rejected_before_any_command(self):
        with patch.object(self.h, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "block device"):
                self.h.inspect("not-a-device")
            run.assert_not_called()

    def test_regular_file_rejected(self):
        with patch.object(self.h.os.path, "realpath", return_value="/dev/fake"), \
             patch.object(self.h.os, "stat", return_value=types.SimpleNamespace(st_mode=0o100600)), \
             patch.object(self.h, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "not a block"):
                self.h.inspect("/dev/fake")
            run.assert_not_called()

    def test_crypttab_uuid_requires_exact_option(self):
        from unittest.mock import mock_open
        with patch("builtins.open", mock_open(read_data=
                "# note\nluks-disk UUID=TEST-UUID none discard,tpm2-device=auto\n")):
            self.assertTrue(self.h.crypttab_ready("/dev/testdisk", "test-uuid"))
        with patch("builtins.open", mock_open(read_data=
                "luks-disk UUID=test-uuid none not-tpm2-device=auto\n")):
            self.assertFalse(self.h.crypttab_ready("/dev/testdisk", "test-uuid"))


class DiscoveryTests(unittest.TestCase):
    def test_nested_mounts_and_duplicates(self):
        disk = {"path": "/dev/nvme0n1p3", "fstype": "crypto_LUKS", "uuid": "uuid",
                "size": "1T", "children": [{"mountpoints": ["/", "/home", None]}]}
        rows = app.disk_rows({"blockdevices": [{"path": "/dev/nvme0n1", "children": [disk]}, disk]})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mounts"], "/, /home")

    def test_no_encrypted_disks(self):
        self.assertEqual(app.disk_rows({"blockdevices": [{"fstype": "ext4"}]}), [])

    def test_unmounted_null_mountpoints(self):
        rows = app.disk_rows({"blockdevices": [{"path": "/dev/x", "fstype": "crypto_LUKS", "mountpoints": None}]})
        self.assertEqual(rows[0]["mounts"], "Not mounted")


class PrivilegeTests(unittest.TestCase):
    def test_secret_goes_to_stdin_not_argv_or_environment(self):
        request = {"action": "enroll", "device": "/dev/x", "passphrase": "secret-$'x"}
        with patch.object(app.shutil, "which", return_value="/usr/bin/pkexec"), \
             patch.object(app.Path, "exists", return_value=True), \
             patch.object(app.subprocess, "run", return_value=subprocess.CompletedProcess(
                 [], 0, json.dumps({"ok": True, "data": {"message": "done"}}), "")) as run:
            self.assertEqual(app.privileged(request)["message"], "done")
            args, kwargs = run.call_args
            self.assertNotIn(request["passphrase"], " ".join(args[0]))
            self.assertIn("-I", args[0])
            self.assertEqual(json.loads(kwargs["input"]), request)
            self.assertNotIn("env", kwargs)
            self.assertNotIn("shell", kwargs)
            self.assertNotIn("timeout", kwargs)

    def test_canceled_authorization_has_clear_error(self):
        with patch.object(app.shutil, "which", return_value="/usr/bin/pkexec"), \
             patch.object(app.Path, "exists", return_value=True), \
             patch.object(app.subprocess, "run", return_value=subprocess.CompletedProcess([], 126, "", "")):
            with self.assertRaisesRegex(RuntimeError, "authorization was canceled"):
                app.privileged({"action": "inspect", "device": "/dev/x"})


if __name__ == "__main__":
    unittest.main()
