# TPM Unlock Repair for Fedora Workstation

This Python GUI repairs an existing systemd TPM disk-unlock enrollment after a
BIOS update, Secure Boot change, or TPM reset. First boot Fedora using your disk
encryption passphrase, then run the app from your normal GNOME desktop session.

## Install dependencies

```bash
sudo dnf install python3 python3-tkinter polkit cryptsetup tpm2-tss tpm2-tools
```

Fedora Workstation supplies `systemd-cryptenroll` and `lsblk` through its normal
system packages. This app uses only the Python standard library; no pip packages,
containers, or background service are required.

## Run

Save `tpm_unlock_gui.py` in a folder of your choice. Open a terminal in that folder:

```bash
python3 tpm_unlock_gui.py
```

Run as your normal user, without sudo. GNOME will display an administrator
authorization prompt for each privileged check or repair. The administrator
password requested by GNOME and your disk encryption passphrase are separate.

1. Select the `crypto_LUKS` device whose descendants contain `/`. The device list
   shows mount points, size, and LUKS UUID to help identify it.
2. Click **Check selected disk** and approve the administrator prompt.
3. Enter your existing **disk encryption passphrase** in the masked field.
4. Check the recovery-passphrase acknowledgment, click **Re-enroll TPM**, and
   confirm the displayed device and UUID. Approve administrator authorization.
5. Wait for the success message. Restart manually when ready; the app does not
   reboot the computer. Keep your disk passphrase available for the first test.

## What it changes

The app creates a TPM enrollment using PCR 7 and 14 from the **SHA-256** bank,
without a TPM PIN. On successful enrollment it removes older `systemd-tpm2`
enrollments on the selected disk. Its command is equivalent to:

```text
systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto \
  --tpm2-pcrs=7:sha256+14:sha256 --tpm2-with-pin=no \
  --unlock-key-file=<anonymous-memory-descriptor> <selected-device>
```

Before writing, the helper checks that the device is a LUKS2 block device and
still has the checked UUID. It verifies that the supplied passphrase unlocks a
non-TPM slot that will be preserved. The passphrase verification disables
external tokens and explicitly tests the surviving slots, so a working TPM
cannot accidentally substitute for a correct recovery passphrase.

Systemd creates the replacement enrollment before wiping old TPM enrollments.
After success, the app checks that the non-TPM keyslots still exist and that a
matching TPM token was written. The app never removes password slots, formats a
disk, clears the TPM, or changes Secure Boot settings.

## Requirements and limits

- Fedora Workstation, Python 3.10+, GNOME graphical session, TPM 2.0, and enabled
  UEFI Secure Boot. SHA-256 PCRs must be available.
- A LUKS2 device, a known recovery passphrase, and an existing systemd TPM boot
  setup. `/etc/crypttab` must already identify the device by UUID or `/dev/` path
  and include `tpm2-device=auto` in its fourth field.
- This is a repair tool for an existing systemd TPM unlock setup on Fedora.
  It does not perform initial boot configuration, edit `/etc/crypttab`, rebuild
  initramfs, or verify the contents of an existing initramfs.
- If automatic unlocking worked before the BIOS change, enrollment normally
  suffices. If your boot configuration is incomplete, fix that configuration
  before using the app. Custom signed-PCR and pcrlock policies are refused to
  avoid replacing them with a simpler policy.
- PCR 7 records Secure Boot policy; PCR 14 records shim/MOK policy. This policy
  does not validate Fedora's separate unsigned initramfs or uniquely identify
  your installation. It is a convenience setup, not complete protection against
  someone modifying boot files. A signed UKI with a suitable measured-boot
  policy is a separate, more comprehensive setup.
- Future changes to firmware certificates, MOK enrollment, Secure Boot, TPM
  configuration, or PCR banks may require re-enrollment. Re-enroll only after
  booting the intended Fedora configuration.
- The app can be reopened after future BIOS changes. Do not disable Secure Boot
  or clear the TPM to make an old enrollment work.

## Passphrase handling and privileges

The graphical application runs as your normal user. A short helper runs via
`pkexec` using system Python with `-I` isolation. No custom polkit permissions are
installed. The helper rechecks the device and prerequisites before writing.

The passphrase travels through an anonymous stdin pipe to the helper and an
anonymous Linux memory file descriptor to the disk tools. It is never placed
in command-line arguments, environment variables, a saved log, or an ordinary
temporary file. The field is cleared when submitting. Core dumps are disabled
for both processes. Python strings and Tk's internal storage cannot be reliably
zeroed; the passphrase temporarily exists in process memory, and ordinary OS
memory/swap protection still matters.

An enrollment is allowed to finish without an automatic timeout or cancel
button, so the app does not intentionally interrupt a keyslot update. Wait for
completion before shutting down. Never share your disk passphrase in chat.

## If a check fails

- **TPM unavailable:** Re-enable fTPM/PTT or TPM 2.0 in BIOS. Do not clear it.
- **Secure Boot unavailable:** Enable it in UEFI and boot Fedora again.
- **No disks found:** Run `lsblk -f` in a terminal to check device visibility.
- **Crypttab needs TPM:** Ensure the matching existing entry contains
  `tpm2-device=auto`; apply any boot configuration changes with dracut before
  testing. This app deliberately leaves boot configuration edits to you.
- **Incorrect passphrase:** Use the disk passphrase that let you boot, including
  its original spacing and capitalization. No whitespace is stripped.
- **Authorization unavailable:** Run in your logged-in GNOME desktop session,
  without sudo or an SSH-only session.
- **Still prompted after a successful repair:** Boot using your passphrase and
  inspect `sudo journalctl -b --no-pager -g 'tpm|TPM|cryptsetup'` along with
  `/etc/crypttab`. A successful enrollment does not prove boot-time unlocking
  until the next restart.

## Validation

The accompanying tests exercise disk detection and the privileged helper using
mocked devices and subprocesses. They check that invalid passphrases, changed
UUIDs, disabled Secure Boot, missing recovery slots, and unsupported policies
cannot trigger enrollment; that the key-update command does not contain the
passphrase; and that keyslot preservation is verified after success.

```bash
python3 -m unittest -v test_tpm_unlock_gui.py
```

No real TPM, encrypted disk, administrator authorization prompt, or Fedora reboot
was available in the build environment. Those end-to-end checks must be completed
on your Fedora computer.

## References

- systemd 259 `systemd-cryptenroll`:
  https://www.freedesktop.org/software/systemd/man/259/systemd-cryptenroll.html
- Fedora's systemd TPM boot configuration:
  https://fedoramagazine.org/use-systemd-cryptenroll-with-fido-u2f-or-tpm2-to-decrypt-your-disk/
- polkit `pkexec`:
  https://www.freedesktop.org/software/polkit/docs/latest/pkexec.1.html

## License

MIT License. See [LICENSE](LICENSE) for the full terms.

Version 1.0.0. Hardware and reboot validation are still required on Fedora.
