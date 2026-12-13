#!/usr/bin/env python3
"""Fedora Workstation TPM re-enrollment GUI. Python 3.10+, Tk, polkit.

Run as your desktop user: python3 tpm_unlock_gui.py
The GUI never runs as root. A fixed, isolated helper runs through pkexec.
"""

import json
import os
from pathlib import Path
import queue
import resource
import shutil
import subprocess
import sys
import threading

VERSION = "1.0.0"

# Passed as literal code to an isolated system Python, not imported from a
# user-writable directory by the privileged process. No shell is involved.
HELPER = r'''
import glob
import json
import os
import resource
import stat
import subprocess
import sys

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "SYSTEMD_COLORS": "0", "SYSTEMD_ASK_PASSWORD": "0"}

def tool(name):
    for directory in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        path = os.path.join(directory, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise RuntimeError("Missing tool: " + name)

def run(args, *, fd=None, check=True):
    if fd is not None:
        os.lseek(fd, 0, os.SEEK_SET)
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        errors="replace", env=ENV, pass_fds=() if fd is None else (fd,))
    if check and result.returncode:
        raise RuntimeError((result.stderr or result.stdout or
                            "Command failed.").strip()[-6000:])
    return result

def boot_state():
    def read_efi(name):
        paths = glob.glob("/sys/firmware/efi/efivars/" + name +
                          "-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        if not paths:
            return None
        with open(paths[0], "rb") as stream:
            data = stream.read(5)
        return data[4] if len(data) == 5 else None
    # SetupMode=1 means firmware is not enforcing enrolled Secure Boot keys.
    return read_efi("SecureBoot") == 1 and read_efi("SetupMode") == 0

def metadata(device):
    return json.loads(run([tool("cryptsetup"), "luksDump",
                           "--dump-json-metadata", device]).stdout)

def tpm_slots(meta):
    return {str(slot) for token in meta.get("tokens", {}).values()
            if token.get("type") == "systemd-tpm2"
            for slot in token.get("keyslots", [])}

def crypttab_ready(device, uuid):
    try:
        with open("/etc/crypttab", encoding="utf-8") as stream:
            lines = stream.readlines()
    except FileNotFoundError:
        return False
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if len(fields) < 4:
            continue
        source = fields[1]
        matches = (source.lower() == ("UUID=" + uuid).lower() or
                   (source.startswith("/dev/") and
                    os.path.realpath(source) == device))
        if matches and "tpm2-device=auto" in fields[3].split(","):
            return True
    return False

def inspect(device):
    if not isinstance(device, str) or not device.startswith("/dev/"):
        raise RuntimeError("Choose a /dev/ block device from the disk list.")
    device = os.path.realpath(device)
    if not device.startswith("/dev/") or not stat.S_ISBLK(os.stat(device).st_mode):
        raise RuntimeError("The selected path is not a block device.")
    # This also rejects LUKS1, plain devices, and already-decrypted mappings.
    meta = metadata(device)
    if not meta.get("keyslots"):
        raise RuntimeError("No LUKS2 keyslots were found.")
    uuid = run([tool("cryptsetup"), "luksUUID", device]).stdout.strip()
    tokens = [t for t in meta.get("tokens", {}).values()
              if t.get("type") == "systemd-tpm2"]
    advanced = any(t.get("tpm2-public-key") or t.get("tpm2-pcrlock")
                   for t in tokens)
    # Existing custom signed/pcrlock policies are outside this repair tool.
    advanced = advanced or os.path.exists("/var/lib/systemd/pcrlock.json")
    advanced = advanced or os.path.exists("/run/systemd/pcrlock.json")
    advanced = advanced or any(os.path.exists(d + "/tpm2-pcr-public-key.pem")
        for d in ("/etc/systemd", "/run/systemd", "/usr/lib/systemd"))
    return {"device": device, "uuid": uuid, "secure_boot": boot_state(),
            "tpm_present": bool(glob.glob("/dev/tpmrm*")),
            "crypttab_ready": crypttab_ready(device, uuid),
            "tpm_enrollments": len(tokens), "advanced_policy": bool(advanced),
            "preserved_slots": sorted(set(meta["keyslots"]) - tpm_slots(meta)),
            "policy": "PCR 7 + 14, SHA-256, no PIN"}, meta

def enroll(device, expected_uuid, passphrase):
    info, before = inspect(device)
    if not expected_uuid or info["uuid"] != expected_uuid:
        raise RuntimeError("Disk identity changed. Refresh and check the disk again.")
    if not info["secure_boot"]:
        raise RuntimeError("Enable Secure Boot, boot Fedora, then try again.")
    if not info["tpm_present"]:
        raise RuntimeError("No TPM resource-manager device. Check BIOS fTPM/PTT settings.")
    if not info["crypttab_ready"]:
        raise RuntimeError("This disk needs tpm2-device=auto in /etc/crypttab. "
                           "This repair tool requires an existing TPM boot configuration.")
    if info["advanced_policy"]:
        raise RuntimeError("A custom signed PCR or pcrlock policy was detected. "
                           "Repair that policy manually instead of replacing it here.")
    if not isinstance(passphrase, str) or not passphrase or "\0" in passphrase:
        raise RuntimeError("Enter your existing, nonempty disk passphrase.")
    remaining = set(before["keyslots"]) - tpm_slots(before)
    if not remaining:
        raise RuntimeError("No recovery/passphrase slot would remain. Nothing was changed.")
    device = info["device"]
    fd = os.memfd_create("luks-unlock", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, passphrase.encode("utf-8"))
        key_path = "/proc/self/fd/" + str(fd)
        verified = None
        for slot in sorted(remaining, key=int):
            result = run([tool("cryptsetup"), "open", "--type=luks2",
                          "--test-passphrase", "--disable-external-tokens",
                          "--key-slot=" + slot, "--key-file=" + key_path,
                          device], fd=fd, check=False)
            if result.returncode == 0:
                verified = slot
                break
            if result.returncode != 2:
                raise RuntimeError("Passphrase check failed: " +
                                   (result.stderr or result.stdout).strip())
        if verified is None:
            raise RuntimeError("The passphrase did not unlock a slot that will be "
                               "preserved. No enrollment changes were made.")
        # systemd creates the new enrollment before removing previous TPM slots.
        run([tool("systemd-cryptenroll"), "--wipe-slot=tpm2",
             "--tpm2-device=auto", "--tpm2-pcrs=7:sha256+14:sha256",
             "--tpm2-with-pin=no", "--unlock-key-file=" + key_path, device], fd=fd)
        try:
            after = metadata(device)
            if not remaining.issubset(after["keyslots"]):
                raise RuntimeError("An expected recovery slot is missing.")
            matches = [t for t in after.get("tokens", {}).values()
                       if t.get("type") == "systemd-tpm2" and
                       sorted(t.get("tpm2-pcrs", [])) == [7, 14] and
                       t.get("tpm2-pcr-bank") == "sha256" and
                       not t.get("tpm2-pin", False)]
            if not matches:
                raise RuntimeError("The requested TPM token was not found.")
        except Exception as error:
            raise RuntimeError("Enrollment command succeeded, but the final "
                               "metadata check failed: " + str(error) +
                               " Keep this session open and inspect the disk manually.")
        return {"message": "TPM enrollment updated. Your passphrase slot " +
                verified + " and other non-TPM slots were preserved. "
                "Restart when ready to test automatic unlocking.",
                "device": device, "uuid": info["uuid"]}
    finally:
        os.close(fd)

def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    request = {}
    try:
        if os.geteuid() != 0:
            raise RuntimeError("Administrator authorization is required.")
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise RuntimeError("Request is too large.")
        request = json.loads(raw)
        if request.get("action") == "inspect":
            data, _ = inspect(request.get("device"))
        elif request.get("action") == "enroll":
            data = enroll(request.get("device"), request.get("uuid"),
                          request.get("passphrase"))
        else:
            raise RuntimeError("Unsupported operation.")
        print(json.dumps({"ok": True, "data": data}))
    except Exception as error:
        message = str(error)
        secret = request.get("passphrase") if isinstance(request, dict) else None
        if isinstance(secret, str) and secret:
            message = message.replace(secret, "[redacted]")
        print(json.dumps({"ok": False, "error": message}))
        sys.exit(1)

if __name__ == "__main__":
    main()
'''


def disk_rows(tree):
    """Return each LUKS device once, with descendants' mount points."""
    result, seen = [], set()

    def mounts(node):
        values = {m for m in node.get("mountpoints", []) or [] if m}
        for child in node.get("children", []):
            values.update(mounts(child))
        return values

    def visit(node):
        path = node.get("path", "")
        if node.get("fstype") == "crypto_LUKS" and path not in seen:
            seen.add(path)
            result.append({"device": path, "size": node.get("size", ""),
                           "uuid": node.get("uuid") or "Unknown",
                           "mounts": ", ".join(sorted(mounts(node))) or "Not mounted"})
        for child in node.get("children", []):
            visit(child)

    for node in tree.get("blockdevices", []):
        visit(node)
    return result


def privileged(request):
    pkexec = shutil.which("pkexec", path="/usr/bin:/bin")
    if not pkexec or not Path("/usr/bin/python3").exists():
        raise RuntimeError("Install python3 and polkit before using this tool.")
    process = subprocess.run(
        [pkexec, "--disable-internal-agent", "/usr/bin/python3", "-I", "-c", HELPER],
        input=json.dumps(request), capture_output=True, text=True, errors="replace")
    # No timeout/terminate during a keyslot mutation.
    try:
        response = json.loads(process.stdout)
    except json.JSONDecodeError:
        if process.returncode in (126, 127):
            raise RuntimeError("Administrator authorization was canceled or unavailable. "
                               "Run from your logged-in GNOME desktop session.") from None
        raise RuntimeError("The administrator helper did not return a valid result.") from None
    if not response.get("ok"):
        raise RuntimeError(response.get("error", "Operation failed."))
    if process.returncode:
        raise RuntimeError("The administrator helper failed.")
    return response["data"]


def main():
    if sys.platform != "linux":
        print("This tool requires Fedora Linux.", file=sys.stderr)
        return 1
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if os.geteuid() == 0:
        print("Run this GUI as your desktop user, without sudo. "
              "It will ask for administrator authorization when needed.", file=sys.stderr)
        return 1
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox
        from tkinter.scrolledtext import ScrolledText
    except ImportError:
        print("Install the GUI dependency: sudo dnf install python3-tkinter", file=sys.stderr)
        return 1

    class App:
        def __init__(self, root):
            self.root, self.busy, self.info = root, False, None
            self.events = queue.Queue()
            root.title("TPM Unlock Repair")
            root.geometry("1020x800")
            root.minsize(860, 720)
            root.protocol("WM_DELETE_WINDOW", self.close)
            self.style = ttk.Style(root)
            self.style.configure("Title.TLabel", font=("Sans", 21, "bold"))
            self.style.configure("Sub.TLabel", foreground="#52606d")
            container = ttk.Frame(root)
            container.pack(fill="both", expand=True)
            canvas = tk.Canvas(container, highlightthickness=0,
                               background=root.cget("background"))
            scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
            canvas.configure(yscrollcommand=scrollbar.set)
            scrollbar.pack(side="right", fill="y")
            canvas.pack(side="left", fill="both", expand=True)
            outer = ttk.Frame(canvas, padding=22)
            window = canvas.create_window((0, 0), window=outer, anchor="nw")
            outer.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
            canvas.bind("<Configure>", lambda event: canvas.itemconfigure(window, width=event.width))

            def scroll(event):
                if isinstance(event.widget, tk.Text):
                    return None
                direction = (-1 if event.num == 4 else 1) if event.num in (4, 5) else (-1 if event.delta > 0 else 1)
                canvas.yview_scroll(direction * 3, "units")
                return "break"
            root.bind_all("<MouseWheel>", scroll)
            root.bind_all("<Button-4>", scroll)
            root.bind_all("<Button-5>", scroll)
            ttk.Label(outer, text="TPM Unlock Repair", style="Title.TLabel").pack(anchor="w")
            ttk.Label(outer, text="Restore automatic disk unlocking after a BIOS or Secure Boot change.",
                      style="Sub.TLabel").pack(anchor="w", pady=(4, 15))
            self.status = tk.StringVar(value="Checking your system…")
            ttk.Label(outer, textvariable=self.status, wraplength=950).pack(anchor="w", pady=(0, 12))
            heading = ttk.Frame(outer)
            heading.pack(fill="x")
            ttk.Label(heading, text="1. Select the encrypted Fedora partition").pack(side="left")
            self.refresh_button = ttk.Button(heading, text="Refresh", command=self.refresh)
            self.refresh_button.pack(side="right")
            self.table = ttk.Treeview(outer, columns=("device", "size", "mounts", "uuid"),
                                      show="headings", height=5, selectmode="browse")
            for name, title, width in (("device", "Device", 180), ("size", "Size", 80),
                                       ("mounts", "Mounted at", 220), ("uuid", "LUKS UUID", 340)):
                self.table.heading(name, text=title)
                self.table.column(name, width=width, minwidth=60)
            self.table.pack(fill="x", pady=8)
            self.table.bind("<<TreeviewSelect>>", self.selection_changed)
            self.check_button = ttk.Button(outer, text="2. Check selected disk…", command=self.check)
            self.check_button.pack(anchor="w")
            self.details = tk.StringVar(value="Select a disk and check it. Administrator authorization is required.")
            ttk.Label(outer, textvariable=self.details, wraplength=950, justify="left").pack(
                anchor="w", pady=(10, 12))
            ttk.Separator(outer).pack(fill="x", pady=(0, 12))
            ttk.Label(outer, text="Policy: PCR 7 + 14 • SHA-256 • Automatic unlock, no TPM PIN").pack(anchor="w")
            ttk.Label(outer, text="This preserves your recovery passphrase. It requires an existing TPM boot setup.\n"
                      "PCR 7 + 14 does not verify Fedora’s separate initramfs against tampering.",
                      style="Sub.TLabel", wraplength=950).pack(anchor="w", pady=(4, 10))
            ttk.Label(outer, text="3. Existing disk encryption passphrase").pack(anchor="w")
            self.password = tk.StringVar()
            self.entry = ttk.Entry(outer, textvariable=self.password, show="•")
            self.entry.pack(fill="x", pady=(5, 7))
            self.confirmed = tk.BooleanVar(value=False)
            self.confirm = ttk.Checkbutton(outer, variable=self.confirmed,
                text="I have saved my disk passphrase and want to replace this disk’s TPM enrollment.",
                command=self.update_controls)
            self.confirm.pack(anchor="w")
            self.enroll_button = ttk.Button(outer, text="4. Re-enroll TPM…", command=self.enroll)
            self.enroll_button.pack(anchor="w", pady=(10, 8))
            self.progress = ttk.Progressbar(outer, mode="indeterminate")
            self.progress.pack(fill="x")
            self.log = ScrolledText(outer, height=6, wrap="word", state="disabled", font=("Monospace", 10))
            self.log.pack(fill="both", expand=True, pady=(10, 0))
            self.password.trace_add("write", lambda *_: self.update_controls())
            self.update_controls()
            root.after(100, self.poll)
            root.after(150, self.refresh)

        def append(self, message):
            self.log.configure(state="normal")
            self.log.insert("end", message + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        def selected(self):
            ids = self.table.selection()
            return self.table.item(ids[0], "values")[0] if ids else None

        def update_controls(self):
            self.refresh_button.configure(state="disabled" if self.busy else "normal")
            self.check_button.configure(state="normal" if self.selected() and not self.busy else "disabled")
            ready = (not self.busy and self.info and
                     os.path.realpath(self.selected() or "") == self.info["device"] and
                     self.info["crypttab_ready"] and
                     self.info["secure_boot"] and self.info["tpm_present"] and
                     not self.info["advanced_policy"] and self.info["preserved_slots"] and
                     self.confirmed.get() and bool(self.password.get()))
            self.enroll_button.configure(state="normal" if ready else "disabled")
            self.entry.configure(state="disabled" if self.busy else "normal")
            self.confirm.configure(state="disabled" if self.busy else "normal")

        def selection_changed(self, *_):
            self.info = None
            self.password.set("")
            self.confirmed.set(False)
            self.details.set("Check the selected disk before enrolling.")
            self.update_controls()

        def start(self, kind, function):
            if self.busy:
                return
            self.busy = True
            self.update_controls()
            self.progress.start(12)
            self.status.set("Working… Complete the administrator authorization dialog if it appears.")

            def worker():
                try:
                    self.events.put((kind, function(), None))
                except Exception as error:
                    self.events.put((kind, None, str(error)))
            threading.Thread(target=worker, daemon=True).start()

        def refresh(self):
            self.info = None
            self.password.set("")
            self.confirmed.set(False)

            def scan():
                process = subprocess.run(["/usr/bin/lsblk", "--json", "--paths",
                    "--output", "NAME,PATH,FSTYPE,SIZE,UUID,MOUNTPOINTS"],
                    capture_output=True, text=True, check=True, timeout=30)
                return disk_rows(json.loads(process.stdout))
            self.start("scan", scan)

        def check(self):
            device = self.selected()
            if device:
                self.info = None
                self.start("inspect", lambda: privileged({"action": "inspect", "device": device}))

        def enroll(self):
            if (not self.info or self.busy or
                    os.path.realpath(self.selected() or "") != self.info["device"]):
                return
            info = dict(self.info)
            if not messagebox.askyesno("Replace TPM enrollment?",
                "Device: " + info["device"] + "\nUUID: " + info["uuid"] +
                "\n\nCreate a new PCR 7 + 14 enrollment and remove this disk’s old TPM enrollments?"
                "\nYour disk passphrase will be verified and preserved.", parent=self.root):
                return
            request = {"action": "enroll", "device": info["device"],
                       "uuid": info["uuid"], "passphrase": self.password.get()}
            self.password.set("")
            self.append("Re-enrolling " + info["device"] + ". Keep this window open until it finishes.")

            def operation():
                try:
                    return privileged(request)
                finally:
                    request.clear()
            self.start("enroll", operation)

        def poll(self):
            try:
                kind, data, error = self.events.get_nowait()
            except queue.Empty:
                self.root.after(100, self.poll)
                return
            self.busy = False
            self.progress.stop()
            if error:
                self.status.set("Operation did not complete. See details below.")
                self.append(error)
                if kind in ("inspect", "enroll"):
                    self.info = None
                messagebox.showerror("TPM Unlock Repair", error, parent=self.root)
            elif kind == "scan":
                self.table.delete(*self.table.get_children())
                for row in data:
                    self.table.insert("", "end", values=(row["device"], row["size"], row["mounts"], row["uuid"]))
                self.status.set("Found " + str(len(data)) + " encrypted device(s). Select the one containing /.")
                self.details.set("Select a disk, then check it.")
            elif kind == "inspect":
                self.info = data
                reasons = []
                if not data["secure_boot"]:
                    reasons.append("Secure Boot is disabled or could not be verified")
                if not data["tpm_present"]:
                    reasons.append("TPM is unavailable")
                if not data["crypttab_ready"]:
                    reasons.append("/etc/crypttab needs tpm2-device=auto for this disk")
                if data["advanced_policy"]:
                    reasons.append("Custom signed/pcrlock policy requires manual repair")
                if not data["preserved_slots"]:
                    reasons.append("No recovery/passphrase slot would remain")
                self.details.set("LUKS2 • " + data["uuid"] + "\nExisting TPM enrollments: " +
                    str(data["tpm_enrollments"]) + " • Preserved slot(s): " +
                    (", ".join(data["preserved_slots"]) or "none") +
                    "\n" + ("; ".join(reasons) if reasons else "Ready. Enter your disk passphrase below."))
                self.status.set("Check complete. " + ("Resolve the listed issues first." if reasons else
                    "Secure Boot enabled • TPM available • Existing boot configuration found"))
                self.append("Checked " + data["device"] + ". " + ("; ".join(reasons) or "Ready to re-enroll."))
            elif kind == "enroll":
                self.append(data["message"])
                self.status.set("Enrollment updated. Restart when ready to test automatic unlocking.")
                self.info = None
                self.confirmed.set(False)
                self.details.set("Finished. Check the disk again before another operation.")
                messagebox.showinfo("TPM enrollment updated", data["message"], parent=self.root)
            self.update_controls()
            self.root.after(100, self.poll)

        def close(self):
            if self.busy:
                messagebox.showinfo("Operation in progress", "Wait for the operation to finish before closing.", parent=self.root)
                return
            self.password.set("")
            self.root.destroy()

    try:
        root = tk.Tk()
    except tk.TclError:
        print("A graphical desktop display is required. Open this app from your "
              "logged-in Fedora desktop session.", file=sys.stderr)
        return 1
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
