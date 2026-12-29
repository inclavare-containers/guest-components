# SPDX-License-Identifier: Apache-2.0
"""Opt-in TDX smoke test for two isolated runc processes and a dedicated KBS.

Run as root on a disposable test guest with a trusted, dynamically linked CLI.
The KBS resources must be independent random 32-byte test values. Both clients
use the same executable and broker socket, with distinct UIDs and namespaces.
Only the test parent receives CLI stdout. Never log it or use production data.
"""
import argparse
import concurrent.futures
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid


def prepare(root, args):
    root.mkdir()
    shutil.copyfile(args.client, root / "client")
    (root / "client").chmod(0o555)
    shutil.copyfile(args.ca, root / "ca.pem")
    (root / "ca.pem").chmod(0o444)
    deps = subprocess.check_output(["ldd", str(args.client)]).decode()
    for lib in re.findall(r"(/[^\s]+) \(0x", deps):
        target = root / lib[1:]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(lib, target)
        target.chmod(0o555)
    for directory in ["proc", "dev", "run/cdh-workload"]:
        (root / directory).mkdir(parents=True, exist_ok=True)
    (root / "run/cdh-workload/broker.sock").touch()
    for directory, _, _ in os.walk(str(root)):
        os.chmod(directory, 0o755)


def run(args, uid, name, resource):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prepare(folder / "rootfs", args)
        spec = {
            "ociVersion": "1.0.2",
            "root": {"path": "rootfs", "readonly": True},
            "process": {
                "args": ["/client", "--url", args.url, "--audience", args.audience,
                         "--ca", "/ca.pem", "--resource", "demo/key/" + resource, "--stdout"],
                "cwd": "/",
                "user": {"uid": uid, "gid": args.gid},
                "noNewPrivileges": True,
                "capabilities": {},
            },
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc",
                 "options": ["nosuid", "nodev", "noexec"]},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
                 "options": ["nosuid", "mode=755"]},
                {"destination": "/run/cdh-workload/broker.sock", "type": "bind",
                 "source": "/run/cdh-workload/broker.sock", "options": ["bind", "ro"]},
            ],
            "linux": {"namespaces": [{"type": k} for k in ("pid", "ipc", "uts", "mount")]},
        }
        (folder / "config.json").write_text(json.dumps(spec))
        ident = "workload-" + uuid.uuid4().hex
        try:
            result = subprocess.run(["runc", "run", ident], cwd=tmp, timeout=90,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        finally:
            subprocess.run(["runc", "delete", "--force", ident],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if resource == name:
            expected = (args.fixtures / name).read_bytes()
            passed = (len(expected) == 32 and result.returncode == 0
                      and hmac.compare_digest(result.stdout, expected))
        else:
            passed = (result.returncode != 0 and not result.stdout
                      and b"KBS resource failed (HTTP 403" in result.stderr)
        if not passed:
            raise RuntimeError("unexpected result for {} -> {} (exit {})".format(
                name, resource, result.returncode))
        return "{} -> {} {}".format(name, resource, "decrypted" if resource == name else "403")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--audience", required=True)
    parser.add_argument("--gid", type=int, default=24000)
    args = parser.parse_args()
    if os.getuid() != 0:
        raise SystemExit("run on the disposable guest as root")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for order in ("ab", "ba"):
            futures = [pool.submit(run, args, uid, name, tag) for (uid, name), tag
                       in zip([(21001, "a"), (21002, "b")], order)]
            for future in futures:
                print("PASS", future.result())
