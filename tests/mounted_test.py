# Verify real mounted write/read behavior, compact storage, recipient access, integrity
# errors, and quiet startup through POSIX calls.
"""Mounted end-to-end verification; CTest skip code 77 needs a FUSE host."""
import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


# Inspect backing bytes independently of mounted stat, which reports plaintext size rather
# than .enc size.
def check_compact(backing, size):
    with backing.open("rb") as stream:
        prefix = stream.read(16)
    assert prefix[:8] == b"FKEYS002" and int.from_bytes(prefix[8:12], "big") == 2
    header_size = int.from_bytes(prefix[12:16], "big")
    actual = backing.stat().st_size
    assert actual == size + header_size + 44 * ((size + 65535) // 65536) + 40
    # This mount has two RSA-2048 recipients, so the test-only 5% bound starts above 20,000
    # bytes.
    if size > 20000:
        assert actual * 100 <= size * 105


# Require a failing POSIX call and allow the documented kernel-permission or filesystem
# error variants.
def check_error(action, allowed):
    try:
        action()
    except OSError as error:
        assert error.errno in allowed, error
    else:
        raise AssertionError("operation unexpectedly succeeded")


# Own one foreground process per mount; detect failed startup and require clean
# unmount/shutdown.
class Mount:
    def __init__(self, executable, backing, mountpoint, options):
        self.path = mountpoint
        self.process = subprocess.Popen(
            [executable, "--backing", str(backing), *options, "-f", str(mountpoint)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        # Wait for the kernel mount to become visible, while checking early process exit and
        # a bounded startup timeout.
        for _ in range(100):
            if os.path.ismount(mountpoint):
                return
            if self.process.poll() is not None:
                raise AssertionError(self.process.communicate()[1].decode())
            time.sleep(0.05)
        self.process.terminate()
        self.process.wait(timeout=10)
        raise AssertionError("mount startup timed out")

    def close(self):
        result = subprocess.run(["fusermount3", "-u", str(self.path)], capture_output=True)
        if result.returncode:
            raise AssertionError(result.stderr.decode())
        self.process.wait(timeout=10)
        diagnostics = self.process.stderr.read().decode()
        assert self.process.returncode == 0, diagnostics
        # Inspect captured startup diagnostics at shutdown so the invalid libfuse thread-
        # default warning cannot regress.
        assert "Ignoring invalid max threads value" not in diagnostics, diagnostics
        self.process.stderr.close()


def main():
    # Skip only when the host lacks FUSE access or required tools; core checks can still run
    # on such hosts.
    if not os.path.exists("/dev/fuse") or not os.access("/dev/fuse", os.R_OK | os.W_OK):
        print("SKIP: /dev/fuse is absent or inaccessible")
        return 77
    if not shutil.which("fusermount3") or not shutil.which("openssl"):
        print("SKIP: fusermount3 or openssl is unavailable")
        return 77
    with tempfile.TemporaryDirectory(prefix="fk-mounted-") as temporary:
        root = Path(temporary)
        backing, mountpoint = root / "backing", root / "mount"
        backing.mkdir()
        mountpoint.mkdir()
        # Generate two authorized recipients and one unmatched key in temporary storage,
        # with restricted private-key permissions.
        for i in range(3):
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(root / f"private{i}.pem")], check=True, capture_output=True)
            os.chmod(root / f"private{i}.pem", 0o600)
            subprocess.run(["openssl", "pkey", "-in", str(root / f"private{i}.pem"), "-pubout", "-out", str(root / f"public{i}.pem")], check=True, capture_output=True)
        # An ordinary backing file must stay hidden from the plaintext namespace.
        (backing / "ignored").write_bytes(b"ignored nonencrypted fixture")
        # Mount write mode with both public keys and a matching private key to allow
        # reopening closed files.
        options = ["--mode", "write", "--public-key", str(root / "public0.pem"), "--public-key", str(root / "public1.pem"), "--private-key", str(root / "private0.pem")]
        mounted = Mount(sys.argv[1], backing, mountpoint, options)
        expected = bytearray(bytes(range(256)) * 600)
        try:
            # Check filtering first, then create nested directories to exercise .enc mapping
            # through the kernel adapter.
            assert os.listdir(mountpoint) == []
            (mountpoint / "nested").mkdir()
            (mountpoint / "nested/sub").mkdir()
            path = mountpoint / "nested/sub/content"
            encrypted_path = backing / "nested/sub/content.enc"
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o640)
            try:
                # Write several blocks and compare exact encrypted length immediately after
                # the successful mutation.
                assert os.write(fd, expected) == len(expected)
                check_compact(encrypted_path, len(expected))
                # Overwrite across the 64 KiB boundary while keeping backing length unchanged.
                assert os.pwrite(fd, b"boundary", 65533) == 8
                expected[65533:65541] = b"boundary"
                check_compact(encrypted_path, len(expected))
                # A seek beyond EOF must zero-fill the gap; the complete read also checks
                # preserved earlier contents.
                assert os.pwrite(fd, b"gap", 200000) == 3
                expected.extend(b"\0" * (200000 - len(expected)) + b"gap")
                check_compact(encrypted_path, len(expected))
                assert os.pread(fd, len(expected), 0) == expected
                # A second descriptor must share updated contents with the first instead of
                # seeing stale cached plaintext.
                other = os.open(path, os.O_RDWR)
                try:
                    assert os.pwrite(other, b"shared", 0) == 6
                    expected[:6] = b"shared"
                    check_compact(encrypted_path, len(expected))
                    assert os.pread(fd, 6, 0) == b"shared"
                finally:
                    os.close(other)
                # Shrink then extend across a partial final block: discarded bytes must
                # return as zeros, with compact backing size.
                os.ftruncate(fd, 65538)
                del expected[65538:]
                check_compact(encrypted_path, len(expected))
                os.ftruncate(fd, 70000)
                expected.extend(b"\0" * (70000 - len(expected)))
                check_compact(encrypted_path, len(expected))
                assert os.pread(fd, len(expected), 0) == expected
                # Exercise the mounted durability callback after content and truncation changes.
                os.fsync(fd)
            finally:
                os.close(fd)
            # Persist file mode and nanosecond mtime without changing encrypted content
            # size, then verify mounted stat.
            os.chmod(path, 0o600)
            check_compact(encrypted_path, len(expected))
            os.utime(path, ns=(12345000000000, 12345123456789))
            check_compact(encrypted_path, len(expected))
            st = os.stat(path)
            assert st.st_size == len(expected) and st.st_mode & 0o777 == 0o600
            assert st.st_mtime_ns == 12345123456789
            # Move the file and its now-empty parent directory to check namespace mapping
            # and data preservation.
            renamed = mountpoint / "nested/renamed"
            os.rename(path, renamed)
            assert renamed.read_bytes() == expected
            os.rename(mountpoint / "nested/sub", mountpoint / "nested/moved")
            os.rmdir(mountpoint / "nested/moved")
            # Replacement/unlink preserve old descriptors, including metadata calls.
            target = mountpoint / "nested/target"
            target.write_bytes(b"old")
            old = os.open(target, os.O_RDWR)
            try:
                os.rename(renamed, target)
                assert os.pread(old, 3, 0) == b"old"
                os.fchmod(old, 0o640)
                assert os.fstat(old).st_mode & 0o777 == 0o640
                assert os.pwrite(old, b"live", 0) == 4
                os.ftruncate(old, 2)
                assert os.pread(old, 4, 0) == b"li"
            finally:
                os.close(old)
            # Unlink a live descriptor; reads/writes must survive and reserved .fuse_hidden
            # names must not appear in listings.
            erased = mountpoint / "erased"
            erased.write_bytes(b"unlink")
            old = os.open(erased, os.O_RDWR)
            try:
                os.unlink(erased)
                assert not any(name.startswith(".fuse_hidden") for name in os.listdir(mountpoint))
                assert os.pread(old, 6, 0) == b"unlink"
                assert os.pwrite(old, b"still", 0) == 5
            finally:
                os.close(old)
            # Verify the final physical .enc mapping and that the known plaintext marker is
            # absent from its bytes.
            assert (backing / "nested/target.enc").exists()
            assert b"shared" not in (backing / "nested/target.enc").read_bytes()
        finally:
            mounted.close()
        # Remount separately with each recipient to prove either wrapped FEK grants
        # persisted read access.
        for recipient in (0, 1):
            mounted = Mount(sys.argv[1], backing, mountpoint, ["--mode", "read", "--private-key", str(root / f"private{recipient}.pem")])
            try:
                target = mountpoint / "nested/target"
                assert target.read_bytes() == expected
                # Read mode removes advertised write bits and rejects file writes, mkdir,
                # and unlink.
                assert not os.stat(target).st_mode & 0o222
                check_error(lambda: os.open(target, os.O_WRONLY), {errno.EROFS, errno.EACCES})
                check_error(lambda: os.mkdir(mountpoint / "denied"), {errno.EROFS, errno.EACCES})
                check_error(lambda: os.unlink(target), {errno.EROFS, errno.EACCES})
            finally:
                mounted.close()
        # An unmatched key still sees names but loses read permission and cannot obtain file
        # plaintext.
        mounted = Mount(sys.argv[1], backing, mountpoint, ["--mode", "read", "--private-key", str(root / "private2.pem")])
        try:
            target = mountpoint / "nested/target"
            assert "target" in os.listdir(mountpoint / "nested")
            assert not os.stat(target).st_mode & 0o444
            check_error(lambda: target.read_bytes(), {errno.ENOKEY, errno.EACCES})
        finally:
            mounted.close()
        # Flip a byte in the final GCM tag, just before the 40-byte trailer, while the
        # filesystem is unmounted.
        encrypted = backing / "nested/target.enc"
        with encrypted.open("r+b") as stream:
            stream.seek(-41, os.SEEK_END)
            value = stream.read(1)
            stream.seek(-1, os.SEEK_CUR)
            stream.write(bytes([value[0] ^ 1]))
        mounted = Mount(sys.argv[1], backing, mountpoint, ["--mode", "read", "--private-key", str(root / "private0.pem")])
        try:
            # A matching key must now receive EIO on content authentication, rather than
            # readable corrupted plaintext.
            check_error(lambda: (mountpoint / "nested/target").read_bytes(), {errno.EIO})
        finally:
            mounted.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
