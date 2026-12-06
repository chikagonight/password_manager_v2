import hashlib
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from password_safe.application import InstallUpdate
from password_safe.updates import LINUX_FILENAME, Release, UpdateError
from utils.desktop_update import apply_linux_update, executable_revision, extract_linux_release, restart
from utils.update_download import GitHubUpdateDownload


class Response(io.BytesIO):
    def __init__(self, value: bytes):
        super().__init__(value)
        self.headers = {"Content-Length": str(len(value))}


class CheckedUpdateTests(unittest.TestCase):
    def setUp(self):
        self.source = GitHubUpdateDownload(LINUX_FILENAME)
        self.tag = "v2.0.0"
        self.artifact = b"example release archive"
        self.digest = hashlib.sha256(self.artifact).hexdigest()

    def test_only_verified_downloads_reach_installer(self):
        def check_installer(artifact):
            self.assertEqual(self.artifact, artifact.read_bytes())

        release = Release(self.tag, "", True, self.digest)
        with (
            patch.object(self.source, "_open", return_value=Response(self.artifact)),
            patch("utils.desktop_update.DesktopUpdateInstaller.schedule", side_effect=check_installer) as install,
        ):
            from utils.desktop_update import DesktopUpdateInstaller

            use_case = InstallUpdate("1.0.0", self.source, DesktopUpdateInstaller(Path(sys.executable)))
            use_case.run(release, lambda *_: None)
            install.assert_called_once()
            self.assertFalse(install.call_args.args[0].exists())

    def test_tampering_is_rejected(self):
        with (
            self.source.workspace() as workspace,
            patch.object(self.source, "_open", return_value=Response(self.artifact + b"!")),
            self.assertRaisesRegex(UpdateError, "SHA-256"),
        ):
            self.source.download(self.tag, self.digest, workspace / "download", lambda *_: None)

    def test_missing_digest_and_downgrade_do_not_download(self):
        from utils.desktop_update import DesktopUpdateInstaller

        use_case = InstallUpdate("2.0.0", self.source, DesktopUpdateInstaller(Path(sys.executable)))
        with patch.object(self.source, "download") as download:
            for release in (Release("v3.0.0", "", True), Release("v1.0.0", "", True, self.digest)):
                with self.assertRaises(UpdateError):
                    use_case.run(release, lambda *_: None)
            download.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Linux directory exchange")
class LinuxUpdateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stage = self.root / ".passwordSafe-update-test"
        self.stage.mkdir()
        self.target = self.root / "installed"
        self.executable = self.make_app(self.target, b"old")

    @staticmethod
    def make_app(directory, contents):
        (directory / "_internal").mkdir(parents=True)
        executable = directory / "passwordSafe"
        executable.write_bytes(contents)
        executable.chmod(0o755)
        return executable

    def test_extracts_regular_entries_and_internal_relative_links(self):
        source = self.root / "payload"
        executable = self.make_app(source / "passwordSafe", b"new")
        library = executable.parent / "_internal" / "library.so"
        library.write_bytes(b"fixture")
        library.with_suffix(".alias").symlink_to(library.name)
        archive = self.root / "archive.tar.gz"
        with tarfile.open(archive, "w:gz") as file:
            file.add(executable.parent, arcname="passwordSafe")
        prepared = extract_linux_release(archive, self.stage)
        self.assertEqual(b"new", (prepared / "passwordSafe").read_bytes())
        self.assertEqual(b"fixture", (prepared / "_internal/library.alias").read_bytes())

    def test_rejects_archive_entries_outside_app(self):
        archive = self.root / "archive.tar.gz"
        with tarfile.open(archive, "w:gz") as file:
            file.addfile(tarfile.TarInfo("passwordSafe/../../outside"))
        with self.assertRaises(UpdateError):
            extract_linux_release(archive, self.stage)
        self.assertFalse((self.root / "outside").exists())

    def test_restart_requires_confirmation_from_the_new_process(self):
        launcher = self.root / "launch"
        launcher.write_text(
            '#!/bin/sh\ntouch "$PASSWORD_SAFE_UPDATE_READY"\n',
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        processes = []
        popen = subprocess.Popen

        def remember_process(*args, **kwargs):
            process = popen(*args, **kwargs)
            processes.append(process)
            return process

        with patch("utils.desktop_update.subprocess.Popen", side_effect=remember_process):
            restart(launcher)
            processes[0].wait(timeout=10)
        launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        with self.assertRaisesRegex(UpdateError, "открыть окно"):
            restart(launcher)

    def test_apply_and_rollback_on_early_start_failure(self):
        for fail in (True, False):
            with self.subTest(fail=fail):
                self.stage.mkdir(exist_ok=True)
                previous = self.make_app(self.stage / "passwordSafe", b"new")
                revision = executable_revision(self.executable)
                parent = subprocess.Popen([sys.executable, "-c", "pass"])
                try:
                    with (
                        patch("utils.desktop_update.os.chdir"),
                        patch("utils.desktop_update.restart", side_effect=UpdateError("failed") if fail else None),
                    ):
                        if fail:
                            with self.assertRaisesRegex(UpdateError, "Восстановлена"):
                                apply_linux_update(self.executable, parent.pid, self.stage, revision)
                        else:
                            apply_linux_update(self.executable, parent.pid, self.stage, revision)
                finally:
                    parent.wait(timeout=10)
                self.assertEqual(b"old" if fail else b"new", self.executable.read_bytes())
                if fail:
                    self.assertFalse(self.stage.exists())
                else:
                    self.assertEqual(b"old", previous.read_bytes())
