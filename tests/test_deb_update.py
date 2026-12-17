import hashlib
import io
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from password_safe.application import InstallUpdate
from password_safe.updates import DEB_PACKAGE, Release, UpdateError
from utils.deb_update import APT_GET, DPKG, PKEXEC, DebUpdateInstaller
from utils.github_releases import LATEST_RELEASE_API, GitHubReleases
from utils.update_download import GitHubUpdateDownload


class DebUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tag = "v1.1.7"
        self.version = "1.1.7-1+ubuntu26.04"
        self.installer = DebUpdateInstaller(Path("/usr/lib/passwordsafe/passwordSafe").resolve(), "26.04", "amd64")
        self.artifact = Path("/tmp/fixture") / self.installer.artifact_name(self.tag)
        self.installed = "installed\t1.1.6-1+ubuntu26.04"
        self.candidate = f"{DEB_PACKAGE}\t{self.version}\tamd64"

    def test_selects_deb_only_when_executable_is_owned_by_package(self):
        with (
            patch("utils.deb_update._package_output", side_effect=[
                f"{DEB_PACKAGE}: {self.installer.executable}", "amd64",
            ]),
            patch("utils.deb_update.platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "26.04"}),
        ):
            self.assertEqual(DebUpdateInstaller.detect(self.installer.executable), self.installer)
        with patch("utils.deb_update._package_output", return_value="some-other-package: /tmp/passwordSafe"):
            self.assertIsNone(DebUpdateInstaller.detect(Path("/tmp/passwordSafe")))

    def test_public_name_is_stable_and_local_name_pins_version(self):
        for tag in ("v1.1.11", "v2.0.0"):
            self.assertEqual(self.installer.asset_name(tag), "passwordsafe-amd64.deb")
            self.assertEqual(self.installer.artifact_name(tag), f"{DEB_PACKAGE}_{tag[1:]}-1+ubuntu26.04_amd64.deb")
        for release, arch in (("24.04", "amd64"), ("26.04", "arm64"), ("", "")):
            with self.assertRaises(UpdateError):
                DebUpdateInstaller(self.installer.executable, release, arch).asset_name(self.tag)

    def test_release_metadata_selects_checksum_for_matching_deb_only(self):
        digest = hashlib.sha256(b"fixture package data").hexdigest()
        names = [self.artifact.name, "passwordsafe-amd64.deb", "passwordsafe-arm64.deb", "passwordSafe-linux-x86_64.tar.gz"]
        response = io.BytesIO(json.dumps({
            "draft": False, "prerelease": False, "tag_name": self.tag,
            "assets": [
                {"name": name, "size": 20, "state": "uploaded", "digest": f"sha256:{digest if index == 1 else '0' * 64}"}
                for index, name in enumerate(names)
            ],
        }).encode())
        response.geturl = lambda: LATEST_RELEASE_API
        with patch("utils.github_releases.urlopen", return_value=response):
            release = GitHubReleases(asset_name=self.installer.asset_name).latest_release()
        self.assertEqual(release.sha256, digest)

    def test_downloads_and_hash_checks_the_versioned_deb(self):
        content = b"fixture package data"
        response = io.BytesIO(content)
        response.headers = {"Content-Length": str(len(content))}
        release = Release(self.tag, "", True, hashlib.sha256(content).hexdigest())
        download = GitHubUpdateDownload(self.installer.asset_name)
        use_case = InstallUpdate("1.1.6", download, self.installer, artifact_name=self.installer.artifact_name)

        def verify_artifact(artifact):
            self.assertEqual(artifact.name, self.artifact.name)
            self.assertEqual(artifact.read_bytes(), content)

        with (
            patch.object(download, "_open", return_value=response) as open_asset,
            patch.object(DebUpdateInstaller, "schedule", side_effect=verify_artifact) as install,
        ):
            use_case.run(release, lambda *_: None)
            self.assertTrue(open_asset.call_args.args[0].endswith("/v1.1.7/passwordsafe-amd64.deb"))
            install.assert_called_once()

    def test_verified_candidate_invokes_polkit_and_restarts_after_installation(self):
        with (
            patch("utils.deb_update._package_output", side_effect=[
                self.candidate, self.installed, f"installed\t{self.version}",
            ]),
            patch("utils.deb_update.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run,
            patch("utils.deb_update.restart") as restart,
        ):
            self.installer.schedule(self.artifact)
        comparison, elevation = (call.args[0] for call in run.call_args_list)
        self.assertEqual(comparison, [DPKG, "--compare-versions", self.version, "gt", self.installed.split()[1]])
        self.assertEqual(elevation, [
            PKEXEC, "--disable-internal-agent", APT_GET, "--assume-yes", "--only-upgrade",
            "--no-remove", "--no-install-recommends", "install", str(self.artifact.resolve()),
        ])
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        restart.assert_called_once_with(self.installer.executable)

    def test_wrong_package_version_or_architecture_never_requests_privileges(self):
        for candidate in (
            self.candidate.replace(DEB_PACKAGE, "other-package"),
            self.candidate.replace("1.1.7", "1.1.8"),
            self.candidate.replace("amd64", "arm64"),
        ):
            with (
                self.subTest(candidate=candidate),
                patch("utils.deb_update._package_output", side_effect=[candidate, self.installed]),
                patch("utils.deb_update.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run,
                self.assertRaisesRegex(UpdateError, "не соответствует"),
            ):
                self.installer.schedule(self.artifact)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][0], DPKG)

    def test_declined_authorization_or_failed_apt_never_restarts(self):
        for code, error in ((126, "отменена"), (127, "не предоставила"), (100, "APT не смог")):
            with (
                self.subTest(code=code),
                patch("utils.deb_update._package_output", side_effect=[self.candidate, self.installed]),
                patch("utils.deb_update.subprocess.run", side_effect=[
                    subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], code),
                ]),
                patch("utils.deb_update.restart") as restart,
                self.assertRaisesRegex(UpdateError, error),
            ):
                self.installer.schedule(self.artifact)
            restart.assert_not_called()
