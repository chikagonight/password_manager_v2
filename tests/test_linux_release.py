import json
import unittest
from unittest.mock import patch

from password_safe.updates import Release, UpdateChecker, UpdateError
from tests.test_updates import ReleaseResponse
from utils.github_releases import GitHubReleases

LINUX_ARCHIVE = "passwordSafe-linux-x86_64.tar.gz"
API_URL = "https://api.github.com/repos/chikagonight/password_manager_v2/releases/latest"


class LinuxReleaseTests(unittest.TestCase):
    def test_linux_update_accepts_linux_archive_without_windows_installer(self):
        data = {
            "tag_name": "v2.0.0", "draft": False, "prerelease": False,
            "assets": [{"name": LINUX_ARCHIVE, "state": "uploaded", "size": 100}],
        }
        with patch("utils.github_releases.urlopen", return_value=ReleaseResponse(json.dumps(data).encode(), API_URL)):
            source = GitHubReleases(asset_name=LINUX_ARCHIVE)
            result = UpdateChecker("1.1.0", source.latest_release, asset_name=LINUX_ARCHIVE).check()
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual("v2.0.0", result.tag)

    def test_linux_update_reports_missing_linux_archive(self):
        release = Release("v2.0.0", "https://example.test/", False)
        with self.assertRaisesRegex(UpdateError, LINUX_ARCHIVE):
            UpdateChecker("1.1.0", lambda: release, asset_name=LINUX_ARCHIVE).check()

    def test_linux_source_does_not_accept_windows_asset(self):
        data = {
            "tag_name": "v2.0.0", "draft": False, "prerelease": False,
            "assets": [{"name": "passwordSafe-Setup.exe", "state": "uploaded", "size": 100}],
        }
        with patch("utils.github_releases.urlopen", return_value=ReleaseResponse(json.dumps(data).encode(), API_URL)):
            self.assertFalse(GitHubReleases(asset_name=LINUX_ARCHIVE).latest_release().has_installer)
