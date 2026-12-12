"""Compare the installed version with a release supplied by an adapter."""

import re
from collections.abc import Callable
from dataclasses import dataclass

SETUP_FILENAME = "passwordSafe-Setup.exe"
LINUX_FILENAME = "passwordSafe-linux-x86_64.tar.gz"
DEB_PACKAGE = "passwordsafe-chikagonight"
VERSION_PATTERN = re.compile(r"v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


class UpdateError(Exception):
    """A safe, user-displayable update check failure."""


@dataclass(frozen=True, slots=True)
class Release:
    tag: str
    page_url: str
    has_installer: bool
    sha256: str | None = None


def version_key(value: str) -> tuple[int, int, int]:
    match = VERSION_PATTERN.fullmatch(value)
    if not match:
        raise UpdateError("Не удалось распознать версию. Ожидается формат vMAJOR.MINOR.PATCH.")
    return int(match[1]), int(match[2]), int(match[3])


class UpdateChecker:
    def __init__(self, current_version: str, latest_release: Callable[[], Release], *, asset_name: str = SETUP_FILENAME):
        self._current_version = current_version
        self._latest_release = latest_release
        self._asset_name = asset_name

    def check(self) -> Release | None:
        release = self._latest_release()
        if version_key(release.tag) <= version_key(self._current_version):
            return None
        if not release.has_installer:
            raise UpdateError(f"В новом релизе нет файла установки {self._asset_name}.")
        return release
