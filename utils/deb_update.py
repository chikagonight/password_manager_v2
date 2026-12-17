"""Use Ubuntu's graphical Polkit agent to upgrade a verified local DEB."""

import platform
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from password_safe.updates import DEB_PACKAGE, UpdateError, version_key
from utils.desktop_update import launch_environment, restart

DPKG_QUERY = "/usr/bin/dpkg-query"
DPKG_DEB = "/usr/bin/dpkg-deb"
DPKG = "/usr/bin/dpkg"
PKEXEC = "/usr/bin/pkexec"
APT_GET = "/usr/bin/apt-get"


def _package_output(*args: str) -> str:
    return subprocess.check_output(
        args, text=True, stderr=subprocess.DEVNULL, timeout=5, env=launch_environment(),
    ).strip()


@dataclass(frozen=True, slots=True)
class DebUpdateInstaller:
    executable: Path
    ubuntu_release: str
    architecture: str

    @classmethod
    def detect(cls, executable: Path) -> DebUpdateInstaller | None:
        executable = executable.resolve()
        try:
            owner = _package_output(DPKG_QUERY, "--search", str(executable))
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        if owner != f"{DEB_PACKAGE}: {executable}":
            return None
        try:
            os_release = platform.freedesktop_os_release()
            architecture = _package_output(DPKG_QUERY, "--show", "--showformat=${Architecture}", DEB_PACKAGE)
        except (OSError, ValueError, subprocess.SubprocessError):
            return cls(executable, "", "")
        release = os_release.get("VERSION_ID", "")
        if os_release.get("ID") != "ubuntu" or not re.fullmatch(r"[0-9]{2}\.[0-9]{2}", release):
            release = ""
        if not re.fullmatch(r"[a-z0-9]+", architecture):
            architecture = ""
        return cls(executable, release, architecture)

    def asset_name(self, tag: str) -> str:
        version_key(tag)
        if (self.ubuntu_release, self.architecture) != ("26.04", "amd64"):
            raise UpdateError("Пакет обновления доступен только для Ubuntu 26.04 amd64.")
        return "passwordsafe-amd64.deb"

    def artifact_name(self, tag: str) -> str:
        # Keep the expected version locally for the dpkg metadata check before Polkit.
        self.asset_name(tag)
        return f"{DEB_PACKAGE}_{tag.removeprefix('v')}-1+ubuntu{self.ubuntu_release}_{self.architecture}.deb"

    def schedule(self, artifact: Path) -> None:
        try:
            candidate = _package_output(
                DPKG_DEB, "--show", "--showformat=${Package}\t${Version}\t${Architecture}", str(artifact),
            )
            package, version, architecture = candidate.split("\t")
            installed = _package_output(
                DPKG_QUERY, "--show", "--showformat=${db:Status-Status}\t${Version}", DEB_PACKAGE,
            )
            status, installed_version = installed.split("\t")
            newer = subprocess.run(
                [DPKG, "--compare-versions", version, "gt", installed_version],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, env=launch_environment(), check=False,
            ).returncode == 0
        except (OSError, ValueError, subprocess.SubprocessError):
            raise UpdateError("Не удалось проверить метаданные DEB-пакета.") from None
        if (
            package != DEB_PACKAGE or architecture != self.architecture
            or artifact.name != f"{package}_{version}_{architecture}.deb"
            or status != "installed" or not newer
        ):
            raise UpdateError("DEB-пакет не соответствует установленному приложению или версии обновления.")
        try:
            result = subprocess.run(
                [
                    PKEXEC, "--disable-internal-agent", APT_GET, "--assume-yes", "--only-upgrade",
                    "--no-remove", "--no-install-recommends", "install", str(artifact.resolve()),
                ],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=launch_environment(), check=False,
            )
        except OSError:
            raise UpdateError("Не удалось открыть системный запрос прав. Проверьте наличие Polkit (pkexec).") from None
        if result.returncode == 126:
            raise UpdateError("Установка отменена в окне подтверждения прав.")
        if result.returncode == 127:
            raise UpdateError("Ubuntu не предоставила права для установки. Проверьте системный агент Polkit.")
        if result.returncode:
            raise UpdateError("APT не смог обновить пакет. Проверьте, не выполняется ли другая установка.")
        try:
            confirmed = _package_output(
                DPKG_QUERY, "--show", "--showformat=${db:Status-Status}\t${Version}", DEB_PACKAGE,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            raise UpdateError("APT завершился, но не удалось проверить установленную версию.") from None
        if confirmed != f"installed\t{version}":
            raise UpdateError("APT завершился, но ожидаемая версия пакета не установлена.")
        try:
            restart(self.executable)
        except (OSError, UpdateError):
            raise UpdateError("Пакет обновлён. Закройте приложение и запустите новую версию из меню Ubuntu.") from None
