"""Use cases: own session state and coordinate the outbound ports."""

import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import RLock

from models import PasswordRecord, utc_now
from password_safe.domain import (
    MAX_GENERATED_PASSWORD_LENGTH,
    MIN_GENERATED_PASSWORD_LENGTH,
    ValidationError,
    normalize_settings,
    normalize_web_url,
    record_fields,
    validate_master_password,
    validate_pegboard_extension_id,
    web_origin,
)
from password_safe.ports import (
    CsvImportData,
    CsvWriter,
    ExportRecordsError,
    ImportRecordsError,
    LegacyRecordsPort,
    LegacySnapshot,
    MigrationIncomplete,
    PasswordChangeResult,
    PegboardRegistrationPlan,
    PegboardRegistryPort,
    ProgressCallback,
    SettingsPort,
    UpdateDownloadPort,
    UpdateInstallPort,
    VaultError,
    VaultLockedError,
    VaultPort,
)
from password_safe.updates import Release, UpdateError, version_key

MAX_EXTERNAL_RECORDS = 32
MAX_VAULT_PAGE_SIZE = 100


class RegisterPegboard:
    def __init__(self, registry: PegboardRegistryPort, default_profile: Path):
        self._registry = registry
        self.default_profile = default_profile

    def prepare(self, chrome_data: str, extension_id: str) -> PegboardRegistrationPlan:
        validate_pegboard_extension_id(extension_id)
        try:
            profile = Path(chrome_data).expanduser() if chrome_data else self.default_profile
        except RuntimeError:
            raise ValidationError("Не удалось определить домашний каталог в указанном пути.") from None
        if not profile.is_absolute():
            raise ValidationError("Укажите абсолютный путь к каталогу данных Chrome.")
        return self._registry.inspect(profile, extension_id)

    def register(self, plan: PegboardRegistrationPlan, *, replace_existing: bool = False) -> bool:
        if plan.matches:
            return False
        if plan.revision is not None and not replace_existing:
            raise ValidationError("Подтвердите замену существующей регистрации.")
        self._registry.write(plan)
        return True


@dataclass(frozen=True, slots=True)
class ExternalClient:
    name: str
    key: bytes = field(repr=False)
    records: dict[str, tuple[str, str, int]] | None = field(repr=False)

    @property
    def full_vault(self) -> bool:
        return self.records is None


class InstallUpdate:
    def __init__(
        self, current_version: str, download: UpdateDownloadPort, installer: UpdateInstallPort,
        *, artifact_name: Callable[[str], str] | None = None,
    ):
        self._current_version = current_version
        self._download = download
        self._installer = installer
        self._artifact_name = artifact_name

    def run(self, release: Release, progress: ProgressCallback) -> None:
        if version_key(release.tag) <= version_key(self._current_version):
            raise UpdateError("Можно установить только более новую версию.")
        if not release.has_installer or not release.sha256:
            raise UpdateError("В метаданных сборки отсутствует контрольная сумма SHA-256.")
        with self._download.workspace() as workspace:
            artifact = workspace / (self._artifact_name(release.tag) if self._artifact_name else "download")
            self._download.download(release.tag, release.sha256, artifact, progress)
            progress(0, 0, "Подготовка установки…")
            self._installer.schedule(artifact)


class PasswordSafe:
    def __init__(
        self, *, vault: VaultPort, settings: SettingsPort, legacy: LegacyRecordsPort, migration_backup: Path,
        csv_reader: Callable[[Path, ProgressCallback | None], CsvImportData],
        csv_writer: CsvWriter,
        browser: Callable[[str], None], generator: Callable[[int | str], str | None],
    ):
        self._vault = vault
        self._settings = settings
        self._legacy = legacy
        self._migration_backup = migration_backup
        self._read_csv = csv_reader
        self._write_csv = csv_writer
        self._browser = browser
        self._generate = generator
        self.settings = settings.load()
        self._records: list[PasswordRecord] = []
        self._external_lock = RLock()
        self._external_clients: dict[str, ExternalClient] = {}
        self._external_paused = False

    @property
    def is_locked(self) -> bool:
        return not self._vault.is_unlocked

    @property
    def vault_exists(self) -> bool:
        return self._vault.exists

    @property
    def has_automatic_backup(self) -> bool:
        return self._vault.has_automatic_backup

    @property
    def suggested_legacy_source(self) -> Path | None:
        return self._legacy.suggested_source()

    @property
    def has_legacy_records(self) -> bool:
        return self.suggested_legacy_source is not None

    def create_vault(
        self, master_password: str, repeat_password: str, *, migrate_legacy: bool = False,
        legacy_source: Path | None = None,
    ) -> int:
        validate_master_password(master_password, repeat_password)
        if migrate_legacy and legacy_source is None:
            legacy_source = self.suggested_legacy_source
            if legacy_source is None:
                raise ValidationError("Файл старых записей не найден")
        snapshot = self._read_legacy(legacy_source) if legacy_source is not None else None
        self._records = self._vault.create(master_password, snapshot.records if snapshot else ())
        if snapshot is not None:
            try:
                self._finish_migration(snapshot, master_password)
            except (VaultError, OSError, ValidationError) as exc:
                raise MigrationIncomplete(
                    "Хранилище создано, но миграция не завершена. Исходный файл сохранён. "
                    "До редактирования записей выберите «Завершить миграцию» в настройках."
                ) from exc
        return len(self._records)

    def finish_legacy_migration(self, source: Path, master_password: str) -> None:
        self._require_unlocked()
        self._finish_migration(self._read_legacy(source), master_password)

    def _read_legacy(self, source: Path) -> LegacySnapshot:
        snapshot = self._legacy.load(source)
        normalized = []
        for number, record in enumerate(snapshot.records, start=1):
            try:
                name, service, login, url = record_fields(
                    record.record_name, record.service_name, record.login, record.password, record.password,
                    record.url_link_service,
                )
            except ValidationError as exc:
                raise ValidationError(f"Запись №{number}: {exc}; миграция отменена") from None
            normalized.append(replace(record, record_name=name, service_name=service, login=login, url_link_service=url))
        return replace(snapshot, records=tuple(normalized))

    def _finish_migration(self, snapshot: LegacySnapshot, master_password: str) -> None:
        # Missing timestamps in the old format are generated when it is read.
        def without_timestamps(records):
            return [replace(record, created_at="", updated_at="") for record in records]

        if without_timestamps(snapshot.records) != without_timestamps(self._records):
            raise ValidationError("Старые записи не совпадают с хранилищем. Исходный файл не удалён.")
        copy = self._vault.create_backup(self._migration_backup)
        if self._vault.verify_backup(copy, master_password) != self._records:
            raise VaultError("Данные резервной копии не совпадают с хранилищем. Исходный файл не удалён.")
        self._legacy.remove(snapshot)

    def unlock(self, master_password: str) -> int:
        if not master_password:
            raise ValidationError("Введите мастер-пароль")
        self._records = self._vault.unlock(master_password)
        return len(self._records)

    def lock(self) -> None:
        with self._external_lock:
            self._external_clients.clear()
            self._vault.lock()
            self._clear_records()

    def external_record_choices(self) -> list[tuple[str, str, str, str]]:
        self._require_unlocked()
        choices = []
        for record in self._records:
            with suppress(ValidationError):
                web_origin(record.url_link_service)
                choices.append((record.id, record.record_name, record.login, record.url_link_service))
        return choices

    def create_external_key(
        self, name: str, record_ids: tuple[str, ...] = (), *, full_vault: bool = False,
    ) -> str:
        with self._external_lock:
            self._require_external_access()
            name = name.strip()
            if not name or len(name) > 80:
                raise ValidationError("Укажите название приложения длиной до 80 символов")
            records = None
            if not full_vault:
                if not 1 <= len(record_ids) <= MAX_EXTERNAL_RECORDS:
                    raise ValidationError(f"Выберите от 1 до {MAX_EXTERNAL_RECORDS} записей")
                records = {
                    record_id: web_origin(self._find_record(record_id).url_link_service)
                    for record_id in record_ids
                }
            client_id = secrets.token_hex(16)
            key = secrets.token_bytes(32)
            self._external_clients[client_id] = ExternalClient(name, key, records)
            return f"{client_id}.{key.hex()}"

    def external_clients(self) -> list[tuple[str, str, bool]]:
        with self._external_lock:
            return [
                (client_id, client.name, client.full_vault)
                for client_id, client in self._external_clients.items()
            ]

    def revoke_external_key(self, client_id: str) -> None:
        with self._external_lock:
            self._external_clients.pop(client_id, None)

    def pause_external_access(self, paused: bool) -> None:
        with self._external_lock:
            self._external_paused = paused

    def external_key_for(self, client_id: str) -> bytes:
        with self._external_lock:
            if self.is_locked or self._external_paused or not self.settings["external_api_enabled"]:
                return b""
            client = self._external_clients.get(client_id)
            return client.key if client else b""

    @contextmanager
    def external_read(
        self, client_id: str, site: str | None, record_id: str | None,
    ) -> Iterator[dict[str, object] | None]:
        # Hold the same guard through the bounded response write and session state changes.
        with self._external_lock:
            client = self._require_external_client(client_id)
            if site is None:
                if not client.full_vault:
                    raise PermissionError
                record = next((record for record in self._records if record.id == record_id), None)
                yield {"password": record.password} if record else None
                return
            origin = web_origin(site)
            matches = []
            for record in self._records:
                if client.records is not None and client.records.get(record.id) != origin:
                    continue
                with suppress(ValidationError):
                    if web_origin(record.url_link_service) == origin:
                        matches.append(record)
            if record_id is None:
                yield {"records": [
                    {"id": record.id, "name": record.record_name, "login": record.login}
                    for record in matches
                ]}
            else:
                record = next((record for record in matches if record.id == record_id), None)
                yield {"password": record.password} if record else None

    @contextmanager
    def external_vault_page(
        self, client_id: str, offset: int, limit: int, include_passwords: bool,
    ) -> Iterator[dict[str, object]]:
        with self._external_lock:
            if not self._require_external_client(client_id).full_vault:
                raise PermissionError
            if (
                type(offset) is not int or offset < 0
                or type(limit) is not int or not 1 <= limit <= MAX_VAULT_PAGE_SIZE
                or type(include_passwords) is not bool
            ):
                raise ValidationError("Некорректные параметры страницы хранилища")
            end = offset + limit
            records = []
            for record in self._records[offset:end]:
                item = {
                    "id": record.id, "name": record.record_name,
                    "login": record.login, "site": record.url_link_service,
                }
                if include_passwords:
                    item["password"] = record.password
                records.append(item)
            yield {"records": records, "next_offset": end if end < len(self._records) else None}

    def _require_external_client(self, client_id: str) -> ExternalClient:
        self._require_external_access()
        client = self._external_clients.get(client_id)
        if client is None:
            raise PermissionError
        return client

    def _require_external_access(self) -> None:
        self._require_unlocked()
        if self._external_paused or not self.settings["external_api_enabled"]:
            raise PermissionError

    def _clear_records(self) -> None:
        for record in self._records:
            record.password = record.note = ""
        self._records.clear()

    @property
    def record_count(self) -> int:
        self._require_unlocked()
        return len(self._records)

    def get_records(self, query: str = "") -> list[PasswordRecord]:
        self._require_unlocked()
        normalized = query.strip().casefold()
        return [
            replace(record) for record in self._records
            if not normalized or normalized in " ".join((record.record_name, record.service_name, record.login,
                                                          record.url_link_service, record.note)).casefold()
        ]

    def _find_record(self, record_id: str) -> PasswordRecord:
        self._require_unlocked()
        for record in self._records:
            if record.id == str(record_id):
                return record
        raise ValidationError("Запись не найдена")

    def get_record(self, record_id: str) -> PasswordRecord:
        return replace(self._find_record(record_id))

    def save_record(
        self, record_name: str, service_name: str, login: str, password: str, repeat_password: str,
        url_link_service: str = "", note: str = "",
    ) -> PasswordRecord:
        self._require_unlocked()
        name, service, user, url = record_fields(
            record_name, service_name, login, password, repeat_password, url_link_service
        )
        record = PasswordRecord.create(
            record_name=name, service_name=service, login=user, password=password, url_link_service=url, note=note,
        )
        self._commit([record, *self._records])
        return replace(record)

    def update_record(
        self, record_id: str, *, record_name: str, service_name: str, login: str, password: str, repeat_password: str,
        url_link_service: str = "", note: str = "",
    ) -> PasswordRecord:
        previous = self._find_record(record_id)
        name, service, user, url = record_fields(
            record_name, service_name, login, password, repeat_password, url_link_service
        )
        record = replace(
            previous, record_name=name, service_name=service, login=user, password=password, url_link_service=url,
            note=note.strip(), updated_at=utc_now(),
        )
        self._commit([record if item is previous else item for item in self._records])
        return replace(record)

    def delete_record(self, record_id: str) -> bool:
        removed = self._find_record(record_id)
        self._commit([record for record in self._records if record is not removed])
        return True

    def _commit(self, candidate: list[PasswordRecord]) -> None:
        self._vault.save(candidate)
        with self._external_lock:
            self._records = candidate

    def password_generate(self, length_password: int | str) -> str:
        generated = self._generate(length_password)
        if not generated:
            raise ValidationError(
                f"Длина генерируемого пароля должна быть от {MIN_GENERATED_PASSWORD_LENGTH} "
                f"до {MAX_GENERATED_PASSWORD_LENGTH} символов"
            )
        return generated

    def import_records_from_csv(
        self, path_to_file: Path | str, progress_callback: ProgressCallback | None = None,
    ) -> int:
        self._require_unlocked()
        csv_data = self._read_csv(Path(path_to_file), progress_callback)
        total = len(csv_data.rows)
        phase = f"Проверка: {csv_data.source_format}"
        if progress_callback:
            progress_callback(0, total, phase)
        imported: list[PasswordRecord] = []
        progress_step = max(1, total // 100)
        for number, row in enumerate(csv_data.rows, start=1):
            password = row["password"]
            try:
                name, service, login, url = record_fields(
                    row["record_name"], row["service_name"], row["login"], password, password, row["url_link_service"],
                )
            except ValidationError as exc:
                raise ImportRecordsError(f"Импорт отменён: запись №{number}: {exc}") from None
            imported.append(PasswordRecord.create(
                record_name=name, service_name=service, login=login, password=password, url_link_service=url,
                note=row["note"],
            ))
            if progress_callback and (number == total or number % progress_step == 0):
                progress_callback(number, total, phase)
        if progress_callback:
            progress_callback(total, total, "Шифрование и сохранение")
        self._commit([*imported, *self._records])
        return len(imported)

    def export_records_to_csv(self, destination: Path | str) -> int:
        records = self.get_records()
        if not records:
            raise ExportRecordsError("В хранилище нет записей для экспорта")
        self._write_csv(Path(destination), records)
        return len(records)

    def export_encrypted_backup(self, destination: Path | str) -> Path:
        self._require_unlocked()
        return self._vault.create_backup(Path(destination))

    def restore_encrypted_backup(
        self, source: Path | str | None, master_password: str, *, replace_existing: bool = True,
    ) -> None:
        if not master_password:
            raise ValidationError("Введите мастер-пароль резервной копии")
        with self._external_lock:
            self._vault.restore_backup(
                master_password, Path(source) if source is not None else None, replace_existing=replace_existing,
            )
            self._external_clients.clear()
            self._clear_records()

    def change_master_password(
        self, current_password: str, new_password: str, repeat_password: str,
    ) -> PasswordChangeResult:
        self._require_unlocked()
        validate_master_password(new_password, repeat_password)
        return self._vault.change_master_password(current_password, new_password, self._records)

    def save_setting(self, key: str, value: object) -> None:
        if key not in self.settings:
            raise ValidationError("Неизвестная настройка")
        settings = normalize_settings(self.settings | {key: value})
        if type(value) is not type(settings[key]) or value != settings[key]:
            raise ValidationError("Недопустимое значение настройки")
        self._settings.save_all(settings)
        with self._external_lock:
            self.settings = settings
            if not settings["external_api_enabled"]:
                self._external_clients.clear()

    def open_url(self, value: str) -> None:
        url = normalize_web_url(value)
        if url:
            self._browser(url)

    def _require_unlocked(self) -> None:
        if self.is_locked:
            raise VaultLockedError("Хранилище заблокировано")
