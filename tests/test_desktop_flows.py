import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tkinter import TclError, font, ttk
from unittest.mock import Mock, patch

from password_manager_app import PasswordManagerApp
from password_manager_ui import Ui
from password_safe.application import RegisterPegboard
from password_safe.ports import PasswordChangeResult
from password_safe.updates import Release, UpdateChecker, UpdateError
from password_safe.version import APP_VERSION
from record_window import RecordWindow
from tests.test_vault_store import MASTER_PASSWORD, make_record
from utils.external_api_ui import ExternalApiWindow
from utils.local_api import LocalApiServer
from utils.local_api_client import read_records, read_vault_records
from utils.vault_store import VaultStore


@unittest.skipUnless(os.environ.get("PASSWORD_SAFE_GUI_SMOKE") == "1", "requires a desktop display")
class DesktopRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.open_browser = Mock()
        self.app = PasswordManagerApp(
            data_dir=directory, legacy_records_path=directory / "records.json", browser=self.open_browser,
        )
        backup = VaultStore(self.app.store.backup_path)
        backup.create(MASTER_PASSWORD, [make_record()])
        backup.lock()
        self.backup = backup.path
        self.original = self.backup.read_bytes()
        self.directory_entries = set(directory.iterdir())
        self.release_source = Mock()
        self.releases_url = "https://example.test/releases"
        self.ui = Ui(
            self.app,
            check_updates=UpdateChecker(APP_VERSION, self.release_source).check,
            releases_url=self.releases_url,
        )
        self.ui.withdraw()
        self.addCleanup(self.ui.on_close)

    @unittest.skipUnless(getattr(ssl, "HAS_PSK", False), "requires OpenSSL PSK")
    def test_external_api_settings_control_the_listener_and_session_key(self):
        api = LocalApiServer(self.app, port=0)
        self.addCleanup(api.stop)
        self.ui._local_api = api
        self.app.create_vault(MASTER_PASSWORD, MASTER_PASSWORD)
        record = self.app.save_record("Demo", "", "", "", "", "https://example.test")
        self.ui.create_main_ui()
        self.assertIsNone(api.port)
        self.ui._api_switch.toggle()
        self.assertIsNotNone(api.port)
        self.ui._open_external_api_window()
        window = self.ui._external_api_window
        window._name.insert(0, "Demo client")
        window._records.selection_set(record.id)
        window._generate()
        key = window._key.get()
        status, response = read_records(key, "https://example.test", port=api.port)
        self.assertEqual(status, 200)
        self.assertEqual(response["records"][0]["id"], record.id)
        self.assertEqual(read_vault_records(key, port=api.port)[0], 403)

        window._full_vault.toggle()
        window._generate()
        full_key = window._key.get()
        status, response = read_vault_records(full_key, include_passwords=True, port=api.port)
        self.assertEqual(status, 200)
        self.assertEqual(response["records"][0]["id"], record.id)
        self.assertIn("password", response["records"][0])
        self.ui.lock_now()
        self.assertIsNone(api.port)
        self.assertFalse(window.winfo_exists())
        self.assertFalse(self.app.external_clients())

    @unittest.skipUnless(sys.platform == "linux", "Google Chrome registration is Linux-only")
    def test_pegboard_can_register_with_local_api_disabled(self):
        from utils.chrome_native_messaging import ChromeNativeMessagingRegistry

        profile = self.app.data_dir / "custom Chrome data"
        registration = RegisterPegboard(ChromeNativeMessagingRegistry(Path(sys.executable)), profile)
        self.ui._register_pegboard = registration
        self.ui._local_api = LocalApiServer(self.app, port=0)
        self.app.create_vault(MASTER_PASSWORD, MASTER_PASSWORD)
        self.ui.create_main_ui()
        self.ui._api_button.invoke()
        external = self.ui._external_api_window
        self.assertEqual(external._generate_button.cget("state"), "disabled")
        for button in external._endpoint.master.winfo_children():
            if button.cget("text") == "Подключить Pegboard":
                button.invoke()
                break
        dialog = external._pegboard_window
        dialog._extension_id.insert(0, "a" * 32)
        with patch("utils.external_api_ui.messagebox.showinfo") as info:
            dialog._register_host()
            self.assertEqual(info.call_args.args[1], "Хост зарегистрирован")
            dialog._register_host()
            self.assertEqual(info.call_args.args[1], "Уже зарегистрировано")
        dialog._extension_id.delete(0, "end")
        dialog._extension_id.insert(0, "b" * 32)
        with patch("utils.external_api_ui.messagebox.askyesno", return_value=False) as confirm:
            dialog._register_host()
        confirm.assert_called_once()
        self.assertTrue(registration.prepare("", "a" * 32).matches)
        self.assertIsNone(self.ui._local_api.port)

    def test_external_app_tables_fit_the_text_at_high_dpi(self):
        self.ui.tk.call("tk", "scaling", 192 / 72)
        table_font = font.Font(root=self.ui, font="TkDefaultFont")
        table_font.configure(size=11)
        ttk.Style(self.ui).configure("Treeview", font=table_font)
        self.app.create_vault(MASTER_PASSWORD, MASTER_PASSWORD)
        self.app.save_record("Первая запись", "", "", "", "", "https://first.example.test")
        self.app.save_record("Вторая запись", "", "", "", "", "https://second.example.test")
        self.app.save_setting("external_api_enabled", True)
        self.app.create_external_key("Первое приложение", full_vault=True)
        self.app.create_external_key("Второе приложение", full_vault=True)
        self.ui.deiconify()
        window = ExternalApiWindow(self.ui, self.app, "https://127.0.0.1:37651", Mock())
        self.addCleanup(window.destroy)
        window.update()

        for table in (window._records, window._clients):
            with self.subTest(table=table):
                first, second = table.get_children()
                _, first_y, _, row_height = table.bbox(first)
                _, second_y, _, _ = table.bbox(second)
                self.assertGreater(row_height, table_font.metrics("linespace"))
                self.assertEqual(second_y - first_y, row_height)

    @staticmethod
    def _buttons(widget):
        for child in widget.winfo_children():
            if "Button" in type(child).__name__:
                yield child
            yield from DesktopRecoveryTests._buttons(child)

    def _button(self, text):
        matches = [widget for widget in self._buttons(self.ui) if widget.cget("text") == text]
        self.assertEqual(1, len(matches), f"Ожидалась одна кнопка «{text}»")
        return matches[0]

    def test_restore_automatic_backup_without_existing_vault(self):
        with (
            patch("password_manager_ui.messagebox.showinfo"),
            patch("password_manager_ui.simpledialog.askstring", return_value=MASTER_PASSWORD),
        ):
            self._button("Восстановить автоматическую копию").invoke()
        self.assertTrue(self.app.vault_exists)
        self.assertTrue(self.app.is_locked)
        self._button("Разблокировать")
        self.assertTrue(self.original == self.backup.read_bytes())

    def test_wrong_password_does_not_create_working_file(self):
        with (
            patch("password_manager_ui.messagebox.showerror") as error,
            patch("password_manager_ui.filedialog.askopenfilename", return_value=str(self.backup)),
            patch("password_manager_ui.simpledialog.askstring", return_value="incorrect credential"),
        ):
            self._button("Выбрать резервную копию…").invoke()
        error.assert_called_once()
        self.assertFalse(self.app.vault_exists)
        self.assertTrue(self.original == self.backup.read_bytes())
        self.assertEqual(self.directory_entries, set(self.backup.parent.iterdir()))

    def test_cancel_selection_does_not_create_working_file(self):
        with patch("password_manager_ui.filedialog.askopenfilename", return_value=""):
            self._button("Выбрать резервную копию…").invoke()
        self.assertFalse(self.app.vault_exists)
        self.assertTrue(self.original == self.backup.read_bytes())
        self.assertEqual(self.directory_entries, set(self.backup.parent.iterdir()))

    def test_exported_backup_reopens_to_main_screen_with_correct_password(self):
        exported = self.backup.with_name("exported.pm2")
        exported.write_bytes(self.original)
        self.backup.unlink()
        self.ui.show_lock_screen()
        with (
            patch("password_manager_ui.messagebox.showinfo"),
            patch("password_manager_ui.filedialog.askopenfilename", return_value=str(exported)),
            patch("password_manager_ui.simpledialog.askstring", return_value=MASTER_PASSWORD),
        ):
            self._button("Выбрать резервную копию…").invoke()
        unlock = self._button("Разблокировать")
        self.ui.master_password_entry.insert(0, MASTER_PASSWORD)
        unlock.invoke()
        self.assertFalse(self.app.is_locked)
        self.assertEqual(1, len(self.app.get_records()))
        self.ui.lock_now()
        self._button("Разблокировать")

    def test_password_change_reports_partial_success_as_warning(self):
        with (
            patch("password_manager_ui.simpledialog.askstring", return_value="synthetic credential"),
            patch.object(self.app, "change_master_password", return_value=PasswordChangeResult(False)),
            patch("password_manager_ui.messagebox.showwarning") as warning,
            patch("password_manager_ui.messagebox.showerror") as error,
        ):
            self.ui.change_master_password()
        warning.assert_called_once()
        self.assertIn("Пароль изменён", warning.call_args.args[1])
        self.assertIn("не удалось обновить", warning.call_args.args[1])
        error.assert_not_called()

    def _open_settings(self):
        self.app.restore_encrypted_backup(None, MASTER_PASSWORD)
        self.app.unlock(MASTER_PASSWORD)
        self.ui.create_main_ui()
        self.ui.tabviews.set("Настройки")
        self.assertTrue(self.ui.title().endswith(APP_VERSION))
        return self._button("Проверить обновления")

    def _wait_for_ui(self, condition):
        deadline = time.monotonic() + 3
        while not condition():
            self.ui.update()
            self.assertLess(time.monotonic(), deadline, "Окно не показало результат проверки")
            time.sleep(0.01)

    def test_csv_export_requires_confirmation_and_destination(self):
        self._open_settings()
        destination = self.backup.with_name("export.csv")
        export_button = self._button("Экспортировать CSV")
        with (
            patch("password_manager_ui.messagebox.askyesno", side_effect=[False, True, True]),
            patch("password_manager_ui.filedialog.asksaveasfilename", side_effect=["", str(destination)]) as save,
            patch("password_manager_ui.messagebox.showinfo") as info,
        ):
            export_button.invoke()
            save.assert_not_called()
            export_button.invoke()
            self.assertFalse(destination.exists())
            export_button.invoke()

        self.assertTrue(destination.is_file())
        info.assert_called_once()

    def test_record_dialog_builds_fields_before_requesting_modal_grab(self):
        self._open_settings()
        self.ui.tabviews.set("Пароли")
        self.ui.deiconify()
        record = self.app.get_records()[0]
        self.ui.records_table.selection_set(record.id)
        open_button = self._button("Открыть")
        self._wait_for_ui(lambda: open_button.cget("state") == "normal")
        grab_set = RecordWindow.grab_set

        for grab_fails in (False, True):
            with self.subTest(grab_fails=grab_fails):
                def grab(window, *, fail=grab_fails):
                    self.assertTrue(window.winfo_viewable())
                    self.assertEqual(record.record_name, window.record_name.get())
                    if fail:
                        raise TclError("grab failed: window not viewable")
                    grab_set(window)

                with (
                    patch.object(RecordWindow, "grab_set", autospec=True, side_effect=grab) as request_grab,
                    patch.object(self.ui, "report_callback_exception") as callback_error,
                ):
                    open_button.invoke()
                    self._wait_for_ui(lambda: request_grab.called)

                request_grab.assert_called_once()
                callback_error.assert_not_called()
                window = self.ui.record_window
                self.assertTrue(window.winfo_viewable())
                self.assertEqual(record.record_name, window.record_name.get())
                self.assertIs(self.ui.grab_current(), None if grab_fails else window)
                window.close()

    def test_records_table_filters_and_preserves_selection_until_lock(self):
        records = [replace(make_record(), id=str(index), record_name=f"Entry {index}") for index in range(25)]
        self.app.store.create(MASTER_PASSWORD, records)
        self.app.unlock(MASTER_PASSWORD)
        self.ui.create_main_ui()
        table = self.ui.records_table
        self.assertEqual(25, len(table.get_children()))
        self.assertEqual("disabled", self._button("Открыть").cget("state"))

        self.ui.search_records_input.insert(0, "Entry 24")
        self.ui._schedule_records_refresh()
        self._wait_for_ui(lambda: table.get_children() == ("24",))
        self.assertEqual("Найдено: 1 из 25", self.ui.records_count_label.cget("text"))
        self.assertEqual(tuple(table.item("24", "values")), (
            records[24].record_name, records[24].service_name, records[24].login,
        ))
        table.selection_set("24")
        self._wait_for_ui(lambda: self._button("Открыть").cget("state") == "normal")

        with (
            patch.object(self.ui, "open_record") as open_record,
            patch.object(self.ui, "copy_to_clipboard") as copy,
        ):
            self._button("Открыть").invoke()
            self.assertEqual("24", open_record.call_args.args[0].id)
            self._button("Копировать логин").invoke()
            self._button("Копировать пароль").invoke()
            self.assertEqual(
                [(records[24].login, "Логин"), (records[24].password, "Пароль")],
                [call.args for call in copy.call_args_list],
            )

        self.ui.clear_search()
        self.assertEqual(25, len(table.get_children()))
        self.assertEqual(("24",), table.selection())

        self.ui._schedule_records_refresh()
        self.ui.lock_now()
        self.ui.update()
        self.assertIsNone(self.ui._search_job)
        self.assertFalse(table.winfo_exists())
        self._button("Разблокировать")

    def test_update_with_digest_is_prepared_while_vault_is_locked(self):
        button = self._open_settings()
        release_url = f"{self.releases_url}/tag/v999.0.0"
        self.release_source.return_value = Release("v999.0.0", release_url, True, "a" * 64)

        def prepare(release, progress):
            self.assertEqual("v999.0.0", release.tag)
            self.assertTrue(self.app.is_locked)
            progress(1, 2, "Загрузка")
            raise UpdateError("Контрольная сумма SHA-256 не совпадает")

        self.ui._install_update = prepare
        with (
            patch("password_manager_ui.messagebox.askyesno", return_value=True),
            patch("password_manager_ui.messagebox.showerror") as error,
        ):
            button.invoke()
            self._wait_for_ui(lambda: error.called)
        self.assertEqual("Контрольная сумма SHA-256 не совпадает", error.call_args.args[1])
        self.assertFalse(self.ui._installing_update)
        self._button("Разблокировать")
        self.open_browser.assert_not_called()

    def test_update_check_offers_a_new_release_before_opening_the_browser(self):
        button = self._open_settings()
        release_url = f"{self.releases_url}/tag/v999.0.0"
        self.release_source.return_value = Release("v999.0.0", release_url, True)
        for confirmed in (False, True):
            with self.subTest(confirmed=confirmed), patch("password_manager_ui.messagebox.askyesno", return_value=confirmed) as ask:
                button.invoke()
                self.assertEqual("disabled", button.cget("state"))
                button.invoke()
                self._wait_for_ui(lambda: ask.called)
                self.assertIn("v999.0.0", ask.call_args.args[1])
                self.assertEqual("normal", button.cget("state"))
            if confirmed:
                self.open_browser.assert_called_once_with(release_url)
            else:
                self.open_browser.assert_not_called()
        self.assertEqual(2, self.release_source.call_count)

    def test_unavailable_release_offers_to_open_releases_in_the_browser(self):
        button = self._open_settings()
        self.release_source.side_effect = UpdateError("Релиз недоступен.")
        with patch("password_manager_ui.messagebox.askyesno", return_value=True) as ask:
            button.invoke()
            self._wait_for_ui(lambda: ask.called)
            self.assertIn("Релиз недоступен", ask.call_args.args[1])
        self.open_browser.assert_called_once_with(self.releases_url)

    def test_update_check_reports_current_version(self):
        button = self._open_settings()
        self.release_source.return_value = Release(f"v{APP_VERSION}", self.releases_url, True)
        with patch("password_manager_ui.messagebox.showinfo") as info:
            button.invoke()
            self._wait_for_ui(lambda: info.called)
            self.assertIn(APP_VERSION, info.call_args.args[1])
        self.open_browser.assert_not_called()

    def test_lock_during_check_does_not_open_a_dialog_or_lose_vault_data(self):
        button = self._open_settings()
        original = self.app.store.path.read_bytes()
        finish = threading.Event()
        self.addCleanup(finish.set)

        def fetch_release():
            finish.wait(3)
            return Release("v999.0.0", self.releases_url, True)

        self.release_source.side_effect = fetch_release
        with patch("password_manager_ui.messagebox.askyesno") as ask:
            button.invoke()
            self.ui.lock_now()
            finish.set()
            self._wait_for_ui(lambda: self.ui._update_poll_job is None)
            ask.assert_not_called()
        self.assertTrue(self.app.is_locked)
        self.assertEqual(original, self.app.store.path.read_bytes())
        self.open_browser.assert_not_called()
