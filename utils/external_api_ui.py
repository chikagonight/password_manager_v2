"""Settings dialog for granting and revoking local API access."""

from collections.abc import Callable
from tkinter import font, messagebox, ttk

import customtkinter as ctk

from password_safe.application import MAX_EXTERNAL_RECORDS, PasswordSafe
from password_safe.ports import ValidationError, VaultError
from utils.tk_clipboard import protect_password_entry

_TABLE_STYLE = "ExternalApi.Treeview"


class ExternalApiWindow(ctk.CTkToplevel):
    def __init__(
        self, parent: ctk.CTk, app: PasswordSafe, endpoint: str, copy: Callable[[str, str], bool],
    ):
        super().__init__(parent)
        self._app = app
        self._copy = copy
        self.title("Внешние приложения")
        self.geometry("560x550")
        self.minsize(480, 470)
        self.transient(parent)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=2)
        self.grid_rowconfigure(8, weight=1)

        style = ttk.Style(self)
        row_font = font.Font(root=self, font=style.lookup(_TABLE_STYLE, "font") or "TkDefaultFont")
        row_height = max(self.winfo_pixels("18p"), row_font.metrics("linespace") + self.winfo_pixels("4p"))
        style.configure(_TABLE_STYLE, rowheight=row_height)

        ctk.CTkLabel(self, text=endpoint).grid(row=0, column=0, padx=12, pady=(8, 0), sticky="w")
        self._name = ctk.CTkEntry(self, placeholder_text="Название приложения")
        self._name.grid(row=1, column=0, padx=12, pady=5, sticky="ew")
        self._full_vault = ctk.CTkCheckBox(
            self, text="Разрешить чтение всех паролей", command=self._update_scope,
        )
        self._full_vault.grid(row=2, column=0, padx=12, pady=5, sticky="w")
        self._scope_label = ctk.CTkLabel(self)
        self._scope_label.grid(row=3, column=0, padx=12, sticky="w")
        self._records = self._table(4, ("name", "login", "site"), ("Запись", "Логин", "Адрес"), "extended")
        for record_id, name, login, site in app.external_record_choices():
            self._records.insert("", "end", iid=record_id, values=(name, login, site))
        ctk.CTkButton(self, text="Создать ключ", command=self._generate).grid(row=5, column=0, padx=12, pady=5, sticky="ew")
        key_panel = ctk.CTkFrame(self, fg_color="transparent")
        key_panel.grid(row=6, column=0, padx=12, sticky="ew")
        key_panel.grid_columnconfigure(0, weight=1)
        self._key = ctk.CTkEntry(key_panel, placeholder_text="Ключ показывается один раз")
        self._key.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        protect_password_entry(self._key, lambda value, _label: self._copy(value, "Ключ API"))
        self._key.configure(state="readonly")
        self._copy_button = ctk.CTkButton(
            key_panel, text="Скопировать", command=self._copy_key, state="disabled", width=110,
        )
        self._copy_button.grid(row=0, column=1)
        ctk.CTkLabel(self, text="Ключи текущего сеанса").grid(row=7, column=0, padx=12, sticky="w")
        self._clients = self._table(8, ("name", "scope", "id"), ("Приложение", "Доступ", "Идентификатор"), "browse")
        ctk.CTkButton(self, text="Отозвать выбранный ключ", command=self._revoke).grid(
            row=9, column=0, padx=12, pady=5, sticky="ew",
        )
        ctk.CTkLabel(self, text="Документация", text_color="gray60").grid(row=10, column=0, padx=12, sticky="w")
        ctk.CTkLabel(self, text="Ключи действуют до блокировки или выключения API.", wraplength=450).grid(
            row=11, column=0, padx=12, pady=(0, 8), sticky="w",
        )
        self._update_scope()
        self._refresh_clients()

    def _table(self, row: int, columns: tuple[str, ...], titles: tuple[str, ...], mode: str) -> ttk.Treeview:
        panel = ctk.CTkFrame(self, fg_color="transparent")
        panel.grid(row=row, column=0, padx=12, sticky="nsew")
        panel.grid_rowconfigure(0, weight=1)
        panel.grid_columnconfigure(0, weight=1)
        tree = ttk.Treeview(panel, columns=columns, show="headings", selectmode=mode, height=3, style=_TABLE_STYLE)
        tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(panel, orient="vertical", command=tree.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scroll.set)
        for column, title in zip(columns, titles, strict=True):
            tree.heading(column, text=title)
            tree.column(column, width=120, minwidth=60)
        return tree

    def _update_scope(self) -> None:
        if self._full_vault.get():
            self._scope_label.configure(text="Ключ даст доступ ко всем текущим и новым записям")
            self._records.configure(selectmode="none")
        else:
            self._scope_label.configure(text=f"Выберите записи для ключа (до {MAX_EXTERNAL_RECORDS})")
            self._records.configure(selectmode="extended")

    def _generate(self) -> None:
        full_vault = bool(self._full_vault.get())
        try:
            key = self._app.create_external_key(
                self._name.get(), () if full_vault else self._records.selection(), full_vault=full_vault,
            )
        except (ValidationError, VaultError) as exc:
            messagebox.showerror("Внешние приложения", str(exc), parent=self)
            return
        except PermissionError:
            messagebox.showerror("Внешние приложения", "Локальный API недоступен", parent=self)
            return
        self._show_key(key)
        self._refresh_clients()

    def _show_key(self, value: str) -> None:
        self._key.configure(state="normal")
        self._key.delete(0, "end")
        self._key.insert(0, value)
        self._key.configure(state="readonly")
        self._copy_button.configure(state="normal" if value else "disabled")

    def _copy_key(self) -> None:
        if self._copy(self._key.get(), "Ключ API"):
            self._show_key("")

    def _refresh_clients(self) -> None:
        for node in self._clients.get_children():
            self._clients.delete(node)
        for client_id, name, full_vault in self._app.external_clients():
            scope = "Всё хранилище" if full_vault else "Выбранные записи"
            self._clients.insert("", "end", iid=client_id, values=(name, scope, client_id))

    def _revoke(self) -> None:
        for client_id in self._clients.selection():
            self._app.revoke_external_key(client_id)
            if self._key.get().startswith(f"{client_id}."):
                self._show_key("")
        self._refresh_clients()
