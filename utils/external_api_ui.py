"""Settings dialog for granting and revoking local API access."""

from collections.abc import Callable
from tkinter import messagebox, ttk

import customtkinter as ctk

from password_safe.application import MAX_EXTERNAL_RECORDS, PasswordSafe
from password_safe.ports import ValidationError, VaultError
from utils.tk_clipboard import protect_password_entry


class ExternalApiWindow(ctk.CTkToplevel):
    def __init__(
        self, parent: ctk.CTk, app: PasswordSafe, endpoint: str, copy: Callable[[str, str], bool],
    ):
        super().__init__(parent)
        self._app = app
        self._copy = copy
        self.title("Внешние приложения")
        self.geometry("560x510")
        self.minsize(480, 430)
        self.transient(parent)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=2)
        self.grid_rowconfigure(7, weight=1)

        ctk.CTkLabel(self, text=endpoint).grid(row=0, column=0, padx=12, pady=(8, 0), sticky="w")
        self._name = ctk.CTkEntry(self, placeholder_text="Название приложения")
        self._name.grid(row=1, column=0, padx=12, pady=5, sticky="ew")
        ctk.CTkLabel(self, text=f"Выберите записи для ключа (до {MAX_EXTERNAL_RECORDS})").grid(
            row=2, column=0, padx=12, sticky="w",
        )
        self._records = self._table(3, ("name", "login", "site"), ("Запись", "Логин", "Адрес"), "extended")
        for record_id, name, login, site in app.external_record_choices():
            self._records.insert("", "end", iid=record_id, values=(name, login, site))
        ctk.CTkButton(self, text="Создать ключ", command=self._generate).grid(row=4, column=0, padx=12, pady=5, sticky="ew")
        key_panel = ctk.CTkFrame(self, fg_color="transparent")
        key_panel.grid(row=5, column=0, padx=12, sticky="ew")
        key_panel.grid_columnconfigure(0, weight=1)
        self._key = ctk.CTkEntry(key_panel, placeholder_text="Ключ показывается один раз")
        self._key.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        protect_password_entry(self._key, lambda value, _label: self._copy(value, "Ключ API"))
        self._key.configure(state="readonly")
        self._copy_button = ctk.CTkButton(
            key_panel, text="Скопировать", command=self._copy_key, state="disabled", width=110,
        )
        self._copy_button.grid(row=0, column=1)
        ctk.CTkLabel(self, text="Ключи текущего сеанса").grid(row=6, column=0, padx=12, sticky="w")
        self._clients = self._table(7, ("name", "id"), ("Приложение", "Идентификатор"), "browse")
        ctk.CTkButton(self, text="Отозвать выбранный ключ", command=self._revoke).grid(
            row=8, column=0, padx=12, pady=5, sticky="ew",
        )
        ctk.CTkLabel(self, text="Документация", text_color="gray60").grid(row=9, column=0, padx=12, sticky="w")
        ctk.CTkLabel(self, text="Ключи действуют до блокировки или выключения API.", wraplength=450).grid(
            row=10, column=0, padx=12, pady=(0, 8), sticky="w",
        )
        self._refresh_clients()

    def _table(self, row: int, columns: tuple[str, ...], titles: tuple[str, ...], mode: str) -> ttk.Treeview:
        panel = ctk.CTkFrame(self, fg_color="transparent")
        panel.grid(row=row, column=0, padx=12, sticky="nsew")
        panel.grid_rowconfigure(0, weight=1)
        panel.grid_columnconfigure(0, weight=1)
        tree = ttk.Treeview(panel, columns=columns, show="headings", selectmode=mode, height=3)
        tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(panel, orient="vertical", command=tree.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scroll.set)
        for column, title in zip(columns, titles, strict=True):
            tree.heading(column, text=title)
            tree.column(column, width=120, minwidth=60)
        return tree

    def _generate(self) -> None:
        try:
            key = self._app.create_external_key(self._name.get(), self._records.selection())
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
        for client_id, name in self._app.external_clients():
            self._clients.insert("", "end", iid=client_id, values=(name, client_id))

    def _revoke(self) -> None:
        for client_id in self._clients.selection():
            self._app.revoke_external_key(client_id)
            if self._key.get().startswith(f"{client_id}."):
                self._show_key("")
        self._refresh_clients()
