"""TriageGuard — Yerel AI Kod Güvenlik Tarayıcısı (Tkinter).

Kullanıcının kendi API anahtarıyla (Gemini, ChatGPT/OpenAI, Claude/Anthropic)
seçtiği dosyayı yerel bilgisayardan doğrudan ilgili sağlayıcının resmi HTTPS
API'sine göndererek güvenlik açıklıklarını analiz eder.
"""

from __future__ import annotations

import json
import os
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from legal_texts import KVKK_AYDINLATMA_METNI, KVKK_AYDINLATMA_METNI_EN
from localization import translate_finding_text, translate_text
from security_engine.ignore import collect_files
from scanner_core import (
    MAX_FILE_BYTES,
    PROVIDERS,
    ScanResult,
    ScannerError,
    TransientOverloadError,
    apply_safe_python_secret_patch,
    combine_scan_results,
    export_report_markdown,
    fetch_available_models,
    load_file_safely,
    result_to_dict,
    scan_file,
)


# Modern koyu tema renk paleti
BG_APP = "#0f172a"       # Koyu arduvaz arka plan
BG_CARD = "#1e293b"      # Panel/kart arka planı
BG_INPUT = "#0b1120"     # Giriş alanı arka planı
BG_CARD_ALT = "#263449"  # İkincil kart
BORDER = "#334155"       # Kenarlık
TEXT_PRIMARY = "#f8fafc"
TEXT_MUTED = "#94a3b8"
TEXT_SUBTLE = "#64748b"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
SUCCESS = "#10b981"

SEVERITY_COLORS = {
    "Kritik": "#ef4444",
    "Yüksek": "#f97316",
    "Orta": "#eab308",
    "Düşük": "#38bdf8",
    "Bilgi": "#94a3b8",
}


class GuvenlikTarayiciApp(tk.Tk):
    """Ana masaüstü pencere sınıfı."""

    def __init__(self) -> None:
        super().__init__()
        self.language_code = "tr"
        self.language_var = tk.StringVar(value="Türkçe")
        self.title(self._t("TriageGuard — Yerel & Çoklu Sağlayıcı"))
        self.geometry("1120x740")
        self.minsize(980, 640)
        self.configure(bg=BG_APP)

        self.provider_var = tk.StringVar(value="gemini")
        self.active_provider_id = "gemini"
        self.model_var = tk.StringVar()
        self.model2_var = tk.StringVar()
        self.models_by_provider: dict[str, str] = {}
        self.api_key_var = tk.StringVar()
        self.api_keys_by_provider: dict[str, str] = {}
        self.fetched_key_by_provider: dict[str, str] = {}
        self.consent_var = tk.BooleanVar(value=False)
        self.deep_scan_var = tk.BooleanVar(value=False)
        self.apply_safe_patches_var = tk.BooleanVar(value=False)
        self.show_key = False
        self.selected_file_path: str | None = None
        self.selected_folder_path: str | None = None
        self.last_result: ScanResult | None = None
        self.is_scanning = False
        self.is_fetching_models = False
        self.fetched_models_cache: dict[str, list[str]] = {}

        self._configure_styles()
        self._build_layout()
        self._on_provider_change()

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure(
            "Dark.TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_CARD,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER,
            arrowcolor=TEXT_PRIMARY,
            padding=6,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", BG_INPUT)],
            foreground=[("readonly", TEXT_PRIMARY)],
        )
        style.configure(
            "Scan.Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=ACCENT,
            bordercolor=BG_INPUT,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=6,
        )

    def _t(self, text: str) -> str:
        return translate_text(text, self.language_code)

    def _change_language(self, _event: tk.Event | None = None) -> None:
        self.language_code = "en" if self.language_var.get() == "English" else "tr"
        self._translate_widget_tree(self)
        self.title(self._t("TriageGuard — Yerel & Çoklu Sağlayıcı"))
        self._on_provider_change()
        self.refresh_models_btn.configure(
            text=self._t("🔄 Plan Modelleri") if not self.is_fetching_models else self._t("Alınıyor...")
        )
        self.toggle_key_btn.configure(text=self._t("Gizle" if self.show_key else "Göster"))
        self.scan_btn.configure(
            text=self._t("Taranıyor..." if self.is_scanning else "🔍  Güvenlik Taramasını Başlat")
        )
        if self.selected_folder_path:
            folder_name = os.path.basename(os.path.normpath(self.selected_folder_path)) or self.selected_folder_path
            self.file_name_label.configure(text=self._t(f"Klasör: {folder_name}"))
            self.file_meta_label.configure(
                text=self._t(f"Uygun kaynak dosyaları taranacak • {self.selected_folder_path}")
            )
        elif self.selected_file_path:
            file_name = os.path.basename(self.selected_file_path)
            self.file_name_label.configure(text=file_name)
            try:
                size_kb = os.path.getsize(self.selected_file_path) / 1024.0
                self.file_meta_label.configure(
                    text=self._t(f"{size_kb:.1f} KB • {self.selected_file_path}")
                )
            except OSError:
                self.file_meta_label.configure(text=self.selected_file_path)
        if self.last_result:
            self._render_results(self.last_result)

    def _translate_widget_tree(self, widget: tk.Misc) -> None:
        for child in widget.winfo_children():
            try:
                current = child.cget("text")
            except tk.TclError:
                current = None
            if isinstance(current, str) and current:
                child.configure(text=self._t(current))
            self._translate_widget_tree(child)

    def _build_layout(self) -> None:
        # Üst başlık çubuğu
        header = tk.Frame(self, bg=BG_CARD, height=68)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        header_inner = tk.Frame(header, bg=BG_CARD)
        header_inner.pack(fill="both", expand=True, padx=22, pady=12)

        title_frame = tk.Frame(header_inner, bg=BG_CARD)
        title_frame.pack(side="left")

        tk.Label(
            title_frame,
            text="🛡  TriageGuard",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 16, "bold"),
        ).pack(anchor="w")

        tk.Label(
            title_frame,
            text="Gemini • ChatGPT • Claude — Yerel Çalışır, API Anahtarınız Hiçbir Sunucuda Saklanmaz",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        badge = tk.Label(
            header_inner,
            text="✓ Sıfır Dış Bağımlılık",
            bg="#064e3b",
            fg="#6ee7b7",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
        )
        badge.pack(side="right", pady=6)

        tk.Button(
            header_inner,
            text="⚖ Gizlilik ve Veri Akışı",
            command=self._open_legal_dialog,
            bg=BG_CARD_ALT,
            fg="#93c5fd",
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            padx=12,
            pady=5,
        ).pack(side="right", padx=(0, 10), pady=6)

        language_box = tk.Frame(header_inner, bg=BG_CARD)
        language_box.pack(side="right", padx=(0, 10), pady=6)
        tk.Label(
            language_box,
            text="Language / Dil",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8),
        ).pack(side="left", padx=(0, 5))
        self.language_combo = ttk.Combobox(
            language_box,
            textvariable=self.language_var,
            values=("Türkçe", "English"),
            state="readonly",
            width=9,
            style="Dark.TCombobox",
        )
        self.language_combo.pack(side="left")
        self.language_combo.bind("<<ComboboxSelected>>", self._change_language)

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        # Ana iki sütunlu alan
        body = tk.Frame(self, bg=BG_APP)
        body.pack(fill="both", expand=True, padx=18, pady=16)
        body.columnconfigure(0, weight=0, minsize=355)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        self._build_left_panel(body)
        self._build_right_panel(body)

    def _update_left_scroll_region(self, _event: tk.Event | None = None) -> None:
        bounds = self.left_canvas.bbox("all")
        if bounds:
            self.left_canvas.configure(
                scrollregion=(0, 0, bounds[2] + 18, bounds[3] + 18)
            )

    def _build_left_panel(self, parent: tk.Frame) -> None:
        left = tk.Frame(parent, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(0, weight=1)

        self.left_canvas = tk.Canvas(left, bg=BG_CARD, highlightthickness=0)
        left_scrollbar = ttk.Scrollbar(left, orient="vertical", command=self.left_canvas.yview)
        self.left_canvas.configure(yscrollcommand=left_scrollbar.set)
        self.left_canvas.grid(row=0, column=0, sticky="nsew")
        left_scrollbar.grid(row=0, column=1, sticky="ns")

        inner = tk.Frame(self.left_canvas, bg=BG_CARD)
        self.left_canvas_window = self.left_canvas.create_window(
            (18, 18), window=inner, anchor="nw",
        )
        inner.bind(
            "<Configure>",
            self._update_left_scroll_region,
        )
        self.left_canvas.bind(
            "<Configure>",
            lambda event: self.left_canvas.itemconfigure(
                self.left_canvas_window, width=max(1, event.width - 36),
            ),
        )

        # 1. Sağlayıcı seçimi
        tk.Label(
            inner,
            text="1. YAPAY ZEKÂ SAĞLAYICISI",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        provider_row = tk.Frame(inner, bg=BG_CARD)
        provider_row.pack(fill="x", pady=(0, 14))
        self.provider_buttons: dict[str, tk.Button] = {}

        for pid, info in PROVIDERS.items():
            btn = tk.Button(
                provider_row,
                text=info["short_name"],
                command=lambda p=pid: self._select_provider(p),
                font=("Segoe UI", 9, "bold"),
                relief="flat",
                cursor="hand2",
                pady=8,
                bd=0,
            )
            btn.pack(side="left", fill="x", expand=True, padx=(0, 6 if pid != "claude" else 0))
            self.provider_buttons[pid] = btn

        # Model seçimi
        model_header = tk.Frame(inner, bg=BG_CARD)
        model_header.pack(fill="x", pady=(0, 4))

        tk.Label(
            model_header,
            text="MODEL (Özel ad da yazabilirsiniz)",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")

        model_row = tk.Frame(inner, bg=BG_CARD)
        model_row.pack(fill="x", pady=(0, 14))

        self.model_combo = ttk.Combobox(
            model_row,
            textvariable=self.model_var,
            style="Dark.TCombobox",
            font=("Segoe UI", 10),
        )
        self.model_combo.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.refresh_models_btn = tk.Button(
            model_row,
            text="🔄 Plan Modelleri",
            command=lambda: self._fetch_latest_models(silent=False),
            bg=BG_CARD_ALT,
            fg="#93c5fd",
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            padx=10,
            pady=7,
        )
        self.refresh_models_btn.pack(side="right")

        tk.Label(
            inner,
            text="MODEL 2 — ADJUDICATION / İKİNCİ MODEL",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        model2_row = tk.Frame(inner, bg=BG_CARD)
        model2_row.pack(fill="x", pady=(0, 14))
        self.model2_combo = ttk.Combobox(
            model2_row,
            textvariable=self.model2_var,
            style="Dark.TCombobox",
            font=("Segoe UI", 10),
        )
        self.model2_combo.pack(side="left", fill="x", expand=True)
        tk.Label(
            model2_row,
            text="Opsiyonel",
            bg=BG_CARD,
            fg=TEXT_SUBTLE,
            font=("Segoe UI", 8),
            padx=8,
        ).pack(side="right")

        # 2. API Anahtarı
        key_header = tk.Frame(inner, bg=BG_CARD)
        key_header.pack(fill="x", pady=(0, 4))

        tk.Label(
            key_header,
            text="SAĞLAYICI API ANAHTARI",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")

        self.key_link_btn = tk.Label(
            key_header,
            text="Anahtar Al ↗",
            bg=BG_CARD,
            fg="#60a5fa",
            font=("Segoe UI", 8, "underline"),
            cursor="hand2",
        )
        self.key_link_btn.pack(side="right")
        self.key_link_btn.bind("<Button-1>", self._open_provider_docs)

        key_box = tk.Frame(inner, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER)
        key_box.pack(fill="x", pady=(0, 4))

        self.api_key_entry = tk.Entry(
            key_box,
            textvariable=self.api_key_var,
            show="•",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            font=("Consolas", 10),
        )
        self.api_key_entry.pack(side="left", fill="x", expand=True, padx=10, pady=9)
        self.api_key_entry.bind("<FocusOut>", lambda _e: self._maybe_auto_fetch_models())
        self.api_key_entry.bind("<Return>", lambda _e: self._maybe_auto_fetch_models())

        self.toggle_key_btn = tk.Button(
            key_box,
            text="Göster",
            command=self._toggle_api_key,
            bg=BG_INPUT,
            fg=TEXT_MUTED,
            activebackground=BG_CARD_ALT,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            padx=8,
        )
        self.toggle_key_btn.pack(side="right", padx=4)

        self.key_hint_label = tk.Label(
            inner,
            text="",
            bg=BG_CARD,
            fg=TEXT_SUBTLE,
            font=("Segoe UI", 8),
        )
        self.key_hint_label.pack(anchor="w", pady=(0, 10))

        # Güvenlik bilgilendirme kutusu
        trust_box = tk.Frame(inner, bg="#0b1b2b", highlightthickness=1, highlightbackground="#1e3a5f")
        trust_box.pack(fill="x", pady=(0, 16))
        tk.Label(
            trust_box,
            text=(
                "🔒 Gizlilik Güvencesi: API anahtarınız diske yazılmaz ve "
                "üçüncü bir sunucuya gönderilmez; yalnızca seçili sağlayıcının "
                "resmi HTTPS adresine doğrudan iletilir."
            ),
            bg="#0b1b2b",
            fg="#93c5fd",
            font=("Segoe UI", 8),
            justify="left",
            wraplength=290,
        ).pack(padx=10, pady=8, anchor="w")

        # 3. Dosya seçimi
        tk.Label(
            inner,
            text="3. TARANACAK DOSYA / KLASÖR",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        file_box = tk.Frame(inner, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER)
        file_box.pack(fill="x", pady=(0, 10))

        self.file_name_label = tk.Label(
            file_box,
            text="Henüz dosya seçilmedi",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            wraplength=280,
            justify="left",
        )
        self.file_name_label.pack(fill="x", padx=12, pady=(12, 2))

        self.file_meta_label = tk.Label(
            file_box,
            text="Python, JS, TS, PHP, Java, C/C++, Go, JSON, YAML, .env...",
            bg=BG_INPUT,
            fg=TEXT_SUBTLE,
            font=("Segoe UI", 8),
            anchor="w",
            wraplength=280,
            justify="left",
        )
        self.file_meta_label.pack(fill="x", padx=12, pady=(0, 10))

        btn_row = tk.Frame(inner, bg=BG_CARD)
        btn_row.pack(fill="x", pady=(0, 16))

        tk.Button(
            btn_row,
            text="📁 Dosya Seç",
            command=self._choose_file,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            pady=8,
        ).pack(side="left", fill="x", expand=True, padx=(0, 5))

        tk.Button(
            btn_row,
            text="📂 Klasör Seç",
            command=self._choose_folder,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            pady=8,
        ).pack(side="left", fill="x", expand=True, padx=(0, 5))

        tk.Button(
            btn_row,
            text="Örnek Dosya",
            command=self._load_sample_file,
            bg=BG_CARD_ALT,
            fg=TEXT_MUTED,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 8),
            cursor="hand2",
            pady=8,
            padx=10,
        ).pack(side="right")

        self.deep_scan_check = tk.Checkbutton(
            inner,
            text=(
                "Derin tarama: Daha kapsamlı analiz; tarama daha uzun sürebilir "
                "ve API maliyetini artırabilir."
            ),
            variable=self.deep_scan_var,
            bg=BG_CARD,
            fg="#fbbf24",
            activebackground=BG_CARD,
            activeforeground="#fde68a",
            selectcolor=BG_INPUT,
            font=("Segoe UI", 8, "bold"),
            wraplength=290,
            justify="left",
            anchor="w",
            cursor="hand2",
        )
        self.deep_scan_check.pack(fill="x", anchor="w", pady=(0, 8))

        self.safe_patch_check = tk.Checkbutton(
            inner,
            text=(
                "Klasik güvenlik algılamasını AI'dan önce çalıştır ve yalnızca kullanıcı onayıyla "
                "güvenli, sınırlı otomatik yamaları uygula."
            ),
            variable=self.apply_safe_patches_var,
            bg=BG_CARD,
            fg="#fbbf24",
            activebackground=BG_CARD,
            activeforeground="#fde68a",
            selectcolor=BG_INPUT,
            font=("Segoe UI", 8, "bold"),
            wraplength=290,
            justify="left",
            anchor="w",
            cursor="hand2",
        )
        self.safe_patch_check.pack(fill="x", anchor="w", pady=(0, 8))

        # Gizlilik ve yurt dışı aktarım onayı
        consent_row = tk.Frame(inner, bg=BG_CARD)
        consent_row.pack(fill="x", pady=(0, 10))

        self.consent_check = tk.Checkbutton(
            consent_row,
            text="Gizlilik ve Veri Akışı notunu ve seçilen dosya/klasör içeriğinin API'ye gönderileceğini onaylıyorum.",
            variable=self.consent_var,
            bg=BG_CARD,
            fg=TEXT_MUTED,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            selectcolor=BG_INPUT,
            font=("Segoe UI", 8),
            wraplength=280,
            justify="left",
            anchor="w",
            cursor="hand2",
        )
        self.consent_check.pack(anchor="w")

        legal_link = tk.Label(
            consent_row,
            text="Gizlilik ve Veri Akışı Notunu Oku ↗",
            bg=BG_CARD,
            fg="#60a5fa",
            font=("Segoe UI", 8, "underline"),
            cursor="hand2",
        )
        legal_link.pack(anchor="w", padx=(22, 0))
        legal_link.bind("<Button-1>", lambda _e: self._open_legal_dialog())

        # Tarama başlat butonu
        self.scan_btn = tk.Button(
            inner,
            text="🔍  Güvenlik Taramasını Başlat",
            command=self._start_scan,
            bg=ACCENT,
            fg="#ffffff",
            activebackground=ACCENT_HOVER,
            activeforeground="#ffffff",
            disabledforeground="#cbd5e1",
            relief="flat",
            bd=0,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            pady=12,
        )
        self.scan_btn.pack(fill="x", pady=(4, 10))

        self.progress = ttk.Progressbar(
            inner,
            mode="indeterminate",
            style="Scan.Horizontal.TProgressbar",
        )
        self.progress.pack(fill="x", pady=(0, 6))

        self.status_label = tk.Label(
            inner,
            text="Hazır. API anahtarınızı girip bir dosya seçin.",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8),
            wraplength=300,
            justify="left",
        )
        self.status_label.pack(anchor="w")

    def _build_right_panel(self, parent: tk.Frame) -> None:
        right = tk.Frame(parent, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER)
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(2, weight=1)
        right.columnconfigure(0, weight=1)

        # Özet üst şeridi
        self.summary_frame = tk.Frame(right, bg=BG_CARD)
        self.summary_frame.grid(row=0, column=0, sticky="ew", padx=18, pady=(16, 10))

        self.summary_title = tk.Label(
            self.summary_frame,
            text="Tarama Sonuçları",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 13, "bold"),
        )
        self.summary_title.pack(side="left")

        self.risk_badge = tk.Label(
            self.summary_frame,
            text="Bekleniyor",
            bg=BG_CARD_ALT,
            fg=TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=4,
        )
        self.risk_badge.pack(side="right")

        # Sayaçlar ve özet metni
        self.meta_bar = tk.Frame(right, bg=BG_CARD)
        self.meta_bar.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 10))

        self.counts_frame = tk.Frame(self.meta_bar, bg=BG_CARD)
        self.counts_frame.pack(fill="x", pady=(0, 6))

        self.summary_text_label = tk.Label(
            self.meta_bar,
            text=(
                "Bir dosya taradığınızda yapay zekâ tarafından tespit edilen güvenlik açıklıkları, "
                "satır numaraları, risk seviyeleri ve çözüm önerileri burada kartlar halinde listelenir."
            ),
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
            wraplength=640,
        )
        self.summary_text_label.pack(fill="x")
        self.meta_bar.bind(
            "<Configure>",
            lambda e: self.summary_text_label.configure(wraplength=max(320, e.width - 12)),
        )

        # Kaydırılabilir bulgu kartları alanı
        canvas_container = tk.Frame(right, bg=BG_APP, highlightthickness=1, highlightbackground=BORDER)
        canvas_container.grid(row=2, column=0, sticky="nsew", padx=18, pady=(0, 12))
        canvas_container.rowconfigure(0, weight=1)
        canvas_container.columnconfigure(0, weight=1)

        self.canvas = tk.Canvas(canvas_container, bg=BG_APP, highlightthickness=0)
        scrollbar = ttk.Scrollbar(canvas_container, orient="vertical", command=self.canvas.yview)
        self.results_inner = tk.Frame(self.canvas, bg=BG_APP)

        self.results_inner.bind(
            "<Configure>",
            lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas_window = self.canvas.create_window((0, 0), window=self.results_inner, anchor="nw")
        self.canvas.bind(
            "<Configure>",
            lambda e: self.canvas.itemconfigure(self.canvas_window, width=e.width),
        )
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        # Fare tekerleği ile kaydırma
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

        # Alt işlem çubuğu
        footer = tk.Frame(right, bg=BG_CARD)
        footer.grid(row=3, column=0, sticky="ew", padx=18, pady=(0, 14))

        self.save_md_btn = tk.Button(
            footer,
            text="💾 Markdown Rapor Kaydet",
            command=self._save_markdown_report,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            padx=12,
            pady=7,
            state="disabled",
        )
        self.save_md_btn.pack(side="left", padx=(0, 8))

        self.copy_json_btn = tk.Button(
            footer,
            text="📋 JSON Kopyala",
            command=self._copy_json,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 9),
            cursor="hand2",
            padx=12,
            pady=7,
            state="disabled",
        )
        self.copy_json_btn.pack(side="left", padx=(0, 8))

        tk.Button(
            footer,
            text="Temizle",
            command=self._clear_results,
            bg=BG_CARD,
            fg=TEXT_MUTED,
            activebackground=BG_CARD_ALT,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 9),
            cursor="hand2",
            padx=10,
            pady=7,
        ).pack(side="right")

        self._render_empty_state()

    def _on_mousewheel(self, event: tk.Event) -> None:
        widget = self.winfo_containing(event.x_root, event.y_root)
        while widget is not None:
            if widget == self.canvas:
                if self.canvas.yview() != (0.0, 1.0):
                    self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
                break
            if widget == self.left_canvas:
                if self.left_canvas.yview() != (0.0, 1.0):
                    self.left_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
                break
            widget = widget.master

    def _bind_responsive_wrap(self, label: tk.Label) -> None:
        def resize(event: tk.Event) -> None:
            width = max(180, event.width - 16)
            if int(event.widget.cget("wraplength")) != width:
                event.widget.configure(wraplength=width)

        label.bind("<Configure>", resize, add="+")

    def _select_provider(self, provider_id: str) -> None:
        # Mevcut sağlayıcının API anahtarını hafızada tut, hedef sağlayıcınınkini geri yükle
        if self.active_provider_id:
            self.api_keys_by_provider[self.active_provider_id] = self.api_key_var.get()
            self.models_by_provider[self.active_provider_id] = self.model_var.get().strip()
        self.active_provider_id = provider_id
        self.provider_var.set(provider_id)
        self.api_key_var.set(self.api_keys_by_provider.get(provider_id, ""))
        self._on_provider_change()
        self._maybe_auto_fetch_models()

    def _on_provider_change(self) -> None:
        pid = self.provider_var.get()
        info = PROVIDERS[pid]

        for btn_id, btn in self.provider_buttons.items():
            if btn_id == pid:
                btn.configure(
                    bg=info["color"],
                    fg="#ffffff",
                    activebackground=info["color"],
                    activeforeground="#ffffff",
                )
            else:
                btn.configure(
                    bg=BG_CARD_ALT,
                    fg=TEXT_MUTED,
                    activebackground=BORDER,
                    activeforeground=TEXT_PRIMARY,
                )

        cached_key = self.fetched_key_by_provider.get(pid)
        models = (
            self.fetched_models_cache.get(pid, [])
            if cached_key and cached_key == self.api_key_var.get().strip()
            else []
        )
        self.model_combo["values"] = models
        self.model2_combo["values"] = models
        if self.model_var.get() not in models:
            self.model_var.set(
                self.models_by_provider.get(pid, "")
                or (models[0] if models else "")
            )
        if self.model2_var.get() not in models:
            self.model2_var.set("")
        self.key_hint_label.configure(
            text=self._t(f"{info['name']} ({info['key_hint']}) — anahtarı girince plan modelleri çekilir")
        )

    def _maybe_auto_fetch_models(self) -> None:
        pid = self.provider_var.get()
        key = self.api_key_var.get().strip()
        if len(key) < 20 or any(ch.isspace() for ch in key) or not key.isascii():
            return
        if self.fetched_key_by_provider.get(pid) == key:
            return
        self._fetch_latest_models(silent=True)

    def _fetch_latest_models(self, silent: bool = False) -> None:
        if self.is_fetching_models or self.is_scanning:
            return
        api_key = self.api_key_var.get().strip()
        if not api_key:
            if not silent:
                messagebox.showwarning(
                    self._t("API Anahtarı Gerekli"),
                    self._t("Planınızdaki güncel modelleri çekmek için önce API anahtarınızı girin."),
                )
                self.api_key_entry.focus_set()
            return

        pid = self.provider_var.get()
        if self.fetched_key_by_provider.get(pid) != api_key:
            self.model_combo["values"] = ()
        self.is_fetching_models = True
        self.refresh_models_btn.configure(state="disabled", text="Alınıyor...")
        self.status_label.configure(
            text=self._t(f"{PROVIDERS[pid]['name']} planınızdaki modeller alınıyor...")
        )

        worker = threading.Thread(
            target=self._fetch_models_worker,
            args=(pid, api_key, silent),
            daemon=True,
        )
        worker.start()

    def _fetch_models_worker(self, provider_id: str, api_key: str, silent: bool = False) -> None:
        try:
            models = fetch_available_models(provider_id, api_key)
            self.after(0, self._on_fetch_models_success, provider_id, models, api_key)
        except ScannerError as exc:
            self.after(0, self._on_fetch_models_error, provider_id, api_key, str(exc), silent)
        except Exception as exc:
            self.after(
                0,
                self._on_fetch_models_error,
                provider_id,
                api_key,
                f"Modeller alınırken beklenmeyen hata:\n{exc}",
                silent,
            )

    def _on_fetch_models_success(
        self,
        provider_id: str,
        models: list[str],
        api_key: str = "",
    ) -> None:
        self.is_fetching_models = False
        self.refresh_models_btn.configure(state="normal", text="🔄 Plan Modelleri")
        request_is_current = (
            self.provider_var.get() == provider_id
            and self.api_key_var.get().strip() == api_key
        )
        if api_key:
            self.fetched_key_by_provider[provider_id] = api_key
        self.fetched_models_cache[provider_id] = models
        if not request_is_current:
            self._maybe_auto_fetch_models()
            return
        self.model_combo["values"] = models
        self.model2_combo["values"] = models
        if not self.model_var.get().strip() and models:
            self.model_var.set(models[0])
            self.models_by_provider[provider_id] = models[0]
        self.status_label.configure(
            text=self._t(
                f"{PROVIDERS[provider_id]['short_name']} planınızda {len(models)} model bulundu."
            )
        )

    def _on_fetch_models_error(
        self,
        provider_id: str,
        api_key: str,
        message: str,
        silent: bool = False,
    ) -> None:
        self.is_fetching_models = False
        self.refresh_models_btn.configure(state="normal", text="🔄 Plan Modelleri")
        if (
            self.provider_var.get() != provider_id
            or self.api_key_var.get().strip() != api_key
        ):
            self._maybe_auto_fetch_models()
            return
        if silent:
            self.status_label.configure(text=self._t(
                "Plan modelleri otomatik alınamadı; 'Plan Modelleri' ile tekrar deneyebilirsiniz."
            ))
            return
        self.status_label.configure(text=self._t("Model listesi alınamadı."))
        messagebox.showerror(self._t("Model Listesi Hatası"), self._t(message))

    def _open_provider_docs(self, _event: tk.Event | None = None) -> None:
        url = PROVIDERS[self.provider_var.get()]["docs_url"]
        webbrowser.open(url)

    def _open_legal_dialog(self) -> None:
        dialog = tk.Toplevel(self)
        dialog.title(self._t("Gizlilik ve Veri Akışı Notu"))
        dialog.geometry("680x540")
        dialog.minsize(540, 420)
        dialog.configure(bg=BG_APP)
        dialog.transient(self)
        dialog.grab_set()

        tk.Label(
            dialog,
            text=self._t("⚖  Gizlilik ve Veri Akışı Notu"),
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 12, "bold"),
            anchor="w",
            padx=18,
            pady=14,
        ).pack(fill="x")

        text_frame = tk.Frame(dialog, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER)
        text_frame.pack(fill="both", expand=True, padx=16, pady=14)

        txt = tk.Text(
            text_frame,
            wrap="word",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 9),
            relief="flat",
            padx=14,
            pady=12,
        )
        scroll = ttk.Scrollbar(text_frame, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)
        txt.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        legal_text = KVKK_AYDINLATMA_METNI_EN if self.language_code == "en" else KVKK_AYDINLATMA_METNI
        txt.insert("1.0", legal_text.strip())
        txt.configure(state="disabled")

        btn_bar = tk.Frame(dialog, bg=BG_APP)
        btn_bar.pack(fill="x", padx=16, pady=(0, 14))

        def accept_and_close() -> None:
            self.consent_var.set(True)
            dialog.destroy()

        tk.Button(
            btn_bar,
            text=self._t("Okudum, Onaylıyorum"),
            command=accept_and_close,
            bg=ACCENT,
            fg="#ffffff",
            activebackground=ACCENT_HOVER,
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            padx=14,
            pady=8,
        ).pack(side="right")

        tk.Button(
            btn_bar,
            text=self._t("Kapat"),
            command=dialog.destroy,
            bg=BG_CARD_ALT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            font=("Segoe UI", 9),
            cursor="hand2",
            padx=14,
            pady=8,
        ).pack(side="right", padx=(0, 8))

    def _toggle_api_key(self) -> None:
        self.show_key = not self.show_key
        self.api_key_entry.configure(show="" if self.show_key else "•")
        self.toggle_key_btn.configure(text=self._t("Gizle" if self.show_key else "Göster"))

    def _choose_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select a file to scan" if self.language_code == "en" else "Taranacak Dosyayı Seçin",
            filetypes=[
                (self._t("Kod ve Yapılandırma Dosyaları"), "*.py *.js *.ts *.jsx *.tsx *.php *.java *.cs *.c *.cpp *.h *.go *.rs *.rb *.sh *.ps1 *.sql *.html *.css *.json *.yaml *.yml *.xml *.env *.ini *.conf *.toml"),
                (self._t("Tüm Dosyalar"), "*.*"),
            ],
        )
        if path:
            self._set_selected_file(path)

    def _choose_folder(self) -> None:
        path = filedialog.askdirectory(title=self._t("Taranacak Klasörü Seçin"))
        if not path:
            return
        self.selected_file_path = None
        self.selected_folder_path = path
        folder_name = os.path.basename(os.path.normpath(path)) or path
        self.file_name_label.configure(text=self._t(f"Klasör: {folder_name}"))
        self.file_meta_label.configure(text=self._t(f"Uygun kaynak dosyaları taranacak • {path}"))

    def _load_sample_file(self) -> None:
        sample_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ornek_zafiyetli.py")
        if os.path.isfile(sample_path):
            self._set_selected_file(sample_path)
            self.status_label.configure(text=self._t(
                "Örnek test dosyası yüklendi. Şimdi taramayı başlatabilirsiniz."
            ))
        else:
            messagebox.showwarning(self._t("Uyarı"), self._t("ornek_zafiyetli.py dosyası bulunamadı."))

    def _set_selected_file(self, path: str) -> None:
        try:
            size_kb = os.path.getsize(path) / 1024.0
        except OSError as exc:
            messagebox.showerror(self._t("Dosya Hatası"), self._t(f"Seçilen dosya okunamadı:\n{exc}"))
            return
        self.selected_file_path = path
        self.selected_folder_path = None
        name = os.path.basename(path)
        self.file_name_label.configure(text=name)
        self.file_meta_label.configure(text=self._t(f"{size_kb:.1f} KB • {path}"))

    def _start_scan(self) -> None:
        if self.is_scanning:
            return

        if not self.consent_var.get():
            messagebox.showwarning(
                self._t("Bilgilendirme Onayı Gerekli"),
                self._t("Lütfen taramaya başlamadan önce Gizlilik ve Veri Akışı notunu ve API veri aktarımını onaylayın."),
            )
            self._open_legal_dialog()
            return

        api_key = self.api_key_var.get().strip()
        if not api_key:
            messagebox.showwarning(
                self._t("API Anahtarı Eksik"),
                self._t("Lütfen taramayı başlatmadan önce seçili sağlayıcıya ait API anahtarınızı girin."),
            )
            self.api_key_entry.focus_set()
            return

        if not self.selected_file_path and not self.selected_folder_path:
            messagebox.showwarning(
                self._t("Dosya veya Klasör Seçilmedi"),
                self._t("Lütfen tarama yapmak için bir dosya ya da klasör seçin."),
            )
            return

        selected_folder = self.selected_folder_path
        skipped_files: list[dict[str, str]] = []
        if selected_folder:
            try:
                root, file_paths, skipped_files = collect_files(
                    selected_folder,
                    max_file_bytes=MAX_FILE_BYTES,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                messagebox.showerror(self._t("Klasör Tarama Hatası"), self._t(str(exc)))
                return
            if not file_paths:
                messagebox.showwarning(
                    self._t("Taranabilir Dosya Bulunamadı"),
                    self._t("Seçilen klasörde desteklenen uzantıda, boyut sınırına uygun taranabilir dosya bulunamadı."),
                )
                return
            scan_label = selected_folder
            if self.language_code == "en":
                confirm_text = (
                    f"Found {len(file_paths)} eligible files in the selected folder. "
                    f"{len(skipped_files)} files will be skipped by safety, extension, or size filters.\n\n"
                    f"Up to {MAX_FILE_BYTES // 1000} KB from each eligible file will be sent in a separate "
                    "request to the selected provider. Scan time and API cost may increase with the file count."
                )
                if self.deep_scan_var.get():
                    confirm_text += "\n\nDeep scan is also enabled and may further increase time and cost."
                confirm_title = "Folder Scan — Time and Cost"
            else:
                confirm_text = (
                    f"Seçilen klasörde {len(file_paths)} uygun dosya bulundu. "
                    f"{len(skipped_files)} dosya varsayılan güvenlik/uzantı/boyut filtreleriyle atlanacak.\n\n"
                    f"Her uygun dosyanın en fazla {MAX_FILE_BYTES // 1000} KB'ı seçili sağlayıcının API'sine "
                    "ayrı istekle gönderilir. Tarama süresi ve olası API ücreti dosya sayısına göre artabilir."
                )
                if self.deep_scan_var.get():
                    confirm_text += "\n\nDerin tarama da açık; ek analiz talimatları süreyi ve ücreti daha da artırabilir."
                confirm_title = "Klasör Taraması — Süre ve Maliyet"
            if not messagebox.askyesno(self._t(confirm_title), confirm_text):
                return
        else:
            root = os.path.dirname(os.path.abspath(self.selected_file_path))
            file_paths = [self.selected_file_path]
            scan_label = self.selected_file_path

        provider_id = self.provider_var.get()
        model = self.model_var.get().strip()
        model2 = self.model2_var.get().strip()
        if not model:
            messagebox.showwarning(
                self._t("Model Seçilmedi"),
                self._t("Plan Modelleri ile erişilebilir modelleri yükleyin veya model adını yazın."),
            )
            self.model_combo.focus_set()
            return
        if self.apply_safe_patches_var.get() and not self.selected_file_path:
            messagebox.showwarning(
                self._t("Yama Seçimi"),
                self._t("Güvenli otomatik yama şu anda tek dosya taramasında kullanılabilir."),
            )
            return
        deep_analysis = self.deep_scan_var.get()
        if deep_analysis and not selected_folder and not messagebox.askyesno(
            self._t("Derin Tarama — Süre ve Maliyet Uyarısı"),
            (
                "Deep scan sends broader review instructions to the model. It may increase scan time "
                "and API charges depending on the provider, model, and usage. Exact cost depends on "
                "the provider's pricing.\n\nEnable deep analysis for this scan?"
                if self.language_code == "en" else
                "Derin tarama modele daha kapsamlı inceleme talimatları gönderir. "
                "Bu seçenek tarama süresini uzatabilir ve sağlayıcının model/fiyatlandırmasına "
                "göre API ücretini artırabilir. Kesin ücret sağlayıcıya ve kullanım miktarına bağlıdır.\n\n"
                "Bu tarama için derin analizi etkinleştirmek istiyor musunuz?"
            ),
        ):
            return
        apply_safe_patches = self.apply_safe_patches_var.get()
        if apply_safe_patches and not messagebox.askyesno(
            self._t("Güvenli Otomatik Yama — Kullanıcı Onayı"),
            self._t(
                "Klasik algılama, yalnızca açıkça güvenli sınırlı bir Python sabit sır "
                "düzeltmesi için bir yama önerir ve dosyanın yedeğini oluşturur. "
                "AI taramasından önce uygulanacak yama için onaylıyor musunuz?"
            ),
        ):
            return
        self.is_scanning = True
        self.scan_btn.configure(state="disabled", text=self._t("Taranıyor..."))
        self.progress.start(12)
        self.status_label.configure(
            text=self._t(f"{PROVIDERS[provider_id]['name']} ({model}) ile analiz ediliyor...")
        )
        self.language_combo.configure(state="disabled")

        worker = threading.Thread(
            target=self._run_scan_worker,
            args=(provider_id, api_key, model, model2, file_paths, root, scan_label, skipped_files, bool(selected_folder), deep_analysis, apply_safe_patches, self.language_code),
            daemon=True,
        )
        worker.start()

    def _run_scan_worker(
        self,
        provider_id: str,
        api_key: str,
        model: str,
        model2: str,
        file_paths: list[str],
        root: str,
        scan_label: str,
        skipped_files: list[dict[str, str]],
        is_folder: bool,
        deep_analysis: bool = False,
        apply_safe_patches: bool = False,
        language: str = "tr",
    ) -> None:
        last_reported = 0

        def on_progress(received_bytes: int) -> None:
            nonlocal last_reported
            if received_bytes - last_reported >= 512:
                last_reported = received_bytes
                kb = received_bytes / 1024.0
                self.after(
                    0,
                    lambda k=kb: self.is_scanning
                    and self.status_label.configure(
                        text=self._t(f"{PROVIDERS[provider_id]['short_name']} ({model}) yanıt akışı alınıyor... ({k:.1f} KB)")
                    ),
                )

        def on_status(msg: str) -> None:
            self.after(0, lambda m=msg: self.is_scanning and self.status_label.configure(text=self._t(m)))

        try:
            results: list[ScanResult] = []
            for index, file_path in enumerate(file_paths, start=1):
                last_reported = 0
                if is_folder:
                    relative = os.path.relpath(file_path, root).replace("\\", "/")
                    on_status(f"Dosya {index}/{len(file_paths)} taranıyor: {relative}")
                    try:
                        load_file_safely(file_path, MAX_FILE_BYTES)
                    except ScannerError as exc:
                        skipped_files.append({"file": relative, "reason": str(exc)})
                        continue
                if apply_safe_patches and not is_folder:
                    applied = apply_safe_python_secret_patch(file_path)
                    if applied:
                        on_status(f"Güvenli otomatik yama uygulandı: {', '.join(applied)}")
                result = scan_file(
                    provider_id,
                    api_key,
                    model,
                    file_path,
                    model2=model2,
                    on_progress=on_progress,
                    on_status=on_status,
                    deep_analysis=deep_analysis,
                    language=language,
                )
                results.append(result)
            if not results:
                raise ScannerError("Hiçbir dosya taranamadı; dosyalar boş, ikili veya okunamıyor olabilir.")
            if is_folder:
                result = combine_scan_results(scan_label, root, results, skipped_files)
            else:
                result = results[0]
            self.after(0, self._on_scan_success, result)
        except TransientOverloadError as exc:
            self.after(
                0,
                self._on_scan_overload,
                provider_id,
                model,
                str(exc),
                is_folder,
                len(results),
            )
        except ScannerError as exc:
            self.after(0, self._on_scan_error, str(exc))
        except Exception as exc:
            self.after(0, self._on_scan_error, f"Beklenmeyen bir hata oluştu:\n{exc}")

    def _pick_alternative_model(self, provider_id: str, failed_model: str) -> str | None:
        models = self.fetched_models_cache.get(provider_id, [])
        candidates = [m for m in models if m != failed_model]
        if not candidates:
            return None
        # Önce kararlı/hızlı (flash, sol, lite, mini, sonnet, haiku) ve preview olmayanları tercih et
        def score(m: str) -> tuple[int, int]:
            low = m.lower()
            is_preview = 1 if ("preview" in low or "exp" in low) else 0
            is_fast = 0 if any(k in low for k in ("flash", "lite", "sol", "mini", "sonnet", "haiku", "argon")) else 1
            return (is_preview, is_fast)
        candidates.sort(key=score)
        return candidates[0]

    def _on_scan_overload(
        self,
        provider_id: str,
        failed_model: str,
        message: str,
        is_folder: bool = False,
        completed_files: int = 0,
    ) -> None:
        self._finish_scan_ui()
        alt = self._pick_alternative_model(provider_id, failed_model)
        if alt:
            self.status_label.configure(
                text=self._t(f"{failed_model} yoğun. Alternatif öneriliyor: {alt}")
            )
            repeated_scan_notice = ""
            if is_folder and completed_files:
                repeated_scan_notice = (
                    (
                        f"\n\n{completed_files} files in this folder were already scanned. "
                        "Retrying starts over and may incur API usage and charges again for those files."
                        if self.language_code == "en" else
                        f"\n\nBu klasörde {completed_files} dosya daha önce tarandı. "
                        "Yeniden deneme klasörü baştan tarayacağından bu dosyalar için API kullanımı "
                        "ve ücret tekrar oluşabilir."
                    )
                )
            retry_with_alt = messagebox.askyesno(
                self._t("Model Yoğun (Geçici Sunucu Hatası)"),
                (
                    f"{message}\n\nWould you like to retry now with the available alternative model "
                    f"'{alt}'?{repeated_scan_notice}"
                    if self.language_code == "en" else
                    f"{message}\n\nPlanınızdaki alternatif '{alt}' modeliyle hemen yeniden denemek ister misiniz?"
                    f"{repeated_scan_notice}"
                ),
            )
            if retry_with_alt:
                self.model_var.set(alt)
                self._start_scan()
            return
        self.status_label.configure(text=self._t("Sunucu geçici olarak yoğun (HTTP 503)."))
        messagebox.showerror(self._t("Model Yoğun (HTTP 503)"), self._t(message))

    def _on_scan_success(self, result: ScanResult) -> None:
        self._finish_scan_ui()
        self.last_result = result
        self.save_md_btn.configure(state="normal")
        self.copy_json_btn.configure(state="normal")
        self.status_label.configure(
            text=self._t(f"Tamamlandı ({result.timestamp}) • {len(result.bulgular)} bulgu tespit edildi.")
        )
        self._render_results(result)

    def _on_scan_error(self, message: str) -> None:
        self._finish_scan_ui()
        self.status_label.configure(text=self._t("Tarama başarısız oldu."))
        messagebox.showerror(self._t("Tarama Hatası"), self._t(message))

    def _finish_scan_ui(self) -> None:
        self.is_scanning = False
        self.progress.stop()
        self.language_combo.configure(state="readonly")
        self.scan_btn.configure(state="normal", text=self._t("🔍  Güvenlik Taramasını Başlat"))
        self.language_combo.configure(state="readonly")

    def _render_empty_state(self) -> None:
        for widget in self.results_inner.winfo_children():
            widget.destroy()

        box = tk.Frame(self.results_inner, bg=BG_APP)
        box.pack(expand=True, fill="both", padx=30, pady=80)

        tk.Label(
            box,
            text="🛡",
            bg=BG_APP,
            fg=TEXT_SUBTLE,
            font=("Segoe UI", 36),
        ).pack(pady=(0, 8))

        tk.Label(
            box,
            text=self._t("Henüz bir tarama yapılmadı"),
            bg=BG_APP,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 12, "bold"),
        ).pack(pady=(0, 4))

        tk.Label(
            box,
            text=self._t("Sol panelden sağlayıcınızı seçin, API anahtarınızı girin ve bir dosya yükleyin."),
            bg=BG_APP,
            fg=TEXT_MUTED,
            font=("Segoe UI", 9),
        ).pack()

    def _render_results(self, result: ScanResult) -> None:
        for widget in self.counts_frame.winfo_children():
            widget.destroy()
        for widget in self.results_inner.winfo_children():
            widget.destroy()

        # Başlık ve risk rozeti
        title = (
            f"Sonuçlar: {result.file_name} ({len(result.scanned_files)} dosya)"
            if result.scanned_files else f"Sonuçlar: {result.file_name}"
        )
        self.summary_title.configure(text=self._t(title))
        risk_color = self._risk_color(result.risk_skoru)
        self.risk_badge.configure(
            text=f"{self._t(result.genel_durum)}  •  {'Score' if self.language_code == 'en' else 'Skor'}: {result.risk_skoru}/100",
            bg=risk_color,
            fg="#ffffff",
        )

        # Özet metin
        extra = " (Dosya büyük olduğu için ilk kısım tarandı.)" if result.truncated else ""
        language_notice = ""
        if result.language != self.language_code:
            if self.language_code == "en":
                language_notice = "\n(Analysis text remains in Turkish; run a new scan to regenerate it in English.)"
            else:
                language_notice = "\n(Analiz metni İngilizce oluşturuldu; Türkçe üretmek için yeniden tarayın.)"
        self.summary_text_label.configure(
            text=result.ozet + language_notice + (
                " (Only the first portion of this large file was scanned.)"
                if self.language_code == "en" and result.truncated else
                " (Dosya büyük olduğu için ilk kısım tarandı.)"
                if result.truncated else ""
            ),
            fg=TEXT_PRIMARY,
        )

        # Şiddet sayaç rozetleri
        counts = result.severity_counts()
        for level in ("Kritik", "Yüksek", "Orta", "Düşük", "Bilgi"):
            pill = tk.Label(
                self.counts_frame,
                text=f"{self._t(level)}: {counts[level]}",
                bg=BG_CARD_ALT,
                fg=SEVERITY_COLORS[level] if counts[level] > 0 else TEXT_SUBTLE,
                font=("Segoe UI", 8, "bold"),
                padx=9,
                pady=3,
            )
            pill.pack(side="left", padx=(0, 6))

        wrap_width = max(420, self.canvas.winfo_width() - 95)

        if result.prompt_injection_detected:
            alert_banner = tk.Frame(
                self.results_inner,
                bg="#450a0a",
                highlightthickness=1,
                highlightbackground="#ef4444",
            )
            alert_banner.pack(fill="x", padx=12, pady=(10, 4))
            msg = (
                "⚠ PROMPT INJECTION / MANIPULATION DETECTED"
                if self.language_code == "en" else
                "⚠ PROMPT INJECTION / MANİPÜLASYON TESPİT EDİLDİ"
            )
            if result.manipulation_summary:
                msg += f"\n{result.manipulation_summary}"
            alert_text = tk.Label(
                alert_banner,
                text=msg,
                bg="#450a0a",
                fg="#fecaca",
                font=("Segoe UI", 9, "bold"),
                justify="left",
                anchor="w",
                wraplength=wrap_width,
                padx=12,
                pady=10,
            )
            alert_text.pack(fill="x")
            self._bind_responsive_wrap(alert_text)

        if not result.bulgular:
            ok_card = tk.Frame(self.results_inner, bg="#064e3b", highlightthickness=1, highlightbackground="#059669")
            ok_card.pack(fill="x", padx=14, pady=18)
            tk.Label(
                ok_card,
                text=self._t("✓ Belirgin bir güvenlik açıklığı tespit edilmedi."),
                bg="#064e3b",
                fg="#a7f3d0",
                font=("Segoe UI", 11, "bold"),
                pady=18,
            ).pack()
            return

        for idx, finding in enumerate(result.bulgular, start=1):
            sev_color = SEVERITY_COLORS.get(finding.seviye, TEXT_MUTED)

            card = tk.Frame(
                self.results_inner,
                bg=BG_CARD,
                highlightthickness=1,
                highlightbackground=BORDER,
            )
            card.pack(fill="x", padx=12, pady=(10 if idx == 1 else 6, 6))

            # Sol renk şeridi
            tk.Frame(card, bg=sev_color, width=5).pack(side="left", fill="y")

            content = tk.Frame(card, bg=BG_CARD)
            content.pack(side="left", fill="both", expand=True, padx=14, pady=12)

            top_row = tk.Frame(content, bg=BG_CARD)
            top_row.pack(fill="x", pady=(0, 6))

            tk.Label(
                top_row,
                text=self._t(finding.seviye).upper(),
                bg=sev_color,
                fg="#0f172a" if finding.seviye == "Orta" else "#ffffff",
                font=("Segoe UI", 7, "bold"),
                padx=7,
                pady=2,
            ).pack(side="left", padx=(0, 8))

            tk.Label(
                top_row,
                text=self._t(
                    f"{finding.source_file}  •  Satır: {finding.satir}  •  {finding.kategori}"
                    if finding.source_file else f"Satır: {finding.satir}  •  {finding.kategori}"
                ),
                bg=BG_CARD,
                fg=TEXT_MUTED,
                font=("Segoe UI", 8),
            ).pack(side="right", padx=(8, 0))

            finding_title = tk.Label(
                top_row,
                text=translate_finding_text(finding.baslik, self.language_code),
                bg=BG_CARD,
                fg=TEXT_PRIMARY,
                font=("Segoe UI", 10, "bold"),
                anchor="w",
                justify="left",
                wraplength=max(240, wrap_width - 210),
            )
            finding_title.pack(side="left", fill="x", expand=True)
            self._bind_responsive_wrap(finding_title)

            if finding.aciklama:
                finding_description = tk.Label(
                    content,
                    text=translate_finding_text(finding.aciklama, self.language_code),
                    bg=BG_CARD,
                    fg="#e2e8f0",
                    font=("Segoe UI", 9),
                    justify="left",
                    anchor="w",
                    wraplength=wrap_width,
                )
                finding_description.pack(fill="x", pady=(0, 8))
                self._bind_responsive_wrap(finding_description)

            if finding.cozum:
                sol_box = tk.Frame(content, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER)
                sol_box.pack(fill="x")
                solution_text = tk.Label(
                    sol_box,
                    text=self._t("Çözüm Önerisi:") + "\n" + translate_finding_text(finding.cozum, self.language_code),
                    bg=BG_INPUT,
                    fg="#a7f3d0",
                    font=("Consolas", 8),
                    justify="left",
                    anchor="w",
                    wraplength=max(360, wrap_width - 24),
                )
                solution_text.pack(fill="x", padx=10, pady=8)
                self._bind_responsive_wrap(solution_text)

        self.canvas.yview_moveto(0)

    def _risk_color(self, score: int) -> str:
        if score >= 80:
            return "#dc2626"
        if score >= 60:
            return "#ea580c"
        if score >= 35:
            return "#ca8a04"
        if score >= 15:
            return "#0284c7"
        return SUCCESS

    def _save_markdown_report(self) -> None:
        if not self.last_result:
            return
        report_prefix = "security_report" if self.language_code == "en" else "guvenlik_raporu"
        default_name = f"{report_prefix}_{os.path.splitext(self.last_result.file_name)[0]}.md"
        save_path = filedialog.asksaveasfilename(
            title=self._t("Markdown Raporu Kaydet"),
            initialfile=default_name,
            defaultextension=".md",
            filetypes=[
                (self._t("Markdown Dosyası"), "*.md"),
                (self._t("Tüm Dosyalar"), "*.*"),
            ],
        )
        if not save_path:
            return
        try:
            with open(save_path, "w", encoding="utf-8") as f:
                f.write(export_report_markdown(self.last_result, language=self.language_code))
        except OSError as exc:
            messagebox.showerror(self._t("Kaydetme Hatası"), self._t(f"Rapor dosyaya yazılamadı:\n{exc}"))
            return
        self.status_label.configure(text=self._t(f"Rapor kaydedildi: {os.path.basename(save_path)}"))
        messagebox.showinfo(self._t("Kaydedildi"), self._t(f"Rapor başarıyla kaydedildi:\n{save_path}"))

    def _copy_json(self) -> None:
        if not self.last_result:
            return
        payload = json.dumps(result_to_dict(self.last_result), ensure_ascii=False, indent=2)
        self.clipboard_clear()
        self.clipboard_append(payload)
        self.status_label.configure(text=self._t("Tarama sonucu JSON olarak panoya kopyalandı."))

    def _clear_results(self) -> None:
        self.last_result = None
        self.save_md_btn.configure(state="disabled")
        self.copy_json_btn.configure(state="disabled")
        self.summary_title.configure(text=self._t("Tarama Sonuçları"))
        self.risk_badge.configure(text=self._t("Bekleniyor"), bg=BG_CARD_ALT, fg=TEXT_MUTED)
        self.summary_text_label.configure(
            text=self._t(
                "Bir dosya taradığınızda yapay zekâ tarafından tespit edilen güvenlik açıklıkları, "
                "satır numaraları, risk seviyeleri ve çözüm önerileri burada kartlar halinde listelenir."
            ),
            fg=TEXT_MUTED,
        )
        for widget in self.counts_frame.winfo_children():
            widget.destroy()
        self._render_empty_state()
        self.status_label.configure(text=self._t("Sonuçlar temizlendi."))


def main() -> None:
    app = GuvenlikTarayiciApp()
    app.mainloop()


if __name__ == "__main__":
    main()
