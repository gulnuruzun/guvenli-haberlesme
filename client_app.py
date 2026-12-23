"""
Modern Masaüstü İstemcisi (CustomTkinter)
Çalıştırmak için: python client_app.py
Mevcut client.py, kex.py, protocol.py ve server.py ile %100 uyumludur.
"""
import os
import queue
import threading
import time
import customtkinter as ctk
from tkinter import filedialog, messagebox

from client import SecureClient, RECV_DIR
from kex import METHODS
from protocol import DEFAULT_PORT

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class CryptoDesktopApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Güvenli Haberleşme | Kriptoloji Masaüstü İstemcisi")
        self.geometry("1060x680")
        self.minsize(900, 580)

        self.ev_queue = queue.Queue()
        self.client = None
        self.connected = False
        self.msg_count = 0
        self.file_count = 0

        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(120, self._poll_events)

    # ------------------------------------------------------------- Arayüz
    def _build_layout(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # SOL PANEL: Bağlantı ve Canlı Metrikler
        self.sidebar = ctk.CTkFrame(self, width=280, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        ctk.CTkLabel(
            self.sidebar, text="🔐 Güvenli Haberleşme",
            font=ctk.CTkFont(size=18, weight="bold")
        ).pack(padx=16, pady=(18, 2), anchor="w")
        ctk.CTkLabel(
            self.sidebar, text="KTÜ • Bilgi Güvenliği ve Kriptoloji",
            font=ctk.CTkFont(size=11), text_color="gray70"
        ).pack(padx=16, pady=(0, 12), anchor="w")

        # Giriş alanları
        self.host_var = ctk.StringVar(value="127.0.0.1")
        self.port_var = ctk.StringVar(value=str(DEFAULT_PORT))
        self.name_var = ctk.StringVar(value="MacClient")
        self.mode_var = ctk.StringVar(value="secure")
        self.method_var = ctk.StringVar(value="ecc")
        self.aes_var = ctk.StringVar(value="lib")

        self._add_field("Sunucu IP", self.host_var)
        self._add_field("Port", self.port_var)
        self._add_field("İstemci Adı", self.name_var)

        self._add_combo("Mod", self.mode_var, ["secure", "insecure"], self._on_mode_change)
        self.method_menu = self._add_combo("Anahtar Değişim Yöntemi", self.method_var, list(METHODS))
        self.aes_menu = self._add_combo("AES Arka Ucu", self.aes_var, ["lib", "manual"])

        self.btn_connect = ctk.CTkButton(
            self.sidebar, text="Bağlan", height=36,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._toggle_connect
        )
        self.btn_connect.pack(fill="x", padx=16, pady=(14, 8))

        # Durum rozeti
        self.status_badge = ctk.CTkLabel(
            self.sidebar, text="● Bağlı Değil", corner_radius=8,
            fg_color="#3A3A3C", text_color="white", height=28,
            font=ctk.CTkFont(size=12, weight="bold")
        )
        self.status_badge.pack(fill="x", padx=16, pady=(0, 12))

        # Canlı Kriptografi Metrik Kartı
        metrics_card = ctk.CTkFrame(self.sidebar, corner_radius=10)
        metrics_card.pack(fill="x", padx=16, pady=6)
        ctk.CTkLabel(
            metrics_card, text="El Sıkışma (KEX) Metrikleri",
            font=ctk.CTkFont(size=12, weight="bold")
        ).pack(anchor="w", padx=12, pady=(10, 4))

        self.lbl_total_ms = self._metric_row(metrics_card, "Toplam Süre:", "-")
        self.lbl_srv_ms = self._metric_row(metrics_card, "Sunucu Üretim:", "-")
        self.lbl_cli_ms = self._metric_row(metrics_card, "İstemci Üretim:", "-")
        self.lbl_bytes = self._metric_row(metrics_card, "El Sıkışma Boyutu:", "-")
        self.lbl_stats = self._metric_row(metrics_card, "Mesaj / PDF:", "0 / 0")
        ctk.CTkFrame(metrics_card, height=4, fg_color="transparent").pack()

        # Tema seçici (Alt)
        ctk.CTkSwitch(
            self.sidebar, text="Açık Tema",
            command=lambda: ctk.set_appearance_mode(
                "Light" if ctk.get_appearance_mode() == "Dark" else "Dark"
            )
        ).pack(side="bottom", anchor="w", padx=16, pady=14)

        # SAĞ PANEL: Sohbet + Alt Gönderim Çubuğu
        main = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=14, pady=14)
        main.grid_rowconfigure(1, weight=1)
        main.grid_columnconfigure(0, weight=1)

        # Üst bilgi çubuğu
        header = ctk.CTkFrame(main, height=44, corner_radius=10)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.header_info = ctk.CTkLabel(
            header, text="Oturum bekleniyor — IP, mod ve yöntem seçip Bağlan'a basın.",
            font=ctk.CTkFont(size=12)
        )
        self.header_info.pack(side="left", padx=14, pady=10)

        ctk.CTkButton(
            header, text="Temizle", width=80, height=28,
            fg_color="transparent", border_width=1,
            command=self._clear_chat
        ).pack(side="right", padx=10, pady=8)

        # Mesaj ve Sistem Log Alanı
        self.chat_box = ctk.CTkTextbox(
            main, font=ctk.CTkFont(family="Menlo", size=12),
            corner_radius=10, wrap="word"
        )
        self.chat_box.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        self.chat_box.configure(state="disabled")

        # Alt Gönderim Çubuğu
        bottom = ctk.CTkFrame(main, corner_radius=10)
        bottom.grid(row=2, column=0, sticky="ew")
        bottom.grid_columnconfigure(0, weight=1)

        self.entry_msg = ctk.CTkEntry(
            bottom, height=40, placeholder_text="Mesajınızı yazın ve Enter'a basın..."
        )
        self.entry_msg.grid(row=0, column=0, sticky="ew", padx=(10, 8), pady=10)
        self.entry_msg.bind("<Return>", lambda e: self._send_text())

        self.btn_send = ctk.CTkButton(
            bottom, text="Gönder", width=95, height=40, command=self._send_text
        )
        self.btn_send.grid(row=0, column=1, padx=(0, 8), pady=10)

        self.btn_pdf = ctk.CTkButton(
            bottom, text="PDF Gönder", width=120, height=40,
            fg_color="#2E7D32", hover_color="#1B5E20",
            command=self._send_pdf
        )
        self.btn_pdf.grid(row=0, column=2, padx=(0, 10), pady=10)

        self._set_controls_state(False)

    def _add_field(self, label, var):
        ctk.CTkLabel(self.sidebar, text=label, font=ctk.CTkFont(size=11)).pack(
            padx=16, pady=(6, 0), anchor="w"
        )
        e = ctk.CTkEntry(self.sidebar, textvariable=var, height=30)
        e.pack(fill="x", padx=16, pady=(2, 0))
        return e

    def _add_combo(self, label, var, values, cmd=None):
        ctk.CTkLabel(self.sidebar, text=label, font=ctk.CTkFont(size=11)).pack(
            padx=16, pady=(6, 0), anchor="w"
        )
        cb = ctk.CTkComboBox(self.sidebar, variable=var, values=values, height=30,
                             state="readonly", command=cmd)
        cb.pack(fill="x", padx=16, pady=(2, 0))
        return cb

    def _metric_row(self, parent, key, val):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=2)
        ctk.CTkLabel(row, text=key, font=ctk.CTkFont(size=11), text_color="gray70").pack(side="left")
        lbl = ctk.CTkLabel(row, text=val, font=ctk.CTkFont(size=11, weight="bold"))
        lbl.pack(side="right")
        return lbl

    # ------------------------------------------------------------- İşlevler
    def _on_mode_change(self, choice):
        st = "readonly" if choice == "secure" else "disabled"
        self.method_menu.configure(state=st)
        self.aes_menu.configure(state=st)

    def _set_controls_state(self, is_connected):
        st = "normal" if is_connected else "disabled"
        self.entry_msg.configure(state=st)
        self.btn_send.configure(state=st)
        self.btn_pdf.configure(state=st)

    def _append(self, text):
        ts = time.strftime("%H:%M:%S")
        self.chat_box.configure(state="normal")
        self.chat_box.insert("end", f"[{ts}] {text}\n")
        self.chat_box.see("end")
        self.chat_box.configure(state="disabled")

    def _clear_chat(self):
        self.chat_box.configure(state="normal")
        self.chat_box.delete("1.0", "end")
        self.chat_box.configure(state="disabled")

    def _toggle_connect(self):
        if not self.connected:
            try:
                host = self.host_var.get().strip()
                port = int(self.port_var.get().strip())
                name = self.name_var.get().strip() or "Istemci"
                mode = self.mode_var.get()
                method = self.method_var.get()
                aes = self.aes_var.get()

                c = SecureClient(
                    host, port, name, mode, method, aes,
                    on_event=lambda k, d: self.ev_queue.put((k, d)),
                    recv_dir=RECV_DIR
                )
                m = c.connect()
            except Exception as e:
                messagebox.showerror("Bağlantı Hatası", str(e))
                return

            self.client = c
            self.connected = True
            self.btn_connect.configure(text="Bağlantıyı Kes", fg_color="#C62828", hover_color="#8E0000")
            self._set_controls_state(True)

            if mode == "secure":
                self.status_badge.configure(text=f"● GÜVENLİ ({method.upper()} / AES-{aes})", fg_color="#2E7D32")
                self.header_info.configure(text=f"Bağlı: {name} → {host}:{port} | Mod: SECURE ({method.upper()}, AES: {aes})")
                self.lbl_total_ms.configure(text=f"{m['total_ms']:.2f} ms")
                self.lbl_srv_ms.configure(text=f"{m['server_keygen_ms']:.2f} ms")
                self.lbl_cli_ms.configure(text=f"{m['client_keygen_ms']:.2f} ms")
                self.lbl_bytes.configure(text=f"{m['bytes_sent'] + m['bytes_received']} B")
                self._append(f"SİSTEM: Güvenli oturum kuruldu ({method.upper()}, AES-{aes}) — {m['total_ms']:.2f} ms, {m['bytes_sent']+m['bytes_received']} bayt")
            else:
                self.status_badge.configure(text="● GÜVENSİZ (Düz Metin)", fg_color="#E65100")
                self.header_info.configure(text=f"Bağlı: {name} → {host}:{port} | Mod: INSECURE (Şifresiz!)")
                self._append("SİSTEM: Güvensiz (düz metin) oturum başlatıldı. Wireshark'ta içerik açıkça görülür.")
        else:
            self._disconnect()

    def _disconnect(self):
        if self.client:
            self.client.close()
            self.client = None
        self.connected = False
        self.btn_connect.configure(text="Bağlan", fg_color="#1F6AA5", hover_color="#144870")
        self.status_badge.configure(text="● Bağlı Değil", fg_color="#3A3A3C")
        self.header_info.configure(text="Bağlantı kesildi.")
        self._set_controls_state(False)
        self._append("SİSTEM: Bağlantı kapatıldı.")

    def _send_text(self):
        if not self.client:
            return
        t = self.entry_msg.get().strip()
        if not t:
            return
        try:
            self.client.send_text(t)
            self.msg_count += 1
            self.lbl_stats.configure(text=f"{self.msg_count} / {self.file_count}")
            self._append(f"BEN ({self.name_var.get()}): {t}")
            self.entry_msg.delete(0, "end")
        except Exception as e:
            messagebox.showerror("Gönderim Hatası", str(e))

    def _send_pdf(self):
        if not self.client:
            return
        path = filedialog.askopenfilename(filetypes=[("PDF Dosyası", "*.pdf")])
        if not path:
            return

        def worker():
            try:
                size = self.client.send_pdf(path)
                self.ev_queue.put(("sent_pdf", (os.path.basename(path), size)))
            except Exception as e:
                self.ev_queue.put(("error", f"PDF gönderim hatası: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_events(self):
        while not self.ev_queue.empty():
            k, d = self.ev_queue.get()
            if k == "text":
                self.msg_count += 1
                self.lbl_stats.configure(text=f"{self.msg_count} / {self.file_count}")
                self._append(f"{d[0]}: {d[1]}")
            elif k == "file":
                self.file_count += 1
                self.lbl_stats.configure(text=f"{self.msg_count} / {self.file_count}")
                status = "SHA-256 DOĞRU ✓" if d[2] else "SHA-256 HATALI ✗"
                self._append(f"PDF ALINDI ({d[0]}): {d[1]}  [{status}]")
            elif k == "sent_pdf":
                self.file_count += 1
                self.lbl_stats.configure(text=f"{self.msg_count} / {self.file_count}")
                self._append(f"PDF GÖNDERİLDİ: {d[0]} ({d[1]} bayt)")
            elif k == "info":
                self._append(f"BİLGİ: {d}")
            elif k == "error":
                self._append(f"HATA: {d}")
        self.after(120, self._poll_events)

    def _on_close(self):
        if self.client:
            self.client.close()
        self.destroy()


if __name__ == "__main__":
    app = CryptoDesktopApp()
    app.mainloop()