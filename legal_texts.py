"""TriageGuard için kısa gizlilik ve veri akışı bilgilendirmesi."""

KVKK_AYDINLATMA_METNI = """GİZLİLİK VE VERİ AKIŞI NOTU

TriageGuard kullanıcı bilgisayarında çalışır. Uygulama geliştiricisi tarafından işletilen ara sunucu,
veritabanı, telemetri veya arka plan üçüncü parti hizmeti yoktur.

API anahtarları masaüstü uygulamasında yalnızca RAM'de tutulur ve uygulama tarafından diske
yazılmaz. API anahtarları günlüklerde, hata mesajlarında veya raporlarda gösterilmez.

"Güvenlik Taramasını Başlat" seçildiğinde, seçilen dosya/klasörün en fazla 200 KB'lık uygun
içeriği kullanıcının kendi API anahtarıyla seçilen sağlayıcının resmi HTTPS API'sine doğrudan gider:
Google Gemini, OpenAI veya Anthropic. Klasör taramasında her uygun dosya ayrı istektir.

Veri aktarımı gizlenmez. Gönderilen kodun saklanması, eğitim için kullanılması, veri işleme süresi
ve konumu seçilen sağlayıcının hesabı, abonelik planı ve gizlilik politikası tarafından belirlenir.
Sağlayıcıların güncel gizlilik politikalarını inceleyin:
https://policies.google.com/privacy
https://openai.com/privacy/
https://www.anthropic.com/privacy

Canlı sırları, API anahtarlarını, kişisel verileri ve hassas bilgileri taramadan önce maskeleyin.
Yapay zekâ destekli sonuçlar olasılıksal olabilir; yanlış pozitif/negatif çıkabilir ve profesyonel
güvenlik incelemesinin yerini tutmaz.
"""

KVKK_AYDINLATMA_METNI_EN = """PRIVACY AND DATA FLOW NOTICE

TriageGuard runs on the user's computer. There is no intermediary server, database, telemetry,
or background third-party service operated by the application developer.

API keys are kept only in RAM by the desktop app and are not written to disk. Keys are not
shown in logs, error messages, or reports.

When a scan starts, selected source content (up to 200 KB per eligible file) is sent directly
over HTTPS to the official API of the user-selected provider: Google Gemini, OpenAI, or Anthropic.
Folder scans create one request per eligible file.

This data transfer is not hidden. Provider-side storage, retention, training use, processing
location, and account behavior are governed by the selected provider's terms and privacy policy:
https://policies.google.com/privacy
https://openai.com/privacy/
https://www.anthropic.com/privacy

Mask live secrets, API keys, personal data, and sensitive information before scanning.
AI-assisted results are probabilistic and may have false positives or false negatives; they do
not replace professional security review.
"""
