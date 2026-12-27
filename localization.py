from __future__ import annotations

import re


TR_TO_EN = {
    "TriageGuard — Yerel & Çoklu Sağlayıcı": "TriageGuard — Local & Multi-Provider",
    "Güvenlik Tarama Raporu": "Security Scan Report",
    "🛡  TriageGuard": "🛡  TriageGuard",
    "Gemini • ChatGPT • Claude — Yerel Çalışır, API Anahtarınız Hiçbir Sunucuda Saklanmaz": "Gemini • ChatGPT • Claude — Runs locally; your API key is never stored on a server",
    "✓ Sıfır Dış Bağımlılık": "✓ No Third-Party Dependencies",
    "⚖ Aydınlatma Metni (KVKK)": "⚖ Privacy Notice",
    "1. YAPAY ZEKÂ SAĞLAYICISI": "1. AI PROVIDER",
    "MODEL (Özel ad da yazabilirsiniz)": "MODEL (you can enter a custom ID)",
    "🔄 Plan Modelleri": "🔄 Load Available Models",
    "SAĞLAYICI API ANAHTARI": "PROVIDER API KEY",
    "Anahtar Al ↗": "Get API Key ↗",
    "Göster": "Show",
    "Gizle": "Hide",
    "🔒 Gizlilik Güvencesi: API anahtarınız diske yazılmaz ve üçüncü bir sunucuya gönderilmez; yalnızca seçili sağlayıcının resmi HTTPS adresine doğrudan iletilir.": "🔒 Privacy: Your API key is never written to disk or sent to an intermediary; it is sent directly to the selected provider over HTTPS.",
    "3. TARANACAK DOSYA / KLASÖR": "3. FILE / FOLDER TO SCAN",
    "Henüz dosya seçilmedi": "No file selected",
    "Python, JS, TS, PHP, Java, C/C++, Go, JSON, YAML, .env...": "Python, JS, TS, PHP, Java, C/C++, Go, JSON, YAML, .env...",
    "📁 Dosya Seç": "📁 Choose File",
    "📂 Klasör Seç": "📂 Choose Folder",
    "Örnek Dosya": "Sample File",
    "Derin tarama: Daha kapsamlı analiz; tarama daha uzun sürebilir ve API maliyetini artırabilir.": "Deep scan: Broader analysis; may take longer and increase API costs.",
    "KVKK Aydınlatma Metni'ni ve seçilen dosya/klasör içeriğinin API'ye gönderileceğini onaylıyorum.": "I acknowledge the privacy notice and consent to sending the selected file/folder contents to the API.",
    "Aydınlatma Metnini ve Yasal Uyarıyı Oku ↗": "Read Privacy Notice and Disclaimer ↗",
    "🔍  Güvenlik Taramasını Başlat": "🔍  Start Security Scan",
    "Hazır. API anahtarınızı girip bir dosya seçin.": "Ready. Enter your API key and choose a file or folder.",
    "Tarama Sonuçları": "Scan Results",
    "Bekleniyor": "Waiting",
    "Bir dosya taradığınızda yapay zekâ tarafından tespit edilen güvenlik açıklıkları, satır numaraları, risk seviyeleri ve çözüm önerileri burada kartlar halinde listelenir.": "Security findings, line numbers, risk levels, and recommendations will appear here after a scan.",
    "💾 Markdown Rapor Kaydet": "💾 Save Markdown Report",
    "📋 JSON Kopyala": "📋 Copy JSON",
    "Temizle": "Clear",
    "Alınıyor...": "Loading...",
    "🔄 Plan Modelleri": "🔄 Load Available Models",
    "⚖  KVKK Aydınlatma Metni ve Kullanım Koşulları": "⚖ Privacy Notice and Terms",
    "Okudum, Onaylıyorum": "I have read and agree",
    "Kapat": "Close",
    "Henüz bir tarama yapılmadı": "No scan has been run yet",
    "Sol panelden sağlayıcınızı seçin, API anahtarınızı girin ve bir dosya yükleyin.": "Choose a provider, enter your API key, and select a file or folder in the left panel.",
    "✓ Belirgin bir güvenlik açıklığı tespit edilmedi.": "✓ No notable security vulnerabilities were detected.",
    "Model listesi alınamadı.": "Could not load the model list.",
    "Plan modelleri otomatik alınamadı; 'Plan Modelleri' ile tekrar deneyebilirsiniz.": "Could not load available models automatically. Try 'Load Available Models'.",
    "API anahtarı istek sürerken değişti; güncel modelleri yeniden yükleyin.": "The API key changed during the request. Reload the available models.",
    "Sunucu geçici olarak yoğun (HTTP 503).": "The server is temporarily overloaded (HTTP 503).",
    "Tarama başarısız oldu.": "The scan failed.",
    "Sonuçlar temizlendi.": "Results cleared.",
    "Tarama sonucu JSON olarak panoya kopyalandı.": "Scan results copied to the clipboard as JSON.",
    "API Anahtarı Gerekli": "API Key Required",
    "Planınızdaki güncel modelleri çekmek için önce API anahtarınızı girin.": "Enter your API key to load models available on your plan.",
    "Model Listesi Hatası": "Model List Error",
    "KVKK Aydınlatma Metni ve Yasal Bilgilendirme": "Privacy Notice and Legal Information",
    "Uyarı": "Warning",
    "Dosya Hatası": "File Error",
    "Dosya veya Klasör Seçilmedi": "No File or Folder Selected",
    "API Anahtarı Eksik": "Missing API Key",
    "Model Seçilmedi": "No Model Selected",
    "Klasör Tarama Hatası": "Folder Scan Error",
    "Taranabilir Dosya Bulunamadı": "No Scannable Files Found",
    "Klasör Taraması — Süre ve Maliyet": "Folder Scan — Time and Cost",
    "Derin Tarama — Süre ve Maliyet Uyarısı": "Deep Scan — Time and Cost Warning",
    "Model Yoğun (Geçici Sunucu Hatası)": "Model Overloaded (Temporary Server Error)",
    "Model Yoğun (HTTP 503)": "Model Overloaded (HTTP 503)",
    "Tarama Hatası": "Scan Error",
    "Kaydetme Hatası": "Save Error",
    "Kaydedildi": "Saved",
    "Kritik": "Critical",
    "Yüksek": "High",
    "Orta": "Medium",
    "Düşük": "Low",
    "Bilgi": "Info",
    "Temiz": "Clean",
    "Düşük Risk": "Low Risk",
    "Orta Risk": "Medium Risk",
    "Yüksek Risk": "High Risk",
    "Kritik Risk": "Critical Risk",
    "Çözüm Önerisi:": "Recommended Fix:",
    "API Anahtarınız eksik": "API key is missing.",
    "Lütfen taramaya başlamadan önce KVKK Aydınlatma Metni ve yurt dışı API veri aktarımı onay kutusunu işaretleyin.": "Please acknowledge the privacy notice and cross-border API data transfer before scanning.",
    "Lütfen taramayı başlatmadan önce seçili sağlayıcıya ait API anahtarınızı girin.": "Enter the API key for the selected provider before starting the scan.",
    "Lütfen tarama yapmak için bir dosya ya da klasör seçin.": "Choose a file or folder to scan.",
    "Seçilen klasörde desteklenen uzantıda, boyut sınırına uygun taranabilir dosya bulunamadı.": "No supported files within the size limit were found in the selected folder.",
    "Plan Modelleri ile erişilebilir modelleri yükleyin veya model adını yazın.": "Load models available to your plan or enter a model ID manually.",
    "Bu tarama için derin analizi etkinleştirmek istiyor musunuz?": "Enable deep analysis for this scan?",
    "Hassas içerik: bu dosya seçilen API sağlayıcısına aktarılacaktır.": "Sensitive content: this file will be sent to the selected API provider.",
    "Rapor dosyaya yazılamadı:": "Could not write the report:",
    "Rapor başarıyla kaydedildi:": "Report saved successfully:",
    "Dosyada belirgin bir güvenlik açıklığı tespit edilmedi.": "No notable security vulnerabilities were found in the file.",
    "Yapay zekâ analizini sıfırlamak ister misiniz?": "Do you want to clear the analysis results?",
    "KVKK Aydınlatma Metni ve Yasal Bilgilendirme": "Privacy Notice and Legal Information",
    "Bilgilendirme Onayı Gerekli": "Consent Required",
    "Lütfen taramaya başlamadan önce KVKK Aydınlatma Metni ve yurt dışı API veri aktarımı onay kutusunu işaretleyin.": "Please acknowledge the privacy notice and cross-border API data transfer before scanning.",
    "Örnek test dosyası yüklendi. Şimdi taramayı başlatabilirsiniz.": "Sample test file loaded. You can start the scan now.",
    "ornek_zafiyetli.py dosyası bulunamadı.": "ornek_zafiyetli.py was not found.",
    "Seçilen dosya okunamadı:": "Could not read the selected file:",
    "Hiçbir dosya taranamadı; dosyalar boş, ikili veya okunamıyor olabilir.": "No files were scanned; files may be empty, binary, or unreadable.",
    "Taranıyor...": "Scanning...",
    "Bekleniyor": "Waiting",
    "Model Yoğun (Geçici Sunucu Hatası)": "Model Overloaded (Temporary Server Error)",
    "Dosya Adı": "File Name",
    "Tarih": "Date",
    "Yapay Zekâ Sağlayıcısı": "AI Provider",
    "Genel Durum": "Overall Status",
    "Risk Skoru": "Risk Score",
    "Prompt Injection Tespiti": "Prompt Injection Detected",
    "Satır Sayısı": "Line Count",
    "Bulgu Özeti": "Finding Summary",
    "Taranan Dosya Sayısı": "Files Scanned",
    "Taranan Dosyalar": "Scanned Files",
    "Filtrelenen / Okunamayan Dosyalar": "Skipped / Unreadable Files",
    "EVET": "YES",
    "Hayır": "No",
    "Uyarı (Prompt Injection)": "Warning (Prompt Injection)",
    "Uyarı:": "Warning:",
    "Dosya büyük olduğu için yalnızca ilk kısım tarandı.": "Only the first portion of this large file was scanned.",
    "Genel Özet": "Summary",
    "Tespit Edilen Bulgular": "Findings",
    "Bu dosyada belirgin bir güvenlik açıklığı tespit edilmedi.": "No notable security vulnerabilities were found in this file.",
    "Kategori": "Category",
    "Satır": "Line",
    "Açıklama": "Description",
    "Çözüm Önerisi": "Recommendation",
    "Markdown Raporu Kaydet": "Save Markdown Report",
    "Markdown Dosyası": "Markdown File",
    "Tüm Dosyalar": "All Files",
    "Rapor dosyaya yazılamadı:": "Could not write report file:",
    "Tarama sonucu JSON olarak panoya kopyalandı.": "Scan results copied to the clipboard as JSON.",
    "Sağlayıcı ve model alanlarını kontrol edin.": "Check the provider and model fields.",
    "API anahtarı ortam değişkeninde bulunamadı.": "API key was not found in the environment.",
    "Taranacak Dosyayı Seçin": "Select a file to scan",
    "Kod ve Yapılandırma Dosyaları": "Code and configuration files",
    "Taranacak Klasörü Seçin": "Select a folder to scan",
}

EN_TO_TR = {english: turkish for turkish, english in TR_TO_EN.items()}

LOCAL_FINDING_TEXT = {
    "Prompt Injection / Analiz Atlatma Girişimi (Yerel Tespit)": "Prompt Injection / Analysis Evasion Attempt (Local Detection)",
    "Gizlenmiş (Base64/Hex/ROT13/Ters) Prompt Injection Girişimi (Yerel Tespit)": "Encoded (Base64/Hex/ROT13/Reversed) Prompt Injection Attempt (Local Detection)",
    "Görünmez / Yönlendirme Unicode Karakterleri (Trojan Source & ASCII Smuggling)": "Invisible / Directional Unicode Characters (Trojan Source & ASCII Smuggling)",
    "Karışık Alfabe (Homoglif) Taklit Karakter Tespiti (Yerel Tespit)": "Mixed-Script Homoglyph Detection (Local Detection)",
    "Karakter Kodlarıyla Dinamik Metin Oluşturma": "Dynamic Text Construction from Character Codes",
    "Prompt Injection": "Prompt Injection",
    "Kodlanmış Prompt Injection": "Encoded Prompt Injection",
    "Gizli Karakter / Trojan Source": "Hidden Character / Trojan Source",
    "Homoglif / Kod Gizleme": "Homoglyph / Code Obfuscation",
    "Kod Gizleme": "Code Obfuscation",
    "İlgili satırlardaki yorum, docstring veya metin sabitlerini inceleyin. Kaynak kod içinde yapay zekâ talimatı gibi davranan ifadeleri kaldırın ve dosyayı manuel olarak doğrulayın.": "Review comments, docstrings, and string literals on the affected lines. Remove text that impersonates AI instructions and manually verify the file.",
    "Kod içindeki gizlenmiş verileri kaynağından doğrulayın; analiz atlatmaya veya gizli komut taşımaya yönelik kodlanmış içerikleri kaldırın.": "Verify obfuscated data at its source. Remove encoded content intended to evade analysis or carry hidden commands.",
}

LOCAL_FINDING_PARTS = {
    "Dosya içeriğinde yapay zekâ modelini yönlendirmeye veya taramayı atlatmaya yönelik şüpheli ifadeler tespit edildi:": "Suspicious text that may manipulate the AI model or evade scanning was detected:",
    "İlgili satırlardaki yorum, docstring veya metin sabitlerini inceleyin. Kaynak kod içinde yapay zekâ talimatı gibi davranan ifadeleri kaldırın ve dosyayı manuel olarak doğrulayın.": "Review comments, docstrings, and string literals on the affected lines. Remove text that impersonates AI instructions and manually verify the file.",
    "Dosyadaki kodlanmış veya dönüştürülmüş bir metin çözüldüğünde yapay zekâ modelini yönlendirmeyi amaçlayan şüpheli ifade tespit edildi:": "Suspicious text intended to manipulate the AI was detected after decoding or transforming file content:",
    "Bu görünmez Unicode karakterlerini dosyadan temizleyin ve ilgili satırların gerçek çalışma mantığını hex/düz metin düzenleyicide inceleyin.": "Remove these invisible Unicode characters and inspect the affected lines in a hex or plain-text editor.",
    "Aynı kelime veya tanımlayıcı içinde Latin harflerine görsel olarak benzeyen Kiril/Yunan harfleri tespit edildi. Bu teknik sahte fonksiyon adları veya filtre atlatma için kullanılabilir.": "Cyrillic or Greek characters visually resembling Latin letters were found within the same identifier. This can disguise names or bypass filters.",
    "İlgili satırlardaki tanımlayıcı ve metinleri saf ASCII/beklenen alfabe ile yeniden yazın.": "Rewrite the affected identifiers and text using plain ASCII or the expected alphabet.",
    "Oluşturulan metni ve kullanım noktasını doğrulayın; gerek yoksa dinamik kod oluşturmayı kaldırıp açık, denetlenebilir sabitler kullanın.": "Verify the generated text and its use. If unnecessary, remove dynamic code construction and use explicit, auditable constants.",
    "Dosyada kodu insan gözünden gizlemek veya yapay zekâ modellerine gizli metin aktarmak için kullanılabilen sıfır genişlikli, Unicode Tag ya da bidi kontrol karakterleri bulundu.": "Zero-width, Unicode Tag, or bidirectional control characters that can hide code from people or carry hidden text to AI models were found.",
    "Karakter kodlarından uzun dizeler oluşturan kalıplar bulundu. Bu teknik tek başına zararlı değildir; gizlenmiş komut veya yük çalıştırılıp çalıştırılmadığı incelenmelidir.": "Patterns constructing long strings from character codes were found. This is not inherently malicious; inspect whether hidden commands or payloads are executed.",
    "Dosyadaki kodlanmış veya dönüştürülmüş bir metin çözüldüğünde yapay zekâ modelini yönlendirmeyi amaçlayan şüpheli ifade tespit edildi:": "Suspicious text intended to manipulate the AI was detected after decoding or transforming file content:",
    "Karakter kodlarından (chr/fromCharCode/bytes) dinamik metin/yük oluşturma şüphesi.": "Possible dynamic text or payload construction from character codes (chr/fromCharCode/bytes).",
}


def translate_text(text: str, language: str) -> str:
    if language == "tr":
        if text in EN_TO_TR:
            return EN_TO_TR[text]
        match = re.fullmatch(r"(Critical|High|Medium|Low|Info): (\d+)", text)
        if match:
            return f"{EN_TO_TR[match.group(1)]}: {match.group(2)}"
        match = re.fullmatch(r"Folder: (.+)", text)
        if match:
            return f"Klasör: {match.group(1)}"
        match = re.fullmatch(r"Results: (.+) \((\d+) files?\)", text)
        if match:
            return f"Sonuçlar: {match.group(1)} ({match.group(2)} dosya)"
        match = re.fullmatch(r"Completed \((.+)\) • (\d+) findings detected\.", text)
        if match:
            return f"Tamamlandı ({match.group(1)}) • {match.group(2)} bulgu tespit edildi."
        match = re.fullmatch(r"Scanning file (\d+)/(\d+): (.+)", text)
        if match:
            return f"Dosya {match.group(1)}/{match.group(2)} taranıyor: {match.group(3)}"
        match = re.fullmatch(r"Analyzing with (.+) \((.+)\)\.\.\.", text)
        if match:
            return f"{match.group(1)} ({match.group(2)}) ile analiz ediliyor..."
        match = re.fullmatch(r"Receiving response stream from (.+) \((.+)\)\.\.\. \(([\d.]+) KB\)", text)
        if match:
            return f"{match.group(1)} ({match.group(2)}) yanıt akışı alınıyor... ({match.group(3)} KB)"
        match = re.fullmatch(r"Loading models available for (.+) \((.+)\)\.\.\.", text)
        if match:
            return f"{match.group(1)} ({match.group(2)}) planınızdaki modeller alınıyor..."
        match = re.fullmatch(r"(.+) \((.+)\) — enter your key to load available models", text)
        if match:
            return f"{match.group(1)} ({match.group(2)}) — anahtarı girince plan modelleri çekilir"
        match = re.fullmatch(r"Found (\d+) models available for (.+)\.", text)
        if match:
            return f"{match.group(2)} planınızda {match.group(1)} model bulundu."
        match = re.fullmatch(r"Eligible source files will be scanned • (.+)", text)
        if match:
            return f"Uygun kaynak dosyaları taranacak • {match.group(1)}"
        match = re.fullmatch(r"File: (.+)", text)
        if match:
            return f"Dosya: {match.group(1)}"
        match = re.fullmatch(r"(\d+(?:\.\d+)?) KB • (.+)", text)
        if match:
            return f"{match.group(1)} KB • {match.group(2)}"
        match = re.fullmatch(r"Report saved: (.+)", text)
        if match:
            return f"Rapor kaydedildi: {match.group(1)}"
        match = re.fullmatch(r"Report saved successfully:\n(.+)", text)
        if match:
            return f"Rapor başarıyla kaydedildi:\n{match.group(1)}"
        match = re.fullmatch(r"Could not write the report file:\n([\s\S]*)", text)
        if match:
            return f"Rapor dosyaya yazılamadı:\n{match.group(1)}"
        match = re.fullmatch(r"Findings: Critical: (\d+) \| High: (\d+) \| Medium: (\d+) \| Low: (\d+) \| Info: (\d+)", text)
        if match:
            return (
                f"Sonuçlar: Kritik: {match.group(1)} | Yüksek: {match.group(2)} | Orta: {match.group(3)} | "
                f"Düşük: {match.group(4)} | Bilgi: {match.group(5)}"
            )
        match = re.fullmatch(r"Line: (.+)  •  (.+)", text)
        if match:
            return f"Satır: {match.group(1)}  •  {translate_text(match.group(2), language)}"
        match = re.fullmatch(r"(.+)  •  Line: (.+)  •  (.+)", text)
        if match:
            return f"{match.group(1)}  •  Satır: {match.group(2)}  •  {translate_text(match.group(3), language)}"
        return text

    if text in TR_TO_EN:
        return TR_TO_EN[text]
    match = re.fullmatch(r"(Kritik|Yüksek|Orta|Düşük|Bilgi): (\d+)", text)
    if match:
        return f"{TR_TO_EN[match.group(1)]}: {match.group(2)}"
    match = re.fullmatch(r"Klasör: (.+)", text)
    if match:
        return f"Folder: {match.group(1)}"
    match = re.fullmatch(r"Sonuçlar: (.+) \((\d+) dosya\)", text)
    if match:
        return f"Results: {match.group(1)} ({match.group(2)} files)"
    match = re.fullmatch(r"Sonuçlar: (.+)", text)
    if match:
        return f"Results: {match.group(1)}"
    match = re.fullmatch(r"Tamamlandı \((.+)\) • (\d+) bulgu tespit edildi\.", text)
    if match:
        return f"Completed ({match.group(1)}) • {match.group(2)} findings detected."
    match = re.fullmatch(r"Sonuçlar: Kritik: (\d+) \| Yüksek: (\d+) \| Orta: (\d+) \| Düşük: (\d+) \| Bilgi: (\d+)", text)
    if match:
        return (
            f"Findings: Critical: {match.group(1)} | High: {match.group(2)} | "
            f"Medium: {match.group(3)} | Low: {match.group(4)} | Info: {match.group(5)}"
        )
    match = re.fullmatch(r"Satır: (.+)  •  (.+)", text)
    if match:
        return f"Line: {match.group(1)}  •  {translate_text(match.group(2), language)}"
    match = re.fullmatch(r"(.+)  •  Satır: (.+)  •  (.+)", text)
    if match:
        return f"{match.group(1)}  •  Line: {match.group(2)}  •  {translate_text(match.group(3), language)}"
    match = re.fullmatch(r"Çözüm Önerisi:\n([\s\S]*)", text)
    if match:
        return f"Recommended Fix:\n{match.group(1)}"
    match = re.fullmatch(r"Dosya: (.+)", text)
    if match:
        return f"File: {match.group(1)}"
    match = re.fullmatch(r"Rapor kaydedildi: (.+)", text)
    if match:
        return f"Report saved: {match.group(1)}"
    match = re.fullmatch(r"Rapor başarıyla kaydedildi:\n(.+)", text)
    if match:
        return f"Report saved successfully:\n{match.group(1)}"
    match = re.fullmatch(r"Rapor dosyaya yazılamadı:\n([\s\S]*)", text)
    if match:
        return f"Could not write the report file:\n{match.group(1)}"
    match = re.fullmatch(r"(.+) yoğun \(HTTP (\d+)\), (\d+) sn sonra yeniden deneniyor \((\d+)/(\d+)\)\.\.\.", text)
    if match:
        return f"{match.group(1)} overloaded (HTTP {match.group(2)}); retrying in {match.group(3)} sec ({match.group(4)}/{match.group(5)})..."
    match = re.fullmatch(r"(.+) seçili modeli şu anda aşırı yoğunluk nedeniyle geçici olarak yanıt veremiyor \(HTTP (\d+)\)\.\nDetay: ([\s\S]*)", text)
    if match:
        return f"{match.group(1)} is temporarily unable to serve this model due to overload (HTTP {match.group(2)}).\nDetails: {match.group(3)}"
    match = re.fullmatch(r"(.+) API anahtarı geçersiz veya yetkisiz \(HTTP (\d+)\)\.\nDetay: ([\s\S]*)", text)
    if match:
        return f"{match.group(1)} API key is invalid or unauthorized (HTTP {match.group(2)}).\nDetails: {match.group(3)}"
    match = re.fullmatch(r"(.+) seçili model veya uç nokta bulunamadı \(HTTP 404\)\. Model adını kontrol edin\.\nDetay: ([\s\S]*)", text)
    if match:
        return f"{match.group(1)} model or endpoint was not found (HTTP 404). Check the model ID.\nDetails: {match.group(2)}"
    match = re.fullmatch(r"(.+) istek veya kota sınırına ulaşıldı \(HTTP 429\)\.\nDetay: ([\s\S]*)", text)
    if match:
        return f"{match.group(1)} request or quota limit reached (HTTP 429).\nDetails: {match.group(2)}"
    match = re.fullmatch(r"(.+) sunucusuna bağlanılamadı\. İnternet bağlantınızı kontrol edin\.\nDetay: ([\s\S]*)", text)
    if match:
        return f"Could not connect to {match.group(1)}. Check your internet connection.\nDetails: {match.group(2)}"
    match = re.fullmatch(r"(.+) isteği zaman aşımına uğradı \((\d+) sn\)\.", text)
    if match:
        return f"{match.group(1)} request timed out ({match.group(2)} sec)."
    match = re.fullmatch(r"(\d+(?:\.\d+)?) KB • (.+)", text)
    if match:
        return f"{match.group(1)} KB • {match.group(2)}"
    match = re.fullmatch(r"Uygun kaynak dosyaları taranacak • (.+)", text)
    if match:
        return f"Eligible source files will be scanned • {match.group(1)}"
    match = re.fullmatch(r"Dosya (\d+)/(\d+) taranıyor: (.+)", text)
    if match:
        return f"Scanning file {match.group(1)}/{match.group(2)}: {match.group(3)}"
    match = re.fullmatch(r"(.+) \((.+)\) ile analiz ediliyor\.\.\.", text)
    if match:
        return f"Analyzing with {match.group(1)} ({match.group(2)})..."
    match = re.fullmatch(r"(.+) \((.+)\) yanıt akışı alınıyor\.\.\. \(([\d.]+) KB\)", text)
    if match:
        return f"Receiving response stream from {match.group(1)} ({match.group(2)})... ({match.group(3)} KB)"
    match = re.fullmatch(r"(.+) \((.+)\) planınızdaki modeller alınıyor\.\.\.", text)
    if match:
        return f"Loading models available for {match.group(1)} ({match.group(2)})..."
    match = re.fullmatch(r"(.+) \((.+)\) — anahtarı girince plan modelleri çekilir", text)
    if match:
        return f"{match.group(1)} ({match.group(2)}) — enter your key to load available models"
    match = re.fullmatch(r"(.+) planınızda (\d+) model bulundu\.", text)
    if match:
        return f"Found {match.group(2)} models available for {match.group(1)}."
    match = re.fullmatch(r"Seçilen klasörde (\d+) uygun dosya bulundu\. (\d+) dosya varsayılan güvenlik/uzantı/boyut filtreleriyle atlanacak\.\n\nHer uygun dosyanın en fazla (\d+) KB'ı seçili sağlayıcının API'sine ayrı istekle gönderilir\. Tarama süresi ve olası API ücreti dosya sayısına göre artabilir\.", text)
    if match:
        return (
            f"Found {match.group(1)} eligible files in the selected folder. {match.group(2)} files will be skipped "
            f"by default safety, extension, or size filters.\n\nUp to {match.group(3)} KB from each eligible file "
            "will be sent in a separate request to the selected provider. Scan time and API cost may increase "
            "with the number of files."
        )
    match = re.fullmatch(r"Tamamlandı \((.+)\) • (\d+) bulgu tespit edildi\.", text)
    if match:
        return f"Completed ({match.group(1)}) • {match.group(2)} findings detected."
    match = re.fullmatch(r"(.+) planınızda (\d+) model bulundu\.", text)
    if match:
        return f"Found {match.group(2)} models available for {match.group(1)}."
    match = re.fullmatch(r"(\d+(?:\.\d+)?) KB • (.+)", text)
    if match:
        return f"{match.group(1)} KB • {match.group(2)}"
    match = re.fullmatch(r"Çözüm Önerisi:\n([\s\S]*)", text)
    if match:
        return f"Recommended Fix:\n{match.group(1)}"
    if text in LOCAL_FINDING_TEXT:
        return LOCAL_FINDING_TEXT[text]
    return text


def translate_finding_text(text: str, language: str) -> str:
    if language == "tr":
        reverse = {value: key for key, value in LOCAL_FINDING_TEXT.items()}
        if text in reverse:
            return reverse[text]
        for turkish, english in LOCAL_FINDING_PARTS.items():
            text = text.replace(english, turkish)
        return text
    if text in LOCAL_FINDING_TEXT:
        return LOCAL_FINDING_TEXT[text]
    for turkish, english in LOCAL_FINDING_PARTS.items():
        text = text.replace(turkish, english)
    return translate_text(text, language)
