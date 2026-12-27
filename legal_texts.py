"""6698 sayılı KVKK ve ilgili mevzuat çerçevesinde bilgilendirme / aydınlatma metinleri."""

KVKK_AYDINLATMA_METNI = """6698 SAYILI KİŞİSEL VERİLERİN KORUNMASI KANUNU (KVKK) KAPSAMINDA
AYDINLATMA METNİ VE KULLANIM KOŞULLARI

1. Uygulamanın Çalışma Prensibi ve Veri Sorumlusu Hakkında
Bu masaüstü uygulaması tamamen kullanıcının kendi bilgisayarında (yerel olarak) çalışır. Uygulama geliştiricisi tarafından işletilen herhangi bir ara sunucu, veritabanı veya telemetri/loglama sistemi bulunmamaktadır.
(Not: Bu yazılımı ticari veya kurumsal olarak başka kullanıcılara dağıtmanız hâlinde, KVKK Madde 10 uyarınca kendi kurum unvanınızı ve iletişim bilgilerinizi "Veri Sorumlusu" olarak bu metne eklemeniz gerekir.)

2. İşlenen Veriler
Tarama işlemi sırasında yalnızca sizin seçtiğiniz ve girdiğiniz aşağıdaki veriler geçici olarak bellekte (RAM) işlenir:
- Seçtiğiniz kaynak kod veya yapılandırma dosyasının içeriği ve dosya adı,
- Tarama için girdiğiniz API anahtarı,
- Seçtiğiniz yapay zekâ sağlayıcısı ve model bilgisi.

Bu uygulama API anahtarınızı ve dosya içeriğinizi sabit diske kaydetmez; uygulama kapatıldığında bellekteki bilgiler temizlenir (Raporu "Markdown Kaydet" ile bilgisayara kaydetmeyi siz seçerseniz yalnızca rapor dosyası diske yazılır).

3. Verilerin İşlenme Amacı ve Hukuki Sebebi
Verileriniz; yalnızca kullanıcının talebi üzerine dosya içeriğindeki olası güvenlik açıklıklarını, hatalı yapılandırmaları ve zararlı/şaşırtıcı kod kalıplarını tespit etmek ve savunma odaklı rapor üretmek amacıyla (KVKK m. 5/2-c ve açık rızanız kapsamında) işlenir.

4. Yurt Dışına Veri Aktarımı (KVKK Madde 9 Uyarısı)
"Güvenlik Taramasını Başlat" butonuna bastığınızda, seçtiğiniz dosyanın içeriği (en fazla ilk 200 KB) doğrudan sizin girdiğiniz API anahtarı kullanılarak seçtiğiniz yapay zekâ sağlayıcısının resmi HTTPS sunucularına iletilir:
- Google Gemini -> Google LLC API sunucuları
- OpenAI (ChatGPT) -> OpenAI, L.L.C. API sunucuları
- Anthropic (Claude) -> Anthropic, PBC API sunucuları

Bu sağlayıcıların sunucuları yurt dışında bulunabilir ve gönderilen veriler ilgili sağlayıcının kendi gizlilik politikası ile API kullanım koşullarına tabi olur.

5. Önemli Güvenlik ve Kişisel Veri Tavsiyeleri
- Taranacak dosyada gerçek şifreler, canlı API anahtarları, T.C. kimlik numarası, sağlık verisi, finansal kayıt veya diğer özel nitelikli/kişisel veriler (KVKK m. 6) varsa, tarama öncesinde bunları maskelemeniz veya kaldırmanız önerilir.
- Bu aracı yalnızca üzerinde inceleme yetkiniz bulunan dosya ve projelerde, savunma ve güvenlik iyileştirme amacıyla kullanın.

6. Sorumluluk Reddi (Disclaimer)
Yapay zekâ destekli statik analiz çıktıları olasılıksal değerlendirmelere dayanır; hatalı pozitif (yanlış alarm) veya hatalı negatif (gözden kaçan açık) sonuçlar üretebilir. Üretilen raporlar bilgilendirme amaçlıdır ve kapsamlı profesyonel sızma testi veya hukuki/uyumluluk denetimi yerine geçmez.
"""

KVKK_AYDINLATMA_METNI_EN = """PRIVACY NOTICE AND TERMS OF USE
English translation for convenience. The Turkish text is the reference notice for Türkiye.

1. How the Application Works and Data Controller
This desktop application runs locally on your computer. It does not use an intermediary
server, database, or telemetry/logging service operated by the application developer.
If you distribute or operate this software commercially or institutionally, add your
organization's name and contact details as the data controller where required by Article 10
of Türkiye's Personal Data Protection Law No. 6698 (KVKK).

2. Data Processed
During a scan, the following information you select or enter is processed temporarily in RAM:
- The contents and file names of selected source-code or configuration files,
- The API key you enter for scanning,
- The selected AI provider and model.

The application does not save your API key or source contents to disk. Information held in
memory is cleared when the application closes. A report is written to disk only if you choose
to save it.

3. Purpose and Legal Basis
At your request, data is processed to identify potential security vulnerabilities,
misconfigurations, and suspicious code patterns and to create a defensive report. The Turkish
notice describes the applicable legal basis under KVKK Articles 5 and 10.

4. Cross-Border Data Transfer (KVKK Article 9)
When you start a scan, the selected file contents (up to 200 KB per file) are sent directly
over HTTPS to the official API servers of the provider you selected, using the API key you
entered:
- Google Gemini -> Google LLC API servers
- OpenAI (ChatGPT) -> OpenAI, L.L.C. API servers
- Anthropic (Claude) -> Anthropic, PBC API servers

These servers may be located outside Türkiye. Provider processing is subject to that
provider's privacy policy and API terms. A folder scan sends each eligible file in a
separate API request.

5. Security and Personal Data Recommendations
- Before scanning, mask or remove live passwords, API keys, Turkish identity numbers, health
  information, financial records, and other personal or special-category data (KVKK Article 6).
- Use this tool only on files and projects you are authorized to review, for defensive
  security purposes.

6. Disclaimer
AI-assisted static analysis is probabilistic and may produce false positives or miss issues.
Reports are informational and are not a substitute for a comprehensive professional
penetration test, legal review, or compliance audit.
"""
