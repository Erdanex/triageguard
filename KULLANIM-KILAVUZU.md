# Kullanım Kılavuzu

## 1. Kurulum

1. Windows'a Python 3.10 veya üzerini kurun. Kurulumda **Add Python to PATH** seçeneğini açın
   ve Tcl/Tk bileşeninin kurulu olduğundan emin olun.
2. GitHub deposundan ZIP indirin ve çıkarın. `main.py`, `scanner_core.py`, `localization.py`,
   `legal_texts.py` ve `baslat.bat` aynı klasörde olmalıdır.
3. Harici Python paketi kurulumu gerekmez. İsteğe bağlı Tkinter kontrolü:

   ```powershell
   py -3 -m tkinter
   ```

   Küçük bir test penceresi açılmalıdır.
4. `baslat.bat` dosyasına çift tıklayın. Açılmazsa proje klasöründe PowerShell açıp çalıştırın:

   ```powershell
   py -3 main.py
   ```

## 2. İlk Tarama

1. Sol panelde Gemini, ChatGPT/OpenAI veya Claude sağlayıcılarından birini seçin.
2. **SAĞLAYICI API ANAHTARI** alanına seçtiğiniz sağlayıcının API anahtarını yapıştırın.
   **Anahtar Al** bağlantısı ilgili sağlayıcının anahtar sayfasını açar. Arayüzde tek anahtar
   alanı vardır; sağlayıcı değiştirince o sağlayıcının anahtarı oturum boyunca ayrı olarak RAM'de
   tutulur. Anahtar diske yazılmaz.
3. **Plan Modelleri** düğmesine basın. Model listesi seçili hesabın erişimine göre alınır.
   İsterseniz model kutusuna hesabınızda kullanılabilir bir model adını elle yazabilirsiniz.
4. **Dosya Seç** ile tek dosya veya **Klasör Seç** ile klasör seçin. Klasör taramasında uygulama
   uygun/atlanacak dosya sayısını ve sağlayıcıya ayrı istekler gönderileceğini bildirir.
5. KVKK bilgilendirmesini açıp okuyun, onay kutusunu işaretleyin ve **Güvenlik Taramasını Başlat**
   düğmesine basın.

## 3. Tarama, Gizlilik ve Maliyet

- Tek dosyada en fazla ilk 200 KB okunur; klasör taramasında bu sınır dosya başınadır.
  İkili/boş dosyalar, desteklenmeyen uzantılar, hassas dosyalar ve dışlama kuralları atlanabilir.
- Dosya içeriği onayınızdan sonra doğrudan seçilen sağlayıcının resmi HTTPS API'sine gider.
  Aracı sunucu, uygulama veritabanı, telemetri, analiz veya arka plan üçüncü parti hizmeti yoktur.
  API anahtarları günlüklerde veya raporlarda açık biçimde yazılmaz. Canlı anahtarları, kişisel
  verileri ve özel nitelikli verileri taramadan önce maskeleyin.
- API anahtarı yalnızca uygulama çalışırken bellekte tutulur; uygulama kapandığında silinir.
- **Derin tarama** varsayılan olarak kapalıdır. Açmak daha uzun sürebilir ve model/kullanıma bağlı
  olarak API ücretini artırabilir; kesin tutarı sağlayıcının fiyatlandırmasından kontrol edin.
- Her klasör dosyası ayrı API isteği oluşturur; büyük klasörlerde istek ve maliyet artabilir.

## 4. Sonuçları Kullanma

- Sağ panel risk skorunu, genel durumu, önem seviyelerine göre sayaçları ve bulgu kartlarını gösterir.
- Prompt injection tespit edilirse kırmızı uyarı şeridi görünür.
- **Markdown Rapor Kaydet** ile `.md` raporu oluşturun, **JSON Kopyala** ile yapılandırılmış
  sonucu panoya alın; **Temizle** sonuçları arayüzden kaldırır.
- Dili üst çubuktan Türkçe/English olarak değiştirebilirsiniz. Yeni taramalar seçili dilde yanıt
  ister; JSON alan adları mevcut şema uyumluluğu için Türkçe kalır.

## 5. Sorun Giderme

| Durum | Kontrol / çözüm |
|---|---|
| `py` komutu bulunamadı | Python 3 kurulumunu ve **Add Python to PATH** seçeneğini kontrol edin; `baslat.bat` içinden başlatmayı deneyin. |
| Tkinter penceresi açılmıyor | `py -3 -m tkinter` çalıştırın. Test penceresi açılmıyorsa Python kurulumunu Tcl/Tk bileşeniyle onarın. |
| Model listesi boş veya hata veriyor | Sağlayıcı seçimini, API anahtarını, internet bağlantısını ve hesabınızın model erişimini kontrol edin. Model adını elle girebilirsiniz. |
| Taramaya başlanmıyor | API anahtarı ve model seçili olmalı; KVKK onayı işaretlenmeli ve taranabilir dosya/klasör seçilmelidir. |
| Klasörde dosya bulunamıyor | Uzantı, boyut sınırı, `.scanignore` kuralları ve varsayılan dışlamaları kontrol edin. |
| HTTP 429/5xx veya yoğunluk hatası | Sağlayıcı kotasını ve planını kontrol edin; istek başarısız olursa listelenen alternatif bir modelle yeniden deneyin. |

## 6. İsteğe Bağlı CLI

Statik/çevrimdışı klasör taraması ve SARIF raporu için proje klasöründe:

```powershell
py -3 cli.py scan . --offline --fail-on none --output scan-report.json --sarif security-results.sarif
```

CLI'yi iki model ve API anahtarlarıyla yapılandırma, GitHub Actions ve `.exe` oluşturma adımları
ana [README](README.md) dosyasındadır. API anahtarlarını kaynak dosyalara veya komut satırı
argümanlarına yazmayın.
