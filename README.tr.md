# TriageGuard — Yerel AI Kod Güvenlik Tarayıcısı

Kullanıcının kendi API anahtarıyla (**Google Gemini**, **OpenAI / ChatGPT** veya **Anthropic / Claude**) seçtiği kod ya da yapılandırma dosyasını yerel bilgisayarda analiz eden Python masaüstü uygulamasıdır.

TriageGuard, klasik yerel güvenlik kontrollerini çalıştıran, kullanıcı tarafından seçilen LLM API'ye
seçili kaynak kodu gönderebilen bağımsız bir Python güvenlik tarama aracıdır.

## Hızlı Başlangıç

1. Tkinter/Tcl bileşenleriyle Python 3.10 veya üzerini kurun.
2. Depoyu klonlayın veya indirin; terminali depo kökünde açıp çalıştırın:

```powershell
py -3 main.py
```

3. Gemini, OpenAI veya Anthropic sağlayıcısını seçin; kendi hesabınızda oluşturduğunuz anahtarı
   yerel arayüze yapıştırın, model ve kaynak dosya/klasörü seçip gizlilik onayından sonra taramayı başlatın.

API anahtarı gerektirmeyen çevrimdışı örnek:

```powershell
py -3 cli.py scan . --offline --language tr --fail-on none
```

## Öne Çıkan Özellikler

- **TriageGuard yerel çalışır:** Sıfır dış bağımlılık (`pip install` gerektirmez). Yalnızca Python'un standart kütüphaneleri (`tkinter`, `urllib`, `json`, `threading`) kullanılır.
- **API Anahtarı Gizliliği:** Girilen anahtar diske kaydedilmez ve hiçbir aracı sunucuya gönderilmez; doğrudan seçilen sağlayıcının resmi HTTPS API adresine iletilir.
- **Çoklu Yapay Zekâ ve Plan Bazlı Modeller:** Google Gemini, OpenAI / ChatGPT ve Anthropic / Claude resmi HTTPS API'leri desteklenir. **🔄 Plan Modelleri** seçili anahtarla sağlayıcının resmi modeller uç noktasını sorgular; yalnızca bu hesaba sunulan desteklenen modeller listelenir. Liste alınamıyorsa model adını elle yazabilirsiniz. Uygulama planınızda olmayan hazır/sabit model adları önermez.
- **Zaman Aşımına Karşı Akışlı (SSE) İletişim:** Gemini, ChatGPT ve Claude istekleri akışlı (streaming) olarak ve 300 saniyelik geniş zaman aşımı + geçici hata yeniden denemesi ile çalışır.
- **Yapılandırılmış Güvenlik Raporu:** Risk skoru (0-100), genel durum, önem derecesine göre sıralanmış bulgu kartları (`Kritik`, `Yüksek`, `Orta`, `Düşük`, `Bilgi`), satır numarası, açıklama ve çözüm önerisi.
- **İleri Düzey Manipülasyon ve Gizli Tehdit Koruması:** Prompt injection (doğrudan, çok satıra bölünmüş, Base64/Hex/ROT13/ters metin/kaçış dizisi), görünmez Unicode (*ASCII smuggling* / *Trojan Source*), karışık alfabe homoglifleri, `chr()`/`fromCharCode` gizleme ve koşullu arka kapılara karşı çift katmanlı (yerel + yapay zekâ) analiz.
- **Kısa Gizlilik ve Veri Akışı Bilgisi:** Uygulama API anahtarını ve tarama içeriğini yerel olarak ne şekilde işlediğini açık bir notla gösterir; veri aktarımı gizlenmez.
- **İsteğe Bağlı Derin Tarama:** Masaüstü arayüzündeki kutuyla daha kapsamlı kod incelemesini açabilirsiniz. Etkinleştirildiğinde uygulama tarama öncesi bunun süreyi uzatabileceği ve API ücretini artırabileceği konusunda onay ister; kesin ücret sağlayıcının fiyatlandırmasına ve kullanıma bağlıdır.
- **Türkçe / İngilizce Arayüz:** Üst çubuktaki dil seçicisinden arayüz dilini değiştirebilirsiniz. İngilizce seçildiğinde yeni taramaların model rapor metinleri de İngilizce üretilir; JSON alan adları mevcut şemayla uyumluluk için Türkçe kalır. İngilizce KVKK metni bilgilendirme amaçlı çeviridir; Türkiye için Türkçe metin esas alınır.
- **Masaüstünde Klasör Taraması:** Dosya seçiminin yanındaki **Klasör Seç** düğmesiyle klasör taranabilir. Desteklenen kaynak uzantıları, `.scanignore`, hassas dosyalar, symlink'ler, varsayılan dışlama klasörleri ve dosya başına 200 KB sınırı uygulanır. Uygulama taramadan önce kaç dosyanın API'ye ayrı istekle gönderileceğini ve süre/maliyet artabileceğini bildirir.
- **Rapor Dışa Aktarma:** Sonuçları tek tıkla **Markdown (`.md`)** dosyası olarak kaydedebilir veya **JSON** olarak panoya kopyalayabilirsiniz.

> **Gizlilik ve veri akışı:** Uygulama ara sunucu, veritabanı, telemetri veya arka plan üçüncü parti hizmeti kullanmaz. API anahtarı RAM'de tutulur; günlük/hata çıktılarında açık anahtar gösterilmez. Yapay zekâ destekli taramada seçili dosya içeriği doğrudan seçilen sağlayıcının resmi HTTPS API'sine gider. Sağlayıcının veri saklama, eğitim ve gizlilik politikasını ayrı olarak inceleyin; canlı sırları ve kişisel verileri taramadan önce maskeleyin.

## Nasıl Çalıştırılır?

English documentation: [README.md](README.md).
Adım adım kullanım: [Türkçe Kullanım Kılavuzu](KULLANIM-KILAVUZU.md) ·
[English User Guide](USER-GUIDE.md).

## Lisans Kapsamı

MIT lisansı tercih edilirse kapsamı bu projeye ait özgün kaynak kod dosyalarıyla sınırlı
tutulmalıdır. README ve kullanım kılavuzları, örnek/fixture içerikleri, GitHub iş akışları ve
üçüncü taraf araçlar bu lisans beyanına dahil değildir; varsa kendi lisans ve koşulları geçerlidir.
Python standart kütüphanesi ile Gemini, OpenAI ve Anthropic hizmetleri de bu proje lisansının
kapsamında değildir. **Not:** Depoda şu anda `LICENSE` dosyası bulunmadığından, MIT lisansı henüz
resmen eklenmiş değildir; bu bölüm tek başına lisans izni vermez.

### Windows Kurulumu
1. [Python 3.10 veya üzerini](https://www.python.org/downloads/windows/) kurun; kurulumda
   **Add Python to PATH** seçeneğini etkinleştirin. Standart Tkinter/Tcl bileşenleri de kurulu olmalı.
2. GitHub deposundan ZIP indirin ve klasöre çıkarın. `main.py`, `scanner_core.py`,
   `localization.py`, `legal_texts.py` ve `baslat.bat` aynı klasörde kalmalıdır.
3. Harici paket veya `pip install` gerekmez. İsterseniz Tkinter'ı `py -3 -m tkinter` komutuyla
   sınayın; test penceresi açılmalıdır.
4. `baslat.bat` dosyasına çift tıklayın. Olmazsa klasörde PowerShell açıp `py -3 main.py` çalıştırın.
5. Sağlayıcıyı seçin; **SAĞLAYICI API ANAHTARI** alanına o sağlayıcının anahtarını girin.
   Tek alan seçili sağlayıcının anahtarını gösterir; Gemini, OpenAI ve Claude anahtarları oturum
   boyunca RAM'de ayrı tutulur. Anahtar diske yazılmaz.
6. Plan modellerini yükleyin, dosya/klasör seçin, KVKK onayını işaretleyin ve taramayı başlatın.

### `.env` ve API Anahtarı Yapılandırması

Masaüstü uygulaması bir `.env` dosyasını otomatik okumaz; anahtarı RAM'de tutan giriş alanını
kullanır. CLI anahtarları işlem ortam değişkenlerinden okur. `.env.example` yalnızca değişken
adları ve yer tutucu değerleri içeren bir şablondur; gerçek anahtar içermez. Gerçek bir `.env`
kullanmaya karar verirseniz TriageGuard onu otomatik yüklemez; değişkenleri güvenilir kabuk
oturumuna veya gizli bilgi yöneticisine aktarın, gerçek anahtarı kaynak kontrolüne eklemeyin.

### Yöntem 1: Çift Tıklama
`baslat.bat` dosyasına çift tıklayın.

### Yöntem 2: Terminal
```powershell
py -3 main.py
```

## GitHub'a Yükleme

GitHub deposu açıp bu proje klasöründeki kaynak dosyaları yükleyin. Tarayıcıdan yükleyecekseniz
dosyaları (gizli `.github` klasörü dahil) seçin; `__pycache__`, `.pyc`, API anahtarı veya
`.env` dosyalarını yüklemeyin. Bu projede Python bağımlılık manifesti gerekmez; uygulama
standart kütüphaneyi kullanır. GitHub Actions iş akışı `.github/workflows/security-scan.yml`
dosyasındadır ve Code Scanning için `security-events: write` izni ister. BYOK API anahtarını
yalnızca GitHub Actions Secrets üzerinden tanımlayın; kaynak koda veya workflow metnine
yazmayın. İlk yüklemeden sonra **Actions** sekmesinde Security Scan çalışmasını kontrol edin.

## Test Etmek İçin
Uygulama içindeki **"Örnek Dosya"** butonuna tıklayarak `ornek_zafiyetli.py` dosyasını yükleyebilirsiniz. Gerçek tarama için ilgili sağlayıcıda geçerli bir API anahtarı ve hesabınızın erişebildiği bir model gerekir.

## Dağıtım (Tek Dosya `.exe` Yapma)
Uygulamayı başka kullanıcılara Python kurulumu gerektirmeden dağıtmak isterseniz:
```powershell
py -3 -m pip install pyinstaller
py -3 -m PyInstaller --noconsole --onefile --add-data "ornek_zafiyetli.py;." --name "TriageGuard" main.py
```
Oluşturulan çalıştırılabilir dosya `dist\TriageGuard.exe` konumunda yer alır.

---

## CLI / CI Güvenlik Motoru

Mevcut Tkinter masaüstü uygulamasına ek olarak tek komutluk CLI, GitHub Action, SARIF ve
tekrarlanabilir benchmark katmanı da bulunur. Bu bileşenler üçüncü taraf Python paketi
gerektirmez; Python standart kütüphanesini kullanır. Semgrep ve Bandit varsa otomatik
ön tarama için çağrılır, kurulu değillerse durum raporlanır ve tarama devam eder.

### Hızlı Başlangıç

```powershell
py -3 cli.py scan . --language en --output scan-report.json --sarif security-results.sarif
```

CLI durum mesajları ve benchmark Markdown çıktısı için `--language tr` veya `--language en`
seçebilirsiniz (varsayılan `en`). JSON alan adları ve yerel kural açıklamaları mevcut
rapor şeması/kurallarıyla uyumluluk için Türkçe kalır.

Komut tek dosya veya klasör kabul eder. `.git`, `node_modules`, `__pycache__`, sanal ortam,
build/dist, lock dosyaları varsayılan olarak atlanır. Proje kökündeki `.scanignore` ek
glob kuralları alır. Varsayılan dosya boyutu 200.000 bayt ve kaynak uzantı listesi
sınırlıdır; `.env`, private-key/credential dosyaları güvenlik için atlanır ve rapor
yolları köke göreli yazılır.

AI açıkça yapılandırılmışsa kaynak dosyası, aracı uygulama sunucusu olmadan seçtiğiniz
sağlayıcının HTTPS API'sine gönderilir. API anahtarları yalnızca süreç ortamında tutulur.
`openai-compatible`/OpenRouter kullanımı seçilen uyumlu uç noktanın kendi veri şartlarına
tabidir. Semgrep yerel kural dosyasıyla çalıştırılır ve metrik gönderimi kapatılır; Bandit
da yerel CLI olarak çağrılır.

### BYOK İki Model Ayarı

Anahtarları dosyaya veya CLI argümanlarına koymayın; yalnızca geçerli oturumun ortam
değişkenlerinde tutun. Model sağlayıcıları `anthropic`, `openai`, `gemini` ve isteğe bağlı
OpenAI-uyumlu `openai-compatible` (ör. OpenRouter) biçimindedir.

```powershell
$env:AI_SECURITY_MODEL1_PROVIDER = "anthropic"
$env:AI_SECURITY_MODEL1 = "YOUR_PLAN_TRIAGE_MODEL"
$env:AI_SECURITY_MODEL1_API_KEY = $env:ANTHROPIC_API_KEY
$env:AI_SECURITY_MODEL2_PROVIDER = "anthropic"
$env:AI_SECURITY_MODEL2 = "YOUR_PLAN_REASONING_MODEL"
$env:AI_SECURITY_MODEL2_API_KEY = $env:ANTHROPIC_API_KEY
py -3 cli.py scan . --output scan-report.json --sarif security-results.sarif
```

`model_1` yalnızca JSON Schema ile kısıtlı aday üretir. Satır aralığı ve kanıt kodu
yerel olarak doğrulanmayan aday `model_2`'ye aktarılmaz; ret gerekçeleri `rejected_candidates`
raporuna eklenir. `model_2`, adayları `confirmed`, `false_positive` veya `needs_review`
olarak sınıflandırır. Model 2 için `AI_SECURITY_MAX_MODEL2_CALLS` (varsayılan 20),
`AI_SECURITY_MAX_MODEL2_TOKENS` (varsayılan 50.000), `MAX_CANDIDATES_PER_FILE`
(varsayılan 10), model başına timeout değişkenleri ve sağlayıcı arası istek aralığı
(`AI_SECURITY_MIN_INTERVAL`) ayarlanabilir. Timeout'lar sırasıyla
`AI_SECURITY_MODEL1_TIMEOUT` (90 sn) ve `AI_SECURITY_MODEL2_TIMEOUT` (180 sn);
geçici HTTP hataları 2 ve 4 saniye aralıkla yeniden denenir. Model 1 aday üretmezse
model 2 çağrılmaz.

#### İsteğe Bağlı Derin Tarama

Standart tarama bütçelerini değiştirmeden daha kapsamlı AI incelemesi için `--deep` kullanın:

```powershell
py -3 cli.py scan . --deep --model2 YOUR_STRONG_REASONING_MODEL --output deep-report.json
```

Bu seçenek model 1 ve 2'ye daha geniş güvenlik inceleme yönergeleri verir ve varsayılan
aday sınırını 30/dosyaya, Model 2 bütçesini 60 çağrı ve tahmini 200.000 tokene yükseltir.
Mevcut API/model seçimini değiştirmez; daha yetenekli `--model2` seçmek ayrıca gerekir.
CLI'daki `--max-candidates-per-file`, `--max-model2-calls` ve `--max-model2-tokens`
değerleri profil varsayılanlarını geçersiz kılar; ilgili ortam değişkenleri de `--deep`
varsayılanları yerine geçer. Bu ayarlar üst sınırdır, kullanım garantisi değildir; tarama
daha uzun sürebilir, API faturası ve sağlayıcı kotası artabilir. Rapor kullanılan profili ve
bütçe sınırlarını yazar.
GitHub Action'da `deep: "true"` ile aynı profil açılabilir. AI kalite etkisini ölçmek için
ground-truth benchmark'ı sağlayıcı anahtarlarıyla çalıştırın; bu koşumlar API ücreti doğurur.

### SARIF ve GitHub Code Scanning

SARIF 2.1.0 yalnızca `confirmed` bulguları içerir. `--upload-sarif` GitHub REST API'ye
yükler; `GITHUB_TOKEN`/`GH_TOKEN`, `GITHUB_REPOSITORY`, `GITHUB_SHA` ve `GITHUB_REF`
ortam değişkenleri gerekir. Token için `security-events: write` izni verin.

Repo içindeki [action.yml](action.yml) composite action'ı ve
[security-scan.yml](.github/workflows/security-scan.yml) örnek iş akışı, varsayılan olarak
yerel statik tarama yapar. Model kullanımı için Action input'larına model ID ve GitHub
Secrets'tan API anahtarları eklenebilir.

### Auto-Fix PR (Açıkça Opt-in)

Model 2'nin patch önerileri varsayılan olarak uygulanmaz. Yalnızca `confirmed` patch'leri
almak için:

```powershell
py -3 autofix.py --report scan-report.json --workspace . `
  --test-command "python -m unittest discover -s tests" --result autofix-result.json
```

`--create-pr` ayrıca verilirse, testlerden sonra GitHub Git Data REST API ile branch ve PR
oluşturulur (`GITHUB_TOKEN`, `GITHUB_REPOSITORY`, `GITHUB_BASE_REF` gerekir). Yama önce
geçici kopyada doğrulanır; testler Docker içinde, ağ kapalı, salt-okunur container root'u,
CPU/bellek/PID sınırları ve yalnızca geçici workspace mount'u ile çalıştırılır.
Docker eksikse, test/patch başarısızsa veya PR oluşturulamıyorsa orijinal çalışma ağacı
değiştirilmez; sonuç `autofix-result.json` dosyasına `rolled_back` olarak kaydedilir.
İnsan incelemesi olmadan PR birleştirilmez.

### Ground-Truth Benchmark

Örnek fixture'lar gerçekçi güvenlik hataları, güvenli decoy ve Base64 içine gizlenmiş
prompt-injection içerir. Üç koşumlu yerel/statik taban çizgisi:

```powershell
py -3 cli.py scan fixtures --benchmark ground_truth.json --runs 3 --offline --language tr `
  --output benchmark-report.json
```

Çıktı JSON ve Markdown tablosunda `full_files`, precision/recall, FP, model 2 aday sayısı,
toplam/p95 süre ve kalite metriklerinin koşumlar arası sapma yüzdesi bulunur. `--offline`
modu AI sağlayıcılarının kalitesini ölçmez; yalnızca deterministik yerel/harici statik
motor taban çizgisidir. Gerçek model benchmark'ı için BYOK model ortam değişkenlerini
ayarlayıp `--offline` seçeneğini kaldırın; bu her koşumda sağlayıcı kotası ve ücret
kullanabilir.

### Test Sonuçları

Standart kütüphane ile çalışan testleri şu komutla çalıştırın:

```powershell
py -3 -B -m unittest discover -s tests -v
```

Son doğrulamada **19 test geçti**. Ayrıntılı test ve üç koşumlu çevrimdışı benchmark sonuçları
`TEST-RESULTS.tr.md`, `benchmark-report.tr.md` ve `benchmark-report.json` dosyalarındadır.
Çevrimdışı benchmark gerçek sağlayıcı/model kalitesini, API faturasını, GitHub Code Scanning
yüklemesini veya canlı Docker sandbox'ını ölçmez.
