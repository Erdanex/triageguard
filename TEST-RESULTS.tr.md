# Test ve Benchmark Sonuçları

Doğrulama, GitHub'a yüklenecek `github_upload` klasörünün içinden, Python 3.14 ile
2026-12-27 tarihinde çalıştırıldı.

## Birim/regresyon testleri

Komut:

```powershell
py -3 -B -m unittest discover -s tests -v
```

Sonuç: **19 test geçti, 0 başarısız** (0.232 saniye).

Test kapsamı; statik tarama, dosya filtreleri, prompt güvenliği, aday doğrulaması,
Model 1/Model 2 akışı, bütçe/derin tarama varsayılanları, klasör raporu, sağlayıcı istek
fallback'i, SARIF biçimi ve Auto-Fix rollback davranışını içerir. Sağlayıcı ve Docker
davranışlarının bazıları birim testlerinde mock ile sınanır.

## Çevrimdışı benchmark

Komut:

```powershell
py -3 -B cli.py scan fixtures --benchmark ground_truth.json --runs 3 --offline --language tr --output benchmark-report.json
```

| Ölçüm | Sonuç |
|---|---:|
| Koşum | 3 |
| Precision | 1.000 |
| Recall | 1.000 |
| Yanlış pozitif | 0 |
| Dosya tam yakalama | 3/3 |
| Beklenen bulgu yakalama | 6/6 |
| Model 2'ye taşınan aday | 0 |
| Toplam süre | 0.1119 sn |
| p95 süre | 0.0488 sn |
| Kalite metriği sapması | %0 |
| Süre sapması | %53.89 |

Bu ölçüm deterministik çevrimdışı yerel/statik taban çizgisidir; **AI model kalitesini
veya gerçek projelerdeki tespit oranını kanıtlamaz**. Gerçek sağlayıcı API çağrıları,
GitHub Code Scanning yüklemesi/PR oluşturma ve canlı Docker sandbox çalıştırması bu
doğrulamada yapılmadı.

## Ek UI/CLI smoke kontrolleri

Tkinter penceresi 980×640 en küçük boyutta başlatıldı; dosya/API ve tarama kontrollerinin
görünür olduğu, sol panelin kaydırıldığı ve Türkçe/İngilizce dil değişiminde çalıştığı doğrulandı.
Çevrimdışı CLI taraması ve SARIF 2.1.0 JSON çıktısı da smoke testten geçti.
