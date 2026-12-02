# emu-mcp için AI kullanım kılavuzu

Bu dosya, `emu-mcp` üzerinde çalışan bir yapay zekânın hangi durumda hangi aracı kullanacağını, sonuçları nasıl yorumlayacağını ve güvenli çalışma sınırlarını tanımlar. Bu repo bir **fonksiyon düzeyinde native binary emülatörüdür**; APK, core dump, Java/Kotlin, DEX veya PE patcher değildir.

## 1. Temel görev tanımı

`emu-mcp`, sahibinin veya kullanıcının analiz etmeye yetkili olduğu ELF, PE veya Mach-O binary içindeki tek bir fonksiyonu Unicorn ile kontrollü biçimde emüle eder. Amaç; bilinen argümanlarla dönüş değerini, register durumunu, instruction trace’ini ve bellek değişikliklerini incelemektir.

Emülatör tam işletim sistemi/process runtime sağlamaz. Syscall, gerçek dosya sistemi, ağ, GPU, Android framework veya host process erişimi yoktur. Unmapped/unsupported çağrılar gerçek kütüphane çağrısı gibi çalıştırılmaz; emülasyon durur ve stop reason döner.

## 2. İlk karar: Bu iş emu-mcp’ye uygun mu?

Önce girdinin formatını ve amacını belirle.

- ELF, PE veya Mach-O native binary ve belirli bir fonksiyonun davranışı soruluyorsa `emu-mcp` kullan.
- Kullanıcı Android APK’nın package, SDK, permission, activity veya ABI bilgisini istiyorsa `henry-mcp` kullan. APK’yı emu-mcp’ye verme.
- APK içinden çıkarılmış gerçek ELF `.so` dosyası ve belirli bir native fonksiyon emülasyonu isteniyorsa önce Henry/Forge ile kütüphaneyi çıkar ve ABI’yi doğrula; sonra emu-mcp’ye yalnızca `.so` ver.
- ELF core veya Windows minidump analizi isteniyorsa `crash-mcp` kullan.
- İki PE x64 build’i karşılaştırma veya AOB imzası kontrolü isteniyorsa `patchlens` kullan.
- APK unpack/repack/smali/resource iş akışı isteniyorsa `forge-mcp` kullan.

APK, ZIP magic (`PK`) ile başlıyorsa bunu native binary gibi yüklemeye çalışma. `emu_load`/LIEF parse hatası beklenen ve doğru sonuçtur.

## 3. Güvenli başlangıç akışı

1. Kullanıcının dosya üzerinde yetkisi olduğunu varsaymak yerine bağlamı kontrol et; yetki belirsizse analiz kapsamını açıklığa kavuştur.
2. Dosyayı çalıştırma. Sadece emülatörün map ettiği bölümler üzerinde kontrollü analiz yap.
3. Dosya yolunu, formatı, mimariyi ve analiz amacını kaydet.
4. `emu_load(path, arch=None)` çağrısını yap.
5. Sonuçtaki format, architecture, ABI, segment count ve symbol count değerlerini kontrol et.
6. Fonksiyon adresi kesin değilse export/symbol bilgisi, kullanıcı girdisi veya başka bir statik analiz aracından adres edin. Adresi tahmin ederek emülasyon başlatma.
7. Girdi belleği gerekiyorsa `mem_inputs` ile yaz; native pointer ve endian varsayımlarını açıkça belirt.
8. Önce düşük `max_insns` ve kısa `timeout_ms` ile smoke test yap. Başarılıysa sınırları kontrollü artır.
9. Sonucu `emu_trace` ile kanıtla; gerekiyorsa `emu_read_mem` ile değişen belleği oku.
10. Her deney serisinden önce veya sonra `emu_reset` kullanarak eski session state’inin sonucu etkilemesini önle.

## 4. Araç seçimi ve kullanım kuralları

### `emu_load`

Binary’yi parse eder ve session’a yükler. `arch` yalnızca otomatik algılama yetersizse verilir: `x86`, `x64`, `arm`, `arm64`. Load sonucu başarısızsa dosyayı yeniden adlandırmak veya extension değiştirmek çözüm değildir; gerçek format hatasını raporla.

### `emu_run`

Tek bir fonksiyonu emüle eder. `func_addr`, `args`, `mem_inputs`, `max_insns` ve `timeout_ms` kullanılır. İlk denemede varsayılan sınırlara yakın kal. `stop_reason` dönüş değerinden daha önemlidir: `completed`, unmapped call, invalid memory veya timeout durumlarını birbirinden ayır.

### `emu_trace`

Fonksiyonun hangi adreslere gittiğini ve memory read/write sayaçlarını gösterir. Büyük trace’i tek seferde isteme; `limit` ve `offset` ile sayfala. Trace bir runtime garantisi değildir; sadece emülatörün bu girişle gözlediği yolu kanıtlar.

### `emu_read_mem` ve `emu_write_mem`

Sadece session belleği içindir. `emu_write_mem` mutasyon yapar; kullanıcı istemedikçe yazma yapma. Yazmadan önce adresin mapped olduğunu ve yazılacak byte sayısını kontrol et. ASCII çıktıyı binary kanıt gibi yorumlama.

### `emu_hook_call`

Bilinen bir external/helper çağrısını kontrollü stub’lamak için kullan. Gerçek çağrının çalıştığını iddia etme. Hook adı, adresi, sabit dönüş değeri ve neden stub’landığını rapora yaz. Hook ile alınan sonuç yalnızca varsayılan model altında geçerlidir.

### `emu_reset`

Başka binary veya başka fonksiyon denemeden önce çağır. Özellikle hook, register ve memory state’inin önceki deneyden kalmadığını doğrulamak için kullan.

## 5. Sonuç yorumlama

`return_value` yalnızca seçilen calling convention ve verilen argümanlar altında geçerlidir. `instruction_count`, gerçek uygulama performansı değildir. `stop_reason` tamamlanmadıysa dönüş değerini kesin sonuç olarak sunma. Unmapped call, host dependency veya syscall görüldüğünde bunu “emülatör sınırı” olarak yaz; otomatik olarak bug sonucuna atlama.

Bir native fonksiyonun Android’de gerçekten çalışıp çalışmayacağı emu-mcp ile kanıtlanmaz. APK ABI uyumu, JNI export’ları ve package entegrasyonu için Henry; binary içindeki native kütüphane/patch workflow’u için Forge kullan.

## 6. Sınırlar ve güvenlik

- Anti-cheat atlatma, DRM kaldırma, çevrim içi oyunda hile veya yetkisiz binary manipülasyonu için yönlendirme yapma.
- Kullanıcı istemedikçe `emu_write_mem`, kalıcı dosya değişikliği veya script üretme.
- Host syscall, network veya filesystem çağrılarının çalışacağını varsayma.
- Büyük `max_insns`, `timeout_ms`, args ve memory girdilerini gereksiz yere büyütme.
- Sonuçları “statik/emüle edilmiş gözlem” diye etiketle; gerçek runtime davranışı diye yazma.

## 7. Sorun giderme

- **LIEF parse edemiyor:** Format ELF/PE/Mach-O olmayabilir; APK/ZIP, core dump veya bozuk dosya olabilir. Henry/Forge/Crash’e yönlendir.
- **Architecture mismatch:** `arch` parametresini rastgele değiştirme. Binary header ve ilgili native ABI’yi doğrula.
- **Unmapped memory:** Pointer, segment map veya `mem_inputs` eksik olabilir. Trace’te son başarılı adresi incele.
- **Timeout:** `max_insns` ve `timeout_ms` artırmadan önce döngü veya external call olup olmadığını trace ile kontrol et.
- **Eski deney etkisi:** `emu_reset`, sonra `emu_load` ile temiz session oluştur.

## 8. Test ve kalite kontrol

Kod değişikliği yaptıysan en az şunları çalıştır:

```bash
pytest -q
ruff check src tests
mypy src
```

MCP protocol değiştiyse `tests/test_mcp.py` ve session testlerini ayrıca çalıştır. Bir bug düzeltildiğinde önce başarısız olacak regression testi yaz, sonra düzeltmeyi uygula. Kullanıcı açıkça istemedikçe test fixture’larını gerçek kullanıcı dosyalarıyla değiştirme.

## 9. Rapor formatı

Rapor; dosya yolu, format, mimari, kullanılan araç çağrıları, argümanlar, stop reason, instruction count, önemli trace adresleri ve sınırlamaları içermelidir. Bir sonuç hook veya sentetik memory input ile elde edildiyse bunu mutlaka belirt. Başarısız emülasyonu başarı gibi gösterme.
