# KozVM Standalone v7 — VMProtect anti-VM baypas (x64dbg gerektirmez)

Ivan Kozlovsky'nin **KozVM** x64dbg eklentisinin (`https://github.com/ivanpotatoes/KozVM`,
GPLv2) bağımsız, tam C++ konsol sürümüdür. Eklenti yerine **tek bir .exe** olarak çalışır:
x64dbg, eklenti SDK'sı veya buna benzer bir hata ayıklayıcı **gerekmez**. Program, hedef
exe'yi kendi içindeki Win32 hata ayıklama altyapısıyla (CreateProcess DEBUG + donanım
kesme noktaları + guard sayfaları) yönetir ve KozVM ile **aynı işlevi** yapar:

- VMProtect **3.3.1 / 3.4.0 / 3.5.0 / 3.6.0 / 3.8.0 / 3.9.4 / 3.10.1** (yalnız **x64**)
- **CPUID uyumluluk baypası** (tüm profiller): leaf 1 hipervizör biti, leaf 0x40000000
  "Microsoft Hv" satıcısı, leaf 0x40000003 CreatePartitions yetkisi
- **Firmware tarayıcı** baypası (3.9.4 / 3.10.1): QEMU / VirtualBox / VMware / Parallels
  dizge taramasını yapan işlev "temiz" döner
- **SMBIOS/firmware tablo temizliği** (3.9.4 / 3.10.1, v4): hedefin kendisi
  `NtQuerySystemInformation(0x4C = SystemFirmwareTableInformation)` ile çektiği
  SMBIOS/BIOS tablosundaki VM izleri, çağrı döndüğünde tampondan silinir
- **Sandboxie sorgusu** baypası (3.9.4 / 3.10.1): `GetModuleHandleA/W("sbiedll.dll")`
  "bulunamadı" döner
- **Unicorn** ile izole anlık görüntü keşfi (hızlı yol) + unicorn.dll yoksa statik taramalı
  guard sayfası keşfi (yavaş yedek) — eklentinin asıl mimarisi

> **Uyarı:** Bu araç yalnızca eğitim ve izinli araştırma amaçlıdır. Yalnızca kendi
> yazılımınızda veya yazılım sahibinin açık izniyle kullanın. Lisans, DRM, anti-cheat
> sistemlerini aşmak veya başkalarının yazılımını dağıtmak için **kullanılmamalıdır**.

---

## v7'de ne değişti? (0x4C SABIT ÇAĞIRICI kancası — gadget piyangosu sona erdi)

v6 saha koşusu (Windows + VMware + VMP 3.9.4, `KonsolHelloworld.vmp.exe`) yine
`0xDEADC0DE` ile bitti ve log şu gerçeği ele verdi: kancalanan **2 gadget adresinden
HİÇBİRİ tetiklenmedi** (`SMBIOS/firmware temizliği 0 kez`). VMProtect 3.9.4 her
0x4C çağrısında **farklı bir `0F 05; C3` (syscall; ret) gadget'ı** seçiyor —
gadget ADRESİNE kancalamak piyangodur; asıl büyük tamponlu sorgu bambaşka bir
adresten geçip gider (v5 saha kanıtı: gadget anında `[RSP]` = VMP kodunda
**309 KB uzakta** bir dönüş adresi — yani aktarımı yapan `call` komutu VMP
kodunda **SABİT**). v7 yakalama noktasını gadget'tan çağırıcıya taşır:

1. **Sabit çağırıcı (dispatcher) kancası**: keşif emülasyonu 0x4C raw syscall
   anında `[RSP]` dönüş adresinden geriye doğru `call/jmp` komutunu çözümler
   (`kvmBackwardCall`, `src/pattern.h`) ve bu SABİT adresi kaydeder. Canlı
   koşuda kanca bu adrese konur; vuruş anında `R10=0x4C` + `RAX=SSN`
   doğrulanır ve **çağrı tamamen emüle edilir**: sorgu aracın KENDİ sürecinde
   gerçek çekirdeğe yaptırılır, dönen gerçek veri (VMware izleri dahil)
   `kozSanitizeBytes` ile temizlenip hedefin tamponuna yazılır, `NTSTATUS`/
   `*ReturnLength` kurulur, `RIP` çağrıyı atlar. **Gadget hangi adreste olursa
   olsun yakalanır — piyango yok.**
2. **Keşif asama 2 tam koşu**: emülasyon artık `GetModuleHandle("sbiedll.dll")`
   görünce DURMAZ (NULL döner, yürüyüş sürer) — sbiedll kontrolünden SONRA
   gelen asıl büyük tamponlu 0x4C yeniden-sorgusu ve onun sabit çağırıcısı da
   kaydedilir. Ayrıca ayırıcı/zamanlayıcı API modelleri (`HeapAlloc`,
   `HeapReAlloc`, `VirtualAlloc`, `NtAllocateVirtualMemory`, `GetTickCount`,
   `QueryPerformanceCounter`, `ExitProcess`...) eklendi; emülasyon kendi
   kendine yürür.
3. **Desen taramalı dispatcher keşfi** (çözülmüş bellekte, CPUID aşaması
   sonrası): `mov r10d/ecx,0x4C` kurulumu + `mov eax,<SSN>` + izleyen
   `call/jmp` deseni (`kvmStaticDispatcher`). İki kademe: SSN'li güçlü desen,
   SSN'siz gevşek desen (VMP SSN'i çalışma anında yüklüyorsa — v6 saha SSN
   taramasının hiçbir şey bulamaması bunu ima ediyor). Yanlış adaylar vuruş
   anındaki R10/RAX doğrulamasıyla etkisizdir (yalnız geçiş maliyeti).
4. **SSN doğrulaması** (yalnız raw-syscall noktalarında): aynı gadget başka bir
   syscall için kullanılırsa yanlış tetikleme önlenir.
5. **sbiedll vuruşu artık tam disarm yapmaz**: kritik 0x4C yeniden-sorgusu
   sbiedll'den SONRA geldiği için 0x4C kancaları sürecin sonuna dek kalır
   (yalnız sbiedll kancası kendisi kaldırılır).
6. **NTSTATUS emüle düzeltmesi**: raw syscall emülasyonunda modelin döndürdüğü
   durum kodu artık gerçekten `RAX`'a yazılır (v6'da atılıyordu).

Beklenen v7 saha logu: `Kesif asama 2: 0x4C cagrisinin SABIT cagiricisi
kaydedildi: ...`, `v7: 0x4C SABIT CAGIRICI (dispatcher) kancalandi: ...`, her
0x4C çağrısında `v7: 0x4C cagrisi SABIT CAGIRICIDA yakalandi ve temizlendi`,
final istatistikte `SMBIOS/firmware temizliği ≥ 1` + `0x4C sabit cagirici
yakalaması ≥ 1` VE **0xDEADC0DE yok**.

### v7 laboratuvar kanıtları (Wine 10.0; dökümler `tests/` ve teslim notunda)

- **`test_raw3.exe` (yeni sentetik piyango hedefi — 8 ayrı gadget, sabit
  çağırıcı, çağrı başına farklı gadget):** 4 çağrının **4'ü de** sabit
  çağırıcıda yakalandı (`NTSTATUS=0, RL=319`), temizlik 4 kez, hedef `VMware
  SILINDI` ile çıkış 0. v6'nın gadget kancası bu hedefte çağrıların çoğunu
  kaçırırdı (piyango).
- **`test_raw2.exe` (v6 inline-syscall hedefi):** TF dönüş yakalama aynen
  çalışır (`0x4C raw syscall donusu TF adimiyla yakalandi`) — dispatcher
  bulunamayan inline durumda v6 yolu devrede.
- **`ImguimDemo.vmp2.exe` / `ImguimDemo.vmp.exe` (gerçek VMP 3.9.4):** çıkış 1
  (0xDEADC0DE yok), CPUID 1/1/1, 0x4C temizliği 2 kez (4 + 303 bayt) —
  v6 lab ile birebir, **regresyon yok**.

## v6'da ne değişti? (0x4C nokta kapsaması + TF dönüş yakalama + emülasyon sağlamlığı)

v5'in saha koşusunda (Windows + VMware + VMP 3.9.4) CPUID baypası 1/1/1 çalıştı ama
`SMBIOS/firmware temizliği 0 kez` kaldı: başarılı 0x4C yeniden-sorguları, keşif
emülasyonunun görmediği **3. bir çağrı noktasından** geçiyordu (v4 keşfi aynı
binary'de `7FF7CF010665`'i ayrıca görmüştü) ve emülasyon, gerçek Windows'ta
`bilinmeyen dis calistirma`'da **yarıda** kalıyordu. v6 bu zinciri dört yönden kapar:

1. **Dört çağrı noktasına kadar izleme** (`fwSite`..`fwSite4`): keşif emülasyonu
   artık TÜM raw 0x4C noktalarını toplar (v5 yalnız 2 tanesini kancalıyordu).
2. **SSN desen taraması** (CPUID aşamalarında, deterministik): çözülmüş VMP
   bölümlerinde `B8 <ssn> ... 0F 05` (mov eax,ssn; syscall) deseni taranır — SSN
   hedefin ntdll stub'ından çıkarılır. Emülasyon yarım kalsa bile site seti eksik
   kalmaz; bulunan her nokta anında kancalanır.
3. **TF dönüş yakalama** (raw syscall noktaları için DR slotu GEREKTIRMEZ):
   site kancası geçici kaldırılır, yalnız TF kurulur; tuzak syscall'ın ardından
   gelir, tampon temizlenir, kancı geri takılır. Böylece 4 DR slotunun TAMAMI
   çağrı noktasına ayrılabilir. (Lab kanıtı: `syscall` RFLAGS'ı R11'e kopyalayıp
   TF'i maskeler; tuzak syscall'dan sonraki komutun ardından gelir — pencere
   eşleşmesi bunu kapsar.)
4. **Emülasyon sağlamlığı**: bilinmeyen dış çağrılar artık (a) hedefin GERÇEK
   modül listesinden geri çözümlenir (`kernel32!HeapFree` gibi), (b) modellenmemiş
   API'ler asama 2'de genel modelle geçilir (kesif ölümden çıkar), (c) 0x4C
   emülasyon modeli gerçek NTSTATUS döndürür (v5'te BUFFER_TOO_SMALL, SUCCESS'e
   eziliyordu — emüle yol sahadan sapıyordu).

Beklenen v6 saha logu: `v6: 0x4C cagri noktasi kancalandi: ...` (birden çok satır),
`0x4C raw syscall donusu TF adimiyla yakalandi`, `SMBIOS/firmware tamponu temizlendi:
... N VM izi silindi` (N ≥ 1) ve **0xDEADC0DE olmadan** devam.

### v6 laboratuvar kanıtları (KVM + Wine 10.0)

- `ImguimDemo.vmp2.exe` ve `ImguimDemo.vmp.exe`: çıkış 1, CPUID 1/1/1, 0x4C temizliği
  2 kez, sbiedll kandırıldı — **regresyon yok**.
- **Sentetik raw-syscall hedefi** (VMP 3.9.4 zincirinin minimal taklidi; CRT'siz,
  `mov r10,0x4C; mov eax,<ssn>; syscall`): emülasyon raw noktayı buldu (`tur 3`),
  canlı kancı kuruldu, TF dönüşü yakalandı ve NTSTATUS doğru sınıflandırıldı —
  hedef 0x80000004 olmadan kendi koduyla kapandı.
- Bozuk girdi pili: 32-bit PE reddedildi; kesik PE / düz metin zarifçe yeniden soruldu.

## v5'te ne değişti? (0x4C uzunluk kök nedeni + çift nokta kancası + Hyper-V izleri)

Kullanıcının saha logu (Windows + VMProtect 3.9.4, hedef `ImguimDemo.vmp2.exe`) v4'ün
**temizliğin hiç yapılamadığını** kanıtladı:

```
[KozVM] 0x4C temizligi: tampon (31288FF408, 131072 bayt) okunamadi.
...
SMBIOS/firmware temizligi (0x4C) : 0 kez yapildi
Hedef surec sonlandi (cikis kodu 3735929054 / 0xDEADC0DE)
```

**Kök neden:** v4, `SYSTEM_FIRMWARE_TABLE_INFORMATION` düzenini "+0x08 kapasite /
+0x0C dönen uzunluk" sanıyordu. Gerçek düzen (wdm.h): `+0x08 = TableID`,
`+0x0C = TableBufferLength` (çağıranın **kapasitesi**). Çekirdek yapıyı
**değiştirmez**; dönen boyutu yalnızca `*ReturnLength`'e (4. bayt ULONG) yazar.
Sonuç: saha koşusunda TableID (`'FACP'` gibi bir ACPI FOURCC'si = 0x50434146)
"kapasite" sanıldı; `filled(0x20000) <= cap(TableID)` koşulundan 128 KB'lik stack
okuması çıktı. Çekirdeğin yazmadığı stack kuyruğu commit edilmediğinden
`ReadProcessMemory` tümüyle patladı → 0 temizlik → VMProtect SMBIOS/ACPI verisinde
VM izlerini gördü → 0xDEADC0DE. RSMB/FIRM (TableID=0) sorguları ise v4'te 0 uzunlukla
**sessizce atlanıyordu**.

v5 düzeltmeleri:

1. **Uzunluk çözümlemesi yeniden yazıldı** (`sanitizeFirmwareBuffer`):
   - Dönüşte `RAX` = NTSTATUS kontrolü: sorgu başarısızsa (ör. `C0000023`
     BUFFER_TOO_SMALL, `C0000002`) **veri yazılmamıştır**; temizlik atlanır ve VMP'in
     yeniden deneme çağrısı (kancalı noktalardan geldiği anda) temizlenir.
   - Gerçek dönen boyut: çağrı anında kaydedilen `R9` (*ReturnLength adresi) →
     `*RL − 0x10`. Üst sınırlar: yapı kapasitesi (+0x0C) ve `R8` (NtQSI uzunluk
     argümanı).
   - Okuma **0x800 baytlık parçalarla** yapılır: stack'in commit edilmemiş kuyruğu
     okunamıyorsa **o parça atlanır**, okunabilenler taranır. Tek büyük okuma
     artık yok.
2. **İkinci 0x4C çağrı noktası da kancalanır**: saha keşfi aynı zincirde **iki**
   raw `syscall` noktası görmüştü (v4 yalnız ilkini kancalıyordu). v5 keşifte
   görülen tüm noktaları (≤4) kaydeder; donanım slotu bütçesinde dönüş kancası
   için **1 slot rezerve edilir**, temizleme noktaları her zaman kurulur.
3. **VM iz listesi genişletildi** (8 → 17 dizge): klasik 8 (QEMU, Oracle, innotek,
   VirtualBox, Virtual Platform, VMware, Parallels, 777777) + **Hyper-V / Virtual
   PC** ("Microsoft Corporation", "Virtual Machine", "Hyper-V") + KVM, Xen, Bochs,
   BHYVE, VBox. ASCII + UTF-16LE, aynı uzunlukta nötr dolgu (yapı bütünlüğü korunur).
4. **Emülatör modeli gerçek çekirdek düzenine getirildi**: kapasite artık +0x0C'den
   okunur, TableID (+0x08) **asla ezilmez**, `*ReturnLength` ULONG (4 bayt) olarak
   yazılır, 'ACPI' sağlayıcısı (temiz FACP) modellendi. Sonuç (lab kanıtı): v4'te
   emülasyon "bilinmeyen dış çağrı"da takılıyordu; v5'te zincir **sbiedll'e kadar
   tamamlanıyor** ("temiz bitti").
5. **Çıkış zinciri dökümü**: EXIT_PROCESS anında çıkan iplik yığını taranıp
   `modül+ofset` olarak loglanır. 0xDEADC0DE görürseniz, kararı veren VMP kod
   bölgesi logda görünür.
6. İstatistiklere "Temizlikte silinen VM izi sayısı" satırı eklendi.

### Laboratuvar kanıtı (v5, KVM + Wine 10.0, her iki hedef)

| Hedef | Sonuç | Canlı 0x4C telemetrisi |
| :--- | :--- | :--- |
| `ImguimDemo.vmp2.exe` | Çıkış 1 (**0xDEADC0DE yok**); 3 CPUID yaprağı işlendi; sbiedll kandırıldı | 5 çağrı yakalandı: `C0000002` probe ve `C0000023` "tampon küçük" atlandı; 2 başarılı `'RSMB'` sorgusu **4 ve 303 bayt** tarandı (v4'ün 128 KB okuma hatası ortadan kalktı; dönen verinin gerçek uzunluğu okundu) |
| `ImguimDemo.vmp.exe` | Çıkış 1 (**0xDEADC0DE yok**); aynı zincir | 2 temizlik, sbiedll tamam |

Emülasyonda artık tüm kontrol zinciri koşuyor: `FIRM (20 bayt gerekli) → RSMB (48
bayt gerekli) → GetModuleHandleA("sbiedll.dll") → emülasyon temiz bitti`.

> Not: Wine/SMBIOS'u minimal olduğundan lab'da "VM izi yok, veri temiz" göründü;
> gerçek Windows VM'inizde aynı satır "... N VM izi silindi" olacaktır. Wine, çıkış
> anında iplik bağlamını vermediğinden yığın dökümü "alinamadi" yazabilir; gerçek
> Windows'ta bu bölüm çalışır.

---

## v4'te ne değişti? (SMBIOS/firmware temizliği + NtContinue DR yenileme)

v3 laboratuvar doğrulaması sırasında (Wine relay + Unicorn izleyici) şuydu keşfedildi:
VMProtect 3.9.4, CPUID'i geçse bile kontrol **bitmiyor** — ardından hedef, kendi
FWINFO yapısını kurup doğrudan `ntdll!NtQuerySystemInformation(0x4C)` ile
`'RSMB'` (ham SMBIOS) ve `'FIRM'` (ham BIOS) tablolarını soruyor, son olarak
`GetModuleHandleA/W("sbiedll.dll")` sorgusuyla bitiriyor. v3'ün statik analizi bu
çağrıları görememişti (stub çalışma anına kadar şifreli; çağrılar dolaylı çözümleniyor).
Gerçek Windows + VMware'de SMBIOS tablosu "VMware, Inc."/"Virtual Platform" dizgileri
içerir — CPUID baypası tek başına bu kontrolü geçemez. v4 bu yolu uçtan uca kapatır:

1. **Keşif artık iki aşamalı** (394/3101): CPUID yaprakları bulunduktan sonra emülasyon
   DURMAZ; 0x4C firmware sorguları + sbiedll aşaması da koşturulur.
   - `NtQuerySystemInformation` / `GetSystemFirmwareTable` / `GetModuleHandleW`
     emülasyonda modellenir; hedefin kendi belleğindeki **canlı ntdll stub'ından
     SSN çıkarılır** (`4C 8B D1 B8 <ssn>` deseni).
   - Unicorn'a **`syscall` komut kancası** eklendi (Unicorn 2.1.4 kaynak davranışı
     doğrulandı: kanca komuttan önce çağrılır, RIP otomatik +2 ilerler).
   - 0x4C modeli temiz bir sahte SMBIOS 2.8 tablosu döndürür; gerekirse
     `STATUS_BUFFER_TOO_SMALL` + gereken boyutla gerçek Windows davranışı taklit
     edilir.
   - Aşama 2 bulguları canlı kancaların kurulumunu besler.
2. **Canlı SMBIOS temizliği**: keşifte görülen 0x4C çağrı noktasına donanım BP
   kurulur (öncelik: görüntü içi raw `syscall` > `GetSystemFirmwareTable` girişi >
   `NtQuerySystemInformation` girişi). 0x4C çağrısı yakalanınca FWINFO/tampon adresi
   kaydedilir, **dönüş adresine tek-atımlık donanım BP** kurulur ve çağrı döndüğünde
   tampondaki 8 VM dizgisi (QEMU, Oracle, innotek, VirtualBox, Virtual Platform,
   VMware, Parallels, 777777 — ASCII + UTF-16LE, büyük/küçük harf duyarsız) **aynı
   uzunlukta nötr ASCII ile üstüne yazılır**. Veri kaynağı değişmez; sadece izler silinir.
3. **FOURCC bayt düzeni düzeltmesi** (lab'da yakalanan gerçek hata): VMProtect
   sağlayıcıyı MSVC çok-karakterli sabitiyle (`'RSMB' = 0x52534D42`, big-endian) yazıyor;
   kod eskiyken little-endian `0x424D5352` bekliyordu ve sorgular "desteklenmeyen
   sağlayıcı" oluyordu. v4 iki düzeni de kabul eder.
4. **NtContinue DR yenileme (giriş bekçisi)**: `NtContinue`, verilen CONTEXT'in DR
   alanlarını geri yükler; loader'ın geçtiği bağlamda DR'ler sıfırsa CPUID kesme
   noktaları giris aşamasında kaybolur. v4, giriş sayfasına PAGE_GUARD bekçisi
   kurar; bekçi isabetinde `NtContinue` sonrası DR'ler yeniden uygulanır ve geri
   okunarak doğrulanır ("DR doğrulama (sistem bp)" + "(giriş noktasında)" satırları;
   Wine lab'ında iki aşamada da DR'lerin yerinde olduğu teyit edildi).
5. **Guard sayfası TF yeniden kurulumu**: PAGE_GUARD tek atımlıktır; RIP ilerlemeden
   geri kurulursa sonsuz GUARD döngüsü (spinlock) oluşur. v4 bir komut TF ile ilerler,
   SINGLE_STEP'te bekçiyi yeniden kurar.
6. **Daraltılmış SetThreadContext**: yalnız `CONTEXT_CONTROL | CONTEXT_INTEGER |
   CONTEXT_DEBUG_REGISTERS` yazılır (FP/XMM alanlarına dokunulmaz).
7. UTF-16 hata ayıklama mesajleri artık doğru okunuyor; `remote.cpp`'teki
   `.dll` son eki koşulu düzeltildi; `kozCpuidex` intrinsic'i MinGW/Zig derleyicilerine
   taşındı.
8. Yeni INI anahtarı: **`SmbiosSanitize`** (varsayılan 1; `[Options]` bölümünde).
   Kapatırsanız 0x4C temizliği ve keşif aşama 2 devre dışı kalır (yalnız CPUID).

### Laboratuvar kanıtı (v4, KVM + Wine 10.0)

| Hedef | Keşif | 0x4C canlı yakalama | Sonuç |
| :--- | :--- | :--- | :--- |
| `ImguimDemo.vmp2.exe` | 3,6-3,7 s; 1 CPUID noktası (`140336FD0`) | NtQSI girişi tur 2; 5 çağrı yakalandı, her birinin dönüşüne tek-atımlık BP kuruldu | 3 yaprak yakalandı; DR doğrulaması sistem bp + giriş noktasında iki kez; `ZwRaiseHardError` tetiklenmedi; hedef kontrolü geçti (başsız ortamda beklenen görüntü hatasıyla, `0xDEADC0DE` olmadan kapandı). İkinci koşuda birebir tekrar |
| `ImguimDemo.vmp.exe` | 29,1 s; 3 CPUID noktası (`14088F84A / 140829C04 / 140887092`) | NtQSI girişi tur 2; 5 çağrı yakalandı | DR0-DR2 kuruldu, 3 yaprak sırayla yakalandı; `sbiedll.dll` sorgusu kandırıldı; hedef kontrolü geçti (aynı temiz çıkış) |

Wine altında canlı 0x4C çağrısı veri döndürmedi (Wine/izinler SMBIOS'u çekemedi;
temizlenecek iz yoktu, sayaç 0 kaldı) — bu yüzden **temizleme yazma yolu** Wine
lab'ında veriyle değil yapıyla doğrulandı: kanca kuruldu, 5 çağrıda da FWINFO
kaydedildi, dönüş BP'leri tetiklendi, tampon okundu. Gerçek Windows + VMware'de
veri döndüğünde aynı kod yolu izleri silecektir; sorun yaşanırsa log
("SMBIOS/firmware tamponu temizlendi ...") kesin gösterecektir.

> **Not (Wine özel):** Wine, hata ayıklama olaylarını kullanıcı alanında teslim eder ve
> `PEB.BeingDebugged=0` iken ilk fırsat (first-chance) istisnalarını debugger'a
> **iletmez**. Wine altında test edecekseniz INI'de `HideDebugger=0` yapın.
> Gerçek Windows'ta çekirdek, teslimatı `BeingDebugged`'den bağımsız yapar; varsayılan
> `HideDebugger=1` Windows'ta olduğu gibi kalabilir.

## v3'te ne değişti? (önceki saha raporuna göre düzeltmeler)

v2, kullanıcının VMware + VMProtect 3.9.4 (yalnız "virtualization tools") testinde hâlâ
başarısız oluyordu: sistem kesme noktası geliyor, profil kuruluyordu ama **giriş noktası
donanım kesme noktası hiç tetiklenmiyor**, CPUID sayaçları 0 kalıyor ve hedef
`0xDEADC0DE` ile kapanıyordu. Hedef binary (`ImguimDemo.vmp2.exe`) bu kez Linux
laboratuvarında (KVM sanal makinesi + Wine 9.0) uçtan uca çalıştırılarak **gerçek hata
noktaları bulundu ve tek tek düzeltildi**:

1. **Keşif artık SİSTEM KESME NOKTASINDAN, sentetik giriş durumuyla çalışıyor**
   (3.8+ profilleri). Giriş noktası DR tuzağı kritik yoldan çıkarıldı: bazı ortamlarda
   (kullanıcının VMware testinde) bu tuzak hiç tetiklenmiyordu. Sentetik bağlam x64
   giriş sözleşmesini uygular (`RCX=PEB, RDX=1, R8=0`); Unicorn, hedefin kendi
   belleğinden çalıştırdığı izole kopyada stub'ın kendini çözmesini takip eder ve
   CPUID noktalarını salt-okunur biçimde bulur. Eski davranış (giriş tuzağı + oradan
   keşif) **ikincil yedek** olarak korunur; keşif başarısız olursa devreye girer.
2. **Keşif komut sayısı sınırı kaldırıldı** (3.8+): VMP 3.9.4 stub'ı, CPUID'e varmadan
   **300.000.000+ komutluk** yerinde şifre çözme yapıyor; v2'nin 300M komut limiti
   bunun ortasında kesiliyordu (log: `kesif butcesi/hata 0 @ ... yapraklar=0`).
   Gerçek bütçe artık zaman aşımı: 380/394 için 300 s, 3101 için 600 s
   (`DiscoveryTimeoutMs` INI anahtarıyla bireysel ayarlanır).
3. **3.8+ profillerinde `native==snapshot` CPUID bayt kontrolu gevşetildi**:
   VMP 3.8+ kontrol kodu çalışma anında **yerinde** çözülür (`ZwProtectVirtualMemory`
   ile RW→RWX→RW). Keşif anında CPUID baytları hedefte hâlâ şifreli olduğu için v2'nin
   bu kontrolü **asla başarılı olamazdı**. Doğrulama, tuzak anında (baytlar çözülmüş
   hâlde) `onHit` içinde yapılır; keşif sırasında şifreli bayta rastlanırsa loglanır,
   hata sayılmaz.
4. **DR geri okuma doğrulaması**: donanım kesme noktaları kurulduktan sonra ana
   iplikten DR0-DR7 geri okunup loglanır ("DR dogrulama" satırı). Hedefte DR'nin
   gerçekten görünüp görünmediği artık logdan teyit edilebilir.
5. **Keşif ilerleme günlükleri**: bulunan her CPUID yaprağı, adresi ve keşif süresi
   loglanır; emülasyonun ne kadar sürdüğü raporlanır.
6. **İstatistik düzeltmesi**: sayaçlar, yazdırılmadan önce sıfırlanıyordu (v2'de
   "0 kez islendi" görünüyordu); sıralama düzeltildi.
7. `AlignedContext` artık `alignas(16)` (x64 `CONTEXT` hizalama gereksinimi).

### Laboratuvar kanıtı (v3, KVM + Wine 9.0)

Aynı sandbox **gerçek bir sanal makinedir** (KVM hipervizörü, CPUID'de görünür);
`ImguimDemo.vmp2.exe` korumasız çalıştığında VMProtect kontrolü tetikleniyor ve
`ZwRaiseHardError` + `MessageBoxW("Sorry, this application cannot run under a
Virtual Machine.")` + `ExitProcess(0xDEADC0DE)` yoluna düşüyordu. v3 ile:

- `ImguimDemo.vmp2.exe`: keşif **3,6 s** — 3 yaprak da tek noktada (`0x140336FD0`);
  DR doğrulaması `DR0=140336FD0 DR7=101`; hedef gerçek kontrolü çalıştırdı, 3 CPUID
  de yakalandı ve Hyper-V root kılığına büründürüldü; **hard error hiç tetiklenmedi**,
  hedef kontrolü geçip GUI aşamasına ilerledi (başsız Wine'da beklenen görüntü
  hatasıyla, `0xDEADC0DE` değil normal çıkışla kapandı). Tekrar çalıştırmada da
  birebir tekrarlandı.
- `ImguimDemo.vmp.exe` (11 MB'lık varyant): keşif **28,3 s** — **3 ayrı CPUID noktası**
  (`0x14088F84A / 0x140829C04 / 0x140887092`); DR0-DR2 kuruldu, 3 yaprak da sırayla
  yakalandı, `sbiedll.dll` sorgusu da "bulunamadı" ile kandırıldı; hedef kontrolü geçti.
- KVM'de görülen CPUID yanıtları VMware'dekinden farklı olduğundan (satıcı yaprağı
  "KVMKVMKVM" vs "VMwareVMware") test, VMware'e özgü satıcı dizgisine değil
  **kontrol mekanizmasının kendisine** karşı doğrulama niteliğindedir; Windows/VMware
  üzerindeki nihai davranış kullanıcının ortamında teyit edilmelidir.

> **Not (Wine özel):** Wine, hata ayıklama olaylarını kullanıcı alanında teslim eder ve
> `PEB.BeingDebugged=0` iken ilk fırsat (first-chance) istisnalarını debugger'a
> **iletmez**. Wine altında test edecekseniz INI'de `HideDebugger=0` yapın.
> Gerçek Windows'ta çekirdek, teslimatı `BeingDebugged`'den bağımsız yapar; varsayılan
> `HideDebugger=1` Windows'ta olduğu gibi kalabilir.

### v2 düzeltmeleri (geçmiş, özet)

İlk sürüm VMware'de **"Sorry, this application cannot run under a virtual machine."**
iletisiyle başarısız oluyordu ve CPUID sayaçları 0 kalıyordu. Kök neden bulundu:

**Debugger gizlemesi (PEB.BeingDebugged=0) YANLIŞ ZAMANDA uygulanıyordu.**
Eski sürüm, gizlemeyi `CREATE_PROCESS_DEBUG_EVENT` anında — yani hedefin loader'ı
(ntdll `LdrpInitializeProcess`) **hiç çalışmadan önce** yazıyordu. Loader
`BeingDebugged` bayrağını okuyup "debug ediliyorum" görünce `DbgBreakPoint()`
(ilk **sistem kesme noktası**) üretir; bayrak 0 göründüğünde bu int3 **hiç tetiklenmedi**.
KozVM profili tam olarak o sistem kesme noktasında kurulduğu için hiçbir kancası
kurulmadı → CPUID yakalanmadı → VMware ele verildi → `0xDEADC0DE` ile çıkış.

Düzeltmeler (tam liste `DENETIM-RAPORU.md` dosyasında):

1. **Gizleme artık ilk sistem kesme noktasından SONRA uygulanıyor** (loader'ın
   BeingDebugged kontrolü artık bozulmuyor; VMP'nin sonraki IsDebuggerPresent
   kontrolleri ise hâlâ temiz değer görüyor).
2. `STARTUPINFO.cb` artık dolduruluyor (`si.cb = sizeof(si)`).
3. `NtGlobalFlag` artık **4 bayt** yazılıyor (ULONG alanı; eskiden 8 bayt yazıp
   PEB'in komşu alanını eziyordu).
4. Donanım kesme noktası yönetimi yeniden yazıldı: hedefin **kendi DR0-3/DR7
   kayıtları artık korunuyor**; yalnız boş slotlar kullanılıyor, kaldırılan kancalar
   kaynakları tam geri yüklüyor.
5. `WaitForDebugEvent` / `ContinueDebugEvent` dönüş değerleri denetleniyor, hatalar
   loglanıyor.
6. **Tam olay telemetrisi**: her debug olayı, her istisna (kod + adres + firstChance),
   her guard/donanım anı `KozVM-Standalone.log` dosyasına zaman damgasıyla yazılıyor
   (`VerboseLog=1`).
7. **FirmwareRetry** (Standalone genişletmesi): VMProtect bölümleri çalışma anında
   şifre çözüyor; firmware tarayıcı imzası giriş noktasında henüz bellekte
   olmayabilir. Bu durumda profil artık tamamen reddedilmiyor; imza, CPUID
   aşamalarında tekrar aranıyor ve bulununca kancalanıyor (INI'den kapatılabilir).
8. `DetachAfterBypass` varsayılanı **0** yapıldı (orijinal eklenti debugger'dan
   hiç ayrılmaz; ayrılmayı isterseniz INI'den açın — eski INI'nizdeki açık değer
   korunur).

## Kullanım

1. `KozVM-Standalone.exe` ve `runtime\unicorn.dll` klasörünü aynı klasörde tutun.
2. Exe'yi çalıştırın. Konsol şöyle sorar:

```
================================================================
  KozVM Standalone (x64dbg eklentisiz surum) v5
  ...
================================================================
Korumali dosya konumu
  (orn. "C:\Users\Admib\Desktop\ImguimDemo.vmp.exe")
> "C:\Users\Admib\Desktop\ImguimDemo.vmp.exe"

VMProtect surumu profili:
  [ 394] VMProtect 3.9.4 - x64
  ...
Seciminiz (Enter = son kullanilan: 394): 394
```

3. Program hedefi DEBUG modunda başlatır, **sistem kesme noktasında** gizlemeyi
   uygular ve profili kurar, korumalı giriş noktasında Unicorn keşfi çalıştırır,
   CPUID noktalarına donanım kesme noktası kurar ve anti-VM kontrollerini havada
   emüle eder:

```
[KozVM] Hedef yuklendi: taban 7FF779670000, giris 7FF779C83A6C, PEB 7FF7xxxxx000.
[KozVM] Sistem kesme noktasinda debugger gizlemesi uygulandi: PEB.BeingDebugged=0, NtGlobalFlag=0.
[KozVM] Sistem kesme noktasina ulasildi; profil kuruluyor (kesif bir sure surebilir).
[KozVM] 394: sistem kesme noktasindan sentetik giris durumuyla izole kesif baslatiliyor...
[KozVM] Kesif butcesi: 300000 ms, komut limiti sinirsiz.
[KozVM] Kesif: CPUID leaf 00000001 @ 140336FD0 bulundu (1/3).
[KozVM] Kesif: CPUID leaf 40000000 @ 140336FD0 bulundu (1/3).
[KozVM] Kesif: CPUID leaf 40000003 @ 140336FD0 bulundu (1/3).
[KozVM] Kesif: CPUID asamasi tamam; asama 2 (0x4C firmware + sbiedll yolu) izleniyor.
[KozVM] Kesif asama 2: 0x4C sorgusu tampon kucuk; gereken 48 bayt istendi.
[KozVM] Kesif asama 2 ozeti: 0x4C sorgusu=2, API noktasi=..., tarayici=yok, sbiedll=goruldu (temiz bitti).
[KozVM] 394: 1 CPUID noktasi salt-okunur kesifle bulundu; kod degismedi.
[KozVM] DR dogrulama (sistem bp): DR0=140336FD0 ... DR7=101
[KozVM] Giris bekcisi kuruldu (NtContinue sonrasi DR yenileme icin): sayfa 1402D7000, EP 1402D74BE.
[KozVM] Giris noktasina ulasildi (NtContinue sonrasi); donanim kesme noktalari yeniden uygulandi.
[KozVM] DR dogrulama (giris noktasinda): DR0=140336FD0 ... DR7=101
[KozVM] CPUID leaf 00000001 islendi (140336FD0).
[KozVM] CPUID leaf 40000000 islendi (140336FD0).
[KozVM] CPUID leaf 40000003 islendi (140336FD0).
[KozVM] Yerel CPUID asamasi 1152 ms'de tamamlandi.
[KozVM] Profil 394 kabul edilen CPUID yolu tamamlandi; tum KozVM korumalari kaldirildi.
[KozVM] SMBIOS temizleme kancasi kuruldu: 6FFFFFC2EB60 (donanim BP; donuste tampon temizlenecek).
[KozVM] Firmware ve modul izlemesi kuruldu.
[KozVM] SMBIOS/firmware tamponu tarandi: saglayici 52534D42 tablo 00000000, ... (303 bayt; VM izi yok, veri temiz).
[KozVM] SMBIOS/firmware tamponu temizlendi: saglayici 52534D42 tablo 00000000, ... (1234 bayt tarandi, 3 VM izi silindi).
[KozVM] Sandboxie modul sorgusu 'bulunamadi' dondu.
```

4. Hedef kapanınca istatistikler yazılır. `Ctrl+C` hedefi durdurur (ayrılmadan önce)
   veya yalnızca konsoldan çıkar (ayrıldıktan sonra).

Tüm günlük, exe'nin yanındaki `KozVM-Standalone.log` dosyasına da yazılır.
**Sorun yaşarsanız bu log dosyasının tamamını gönderin** — her debug olayı
zaman damgalı olarak oradadır.

## Gereksinimler

| Gereksinim | Not |
| :--- | :--- |
| Windows x64 | Windows 10/11: ek kurulum gerekmez. Win 7/8.1: VC++ 2015-2022 x64 redist (unicorn.dll zaten gerektiriyor) |
| Hedef | **x64 PE** olmalı (x86 hedefler desteklenmez — eklentideki gibi `x32` yoktur) |
| unicorn.dll | `runtime\unicorn.dll` pakette hazır (Unicorn 2.1.4, SHA-256 doğrulanmış). Yükleyici ayrıca `KozVM\`, `runtime\x64\` veya exe yanını da arar |

## Ayar dosyası (`KozVM-Standalone.ini`)

Orijinal `KozVM.dp64.ini` biçimiyle uyumlu bölümler:

```ini
[Settings]
Profile=394             ; son seçilen VMProtect profili
AutoArm=1               ; 0 = sistem kesme noktasında kurulum yapma
HideDebugger=1          ; sistem kesme noktasından SONRA: PEB.BeingDebugged=0, NtGlobalFlag=0
DetachAfterBypass=0     ; 1 = baypas bitince debugger hedeften ayrılır (varsayılan 0)
FirmwareRetry=1         ; imza giriste yoksa CPUID aşamalarında tekrar ara (Standalone eklentisi)
VerboseLog=1            ; her debug olayını KozVM-Standalone.log'a yaz (teshis)
DiscoveryTimeoutMs=0    ; 0 = profil varsayılanı (380+: 300000 ms, 3101: 600000 ms, diğer: 60000 ms)
Dispatcher=1            ; v7: 0x4C sabit çağırıcı (dispatcher) kancası (0 = yalnız v6 gadget modu)
Stage2Full=1            ; v7: keşif aşama 2 sbiedll sonrasına kadar tam koşar (0 = v6 davranışı)

[Options]
CPUID=1                 ; CPUID uyumluluk baypası
Firmware=1              ; firmware tarayıcı (yalnız 394/3101)
Sandboxie=1             ; sbiedll.dll sorgusu (yalnız 394/3101)
SmbiosSanitize=1        ; v4: 0x4C SMBIOS/firmware tampon temizliği + keşif aşama 2
```

Dosya yoksa ilk çalıştırmada varsayılanlarla oluşturulur. Eski INI'niz varsa yeni
anahtarlar eksik olur ve varsayılan (açık) değerlerle çalışır.

**3.9.4 / 3.10.1 hedefinde firmware imzası bulunamazsa** (log "FirmwareRetry"
diyorsa ve asla "imza bulundu" demiyorsa): `Firmware=0` yapıp deneyin — CPUID
baypası yine kurulur. Firmware kontrolü hedefte ayrıca çalışıyorsa ve uygulama
hâlâ VM uyarısı veriyorsa, logu gönderin.

## Eklentiden farkı ne? (teknik)

Aynı çekirdek mantık, farklı altyapı:

| Eklenti (x64dbg SDK) | Bu program (Win32) |
| :--- | :--- |
| `DbgMemRead` / `Script::Register::Get/Set` | `ReadProcessMemory` / `GetThreadContext` / `SetThreadContext` |
| `bphws` donanım kesme noktası | `CONTEXT.Dr0-Dr3 + Dr7` (L biti, RW=00, LEN=1 bayt), tüm ipliklere; hedefin kendi DR'leri korunur |
| `bpmrange ...,x` bellek kesme noktası | `VirtualProtectEx + PAGE_GUARD` guard sayfaları, istisnada yeniden kurulum |
| `DbgDisasmFastAt` (disassembler) | Yerleşik x86-64 uzunluk çözümleyici (`src/lde.cpp`, capstone ile 40.000+ vaka, 300.000 fuzz ve gerçek VMP binary'si üzerinde ~2.000.000 çözümleme ile doğrulandı) |
| `DbgValFromString("kernelbase.GetModuleHandleA")` | Hedefte PE export tablosu tarama + forwarder izleme (`src/remote.cpp`) |
| `kvm_apply` komut akışı | Aynı durum makinesi (`src/kozvm.cpp`: apply/onHit/accelerate birebir taşınmıştır) |
| `kvm_hit` sessiz kesme noktası komutu | `WaitForDebugEvent` döngüsünde sessiz istisna işleme |
| CB_SYSTEMBREAKPOINT geri çağrısı | İlk `EXCEPTION_BREAKPOINT` (sistem kesme noktası) — aynı anda gizleme + kurulum |

Standalone'a özgü eklemeler (hepsi INI'den kapatılabilir, hepsi logta işaretlenir):
- **Temel debugger gizlemesi** (`HideDebugger`): sistem kesme noktasından sonra
  PEB.BeingDebugged=0 + NtGlobalFlag=0 (4 bayt). Orijinal eklenti PEB'e dokunmaz;
  gizleme sizin açık isteğinizle vardır ve doğru zamanda uygulanır.
- **FirmwareRetry** (`FirmwareRetry`): orijinal, firmware imzasını bulamayınca
  profili tümüyle reddeder. Standalone aynı imzayı CPUID aşamalarında tekrar arar
  (VMProtect bölümleri çalışma anında şifre çözer).
- **Baypas sonrası ayrılma** (`DetachAfterBypass`, varsayılan 0): anti-VM aşamaları
  bitince debugger hedeften tamamen ayrılır. Orijinal eklenti x64dbg ile bağlı kalır.

Bilinen sınırlar (bunlar eklenti için de geçerlidir):
- CPUID aşaması bittikten sonra VMProtect aynı noktaları tekrar çalıştırırsa (periyodik
  yeniden denetim) koruma kalmamıştır — eklenti de aynı şekilde tüm korumaları kaldırır.
- Destek, orijinal yazarın test ettiği VMProtect sürümleri ve koruma düzenleriyledir;
  farklı VMP derleme seçenekleri farklı kod düzeni üretebilir (orijinal için de geçerli).
- Kaynak koddan derlerseniz MSVC'de `/utf-8` gereklidir (Türkçe iletiler için).

## Kaynaktan derleme

Paket içi kaynak kod her şeyi içerir (`src/`, `third_party/unicorn/include`).

**Visual Studio 2022 (MSVC):**

```powershell
# "x64 Native Tools Command Prompt" icinde:
cmake -S . -B build
cmake --build build --config Release
# cikti: build\Release\KozVM-Standalone.exe (+ yanina unicorn.dll kopyalanir)
```

ya da `DERLE-MSVC.bat` dosyasını "x64 Native Tools Command Prompt" içinde çalıştırın.

**Zig ile çapraz derleme (Windows exe'sini Linux'tan üretmek):**

```sh
python3 -m ziglang c++ -target x86_64-windows-gnu -std=c++17 -O2 -Wall -Wextra \
  -static -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN -DNOMINMAX -D_CRT_SECURE_NO_WARNINGS \
  -Isrc -Ithird_party/unicorn/include \
  -o KozVM-Standalone.exe src/main.cpp src/kozvm.cpp src/debugger.cpp src/discovery.cpp \
     src/remote.cpp src/lde.cpp src/config.cpp src/util.cpp
```

## Dosya yapısı

```
KozVM-Standalone/
├── KozVM-Standalone.exe    # hazir Windows x64 programi (v7)
├── KozVM-Standalone.ini    # ayarlar (ilk calistirmada olusur)
├── DENETIM-RAPORU.md       # v2–v7 denetimi: hatalar, düzeltmeler, dogrulamalar
├── LICENSE                  # GPLv2 (KozVM'den gelir)
├── CMakeLists.txt
├── DERLE-MSVC.bat
├── runtime/
│   └── unicorn.dll         # Unicorn 2.1.4 (pinlenmis, dogrulanmis)
├── third_party/unicorn/include/   # Unicorn basliklari
├── tests/                   # test_sanitize.sh, test_len_logic.py,
│                            # test_dispatcher_pattern.sh (v7), sentetik hedefler,
│                            # lab-kanitlari/ (v7 Wine koşuları)
└── src/
    ├── main.cpp            # konsol arayuzu + debug olay dongusu
    ├── kozvm.cpp/.h        # cekirdek durum makinesi (plugin.cpp tasi)
    ├── discovery.cpp/.h    # Unicorn izole kesif motoru (cpuid_discovery.h tasi)
    ├── pattern.h            # v7: dispatcher desen yardimcilari (saf, test edilebilir)
    ├── debugger.cpp/.h     # Win32 debug katmani (DR/guard/baglam)
    ├── remote.cpp/.h       # hedefte modul/export cozumleme
    ├── config.cpp/.h       # INI ayarlari
    ├── util.cpp/.h         # log + yardimcilar (zaman damgali)
    └── lde.cpp/.h          # x86-64 uzunluk cozumleyici
```

## Test doğrulaması (v5: KVM+Wine uçtan uca; ayrıntılar DENETIM-RAPORU.md)

- v5'in her iki VMP 3.9.4 hedefiyle uçtan uca testi (yukarıdaki lab tablosu) —
  CPUID aşaması, keşif aşama 2 (zincir artık sbiedll'e kadar koşuyor), canlı 0x4C
  yakalama + NTSTATUS/ReturnLength uzunluk çözümlemesi, parçalı tarama ve temiz
  çıkış dahil. (v4 testleri de DENETIM-RAPORU.md'de korunur.)
- `kozSanitizeBytes` (v5) kaynak koddan birebir çıkarılarak 17 dizgeli vektör
  testinden geçirildi (VMware/Hyper-V/FACP/UTF-16/temiz veri; uzunluk korunumu).
- Unicorn 2.1.4 `syscall` kanca davranışı Unicorn kaynak kodu (`seg_helper.c`)
  üzerinden doğrulandı ve ctypes testiyle kanıtlandı (yardımcı betik
  `scripts/wlab/test_syscall_final.py`).
- `src/lde.cpp`, capstone ile **gerçek VMP binary'si** (`ImguimDemo.vmp.exe`)
  üzerinde çapraz doğrulandı: gerçek kod bölgelerinde **1.955.949 çözümlemede
  0 uyumsuzluk**; kalan 300 uyumsuzluk yalnızca şifreli veri bölgesindeki bozuk
  dizilimlerde (gerçek yürütme kodunu etkilemez).
- Hedef binary statik analiz edildi: EP'nin `.PW{` VMP stub'ında olduğu, TLS
  callback bulunmadığı, VMP'nin IAT'ı `.4^m` bölümüne taşıdığı doğrulandı.
- Gerçek VMP stub'ı Linux'ta Unicorn 2.1.4 ile izole çalıştırıldı: TEB→PEB→LDR
  yürüyüşü ve "KERNEL32.dll" çözümlemesi gözlemlendi.
- Çapraz derleme temiz: `-Wall -Wextra` **0 uyarı**.

## Katkı ve kaynaklar

- **KozVM (orijinal)** — Ivan Kozlovsky, GPLv2: `https://github.com/ivanpotatoes/KozVM`
- VMProtect anti-VM analizleri: `https://ivankozlovsky.com/blog/kozvm-v10-vmprotect-anti-anti-vm-plugin-for-x64dbg`
  (3.3.1–3.8.x ve 3.9.4–3.10.1 yazıları da sitede)
- Unicorn Engine 2.1.4: `https://github.com/unicorn-engine/unicorn` (GPLv2, runtime/ içinde lisansları)

Bu bağımsız sürüm, KozVM'in GPL lisansı uyarınca türetilmiş bir eser (derivative work)
olup aynı GPLv2 koşullarıyla dağıtılır.
