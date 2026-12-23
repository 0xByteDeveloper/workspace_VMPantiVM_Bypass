# KozVM Standalone — v6 Denetim Raporu (0x4C nokta kapsaması + TF dönüş + emülasyon sağlamlığı)

> Bu bolum, v5 paketinin sahada (Windows + VMware + VMP 3.9.4) **hâlâ 0xDEADC0DE ile
> ölmesi** üzerine yapilan arastirmanin kaydidir. Onceki v5/v4/v3/v2 denetimi asagidadir.

## 1. Saha kaniti (kullanicinin v5 logu)

```
[KozVM] Kesif asama 2: raw NtQuerySystemInformation sinif=0000004C @ 7FF7CEFF7EFE.
[KozVM] Kesif asama 2: raw NtQuerySystemInformation sinif=0000004C @ 7FF7CEFDD961.
[KozVM] Kesif emulasyonu ... (uc=0, RIP=7FFD3E8E6350, ...)  <- bilinmeyen dis calistirma
[KozVM] 0x4C sorgusu basarisiz dondu (NTSTATUS=C0000023): ...  <- TEK canli cagri
... cikis kodu 0xDEADC0DE · SMBIOS temizligi 0 kez
```

## 2. Kok nedenler (kod + saha loglarindan kanitli)

| # | Hata | Kanit | v6 duzeltmesi |
| :- | :-- | :-- | :------------ |
| 1 | v5 yalniz **2** raw 0x4C noktasini kancaliyordu; basarili yeniden-sorgular 3. noktadan gecti (v4 kesfi ayni binary'de `7FF7CF010665`'i ayri gormustu) | v4 logu vs v5 logu farki + "temizlik 0 kez" | `fwSite`..`fwSite4`: keşif emülasyonunun topladigi TUM noktalar (≤4) kancalanir |
| 2 | Emülasyon **bilinmeyen dis calistirma**'da yariyda kaliyordu (VMP, IAT cagrilarini GERÇEK ntdll/kernelbase adreslerine yapiyor; sentetik cozumleme tablosunda degiller) | saha logu: `bilinmeyen dis calistirma 7FFD3E8E6350` + "sbiedll=gorulmedi" | dis cagri hedefin gercek modul listesinden geri cozumlenir (modul+export); modellenmemis API'ler asama 2'de genel modelle gecilir (kesif olmez) |
| 3 | 0x4C emulasyon modeli BUFFER_TOO_SMALL dondururken `handleBlock` RAX'i `result=0` (SUCCESS) ile **uzerine yaziordu** — emule yol sahadan sapti, yeniden-sorgu noktalari hic islenmedi | kod incelemesi: `modelFirmwareQuery` iceriden `set(RAX,...)` + `handleBlock`'un `set(RAX,result)` yazimi | `modelFirmwareQuery` NTSTATUS **donuturur**; `result`'a yazilir — emule yol gercek davranisla uyumlu |
| 4 | Donus yakalamasi icin ayri DR slotu gerekliydi → 4 slotun 1'i rezerve, site sayisi 3 ile sinirliydi | armExtra'nin v5 `>=2` slot sarti | raw syscall noktalarinda donus **TF ile** yakalanir (DR slotu GEREKTIRMEZ): site kancasi gecici kaldirilir, TF kurulur, tampon temizlendikten sonra kanci geri takilir → 4 slot da siteye ayrilabilir |
| 5 | Emulasyonun kacirdigi noktalar icin deterministik yedek yoktu | — | **SSN desen taramasi**: CPUID asamalarinda cozulmus VMP bolgelerinde `B8 <ssn> ... 0F 05` taranir (SSN hedefin ntdll stub'indan cikarilir); yeni nokta aninda kancalanir |

### TF penceresi inceligi (lab kaniti)

`syscall` komutu RFLAGS'i R11'e kopyalayip TF'i **maskeler**; SYSRET TF'i geri getirir —
dolayisiyla tuzak syscall'dan SONRAKI komutun ardindan ateslenir (RIP = site+2+X).
RF bayragi da TF'i bastirir (ilk denemede tuzak +9 bayt sonradan geldi ve hedef
0x80000004 ile oldu). v6'da RF hic kullanilmaz (kanci gecici kaldirilir) ve TF eslesmesi
**pencereyle** (site+2 .. site+34) yapilir.

## 3. v6 laboratuvar sonuclari (KVM + Wine 10.0)

| Test | Sonuc |
| :-- | :-- |
| `ImguimDemo.vmp2.exe` | cikis 1 (0xDEADC0DE YOK); CPUID 1/1/1; 0x4C temizligi 2 kez (4 ve 303 bayt); sbiedll kandirildi — **regresyon yok** |
| `ImguimDemo.vmp.exe` (11 MB) | cikis 1; 3 CPUID noktasi islendi; 0x4C 2 kez — **regresyon yok** |
| Sentetik raw-syscall hedefi (CRT'siz; `mov r10,0x4C; mov eax,<ssn>; syscall`) | emulasyon raw noktayi buldu (tur 3); canli kanci kuruldu; **TF donusu yakalandi** (`RIP=site+2+X`); NTSTATUS dogru siniflandirildi; hedef 0x80000004 OLMADAN kendi koduyla kapandi |
| Bozuk girdi pili | 32-bit PE: "Hedef x64 degil" reddi; kesik PE / duz metin: zarifce yeniden sorma — cokus YOK |
| Birim testleri | `tests/test_sanitize.sh` 15/15 GECTI (NUL-guvenli literal duzeltmesiyle); `tests/test_len_logic.py` GECTI (v4→131072, v5→0x84) |

Not: sentetik hedefin `syscall`'i altta Linux cekirdegine gider (Wine 0x4C'yu
uygulamaz) ve EPERM doner; bu yuzden lab'da temizligin YAZMA yolu veriyle degil
mekanizma + siniflandirma duzeyinde dogrulanandi. Gercek VMware SMBIOS verisiyle
yazma yolunun kaniti kullanici saha kosusudur (bkz. asagidaki kabul olcutleri).

## 4. v6 saha kabul olcutleri (kullanici: VMware + Windows 10 + VMP 3.9.4)

1. `v6: 0x4C cagri noktasi kancalandi: ...` — 1'den COK satir (nokta kapsamasi)
2. `v6: SSN desen taramasi ... yeni 0x4C noktasi buldu` (cikarsa — emulasyonun kacirdiklari)
3. `0x4C raw syscall donusu TF adimiyla yakalandi (..., NTSTATUS=0)`
4. `SMBIOS/firmware tamponu temizlendi: saglayici ... (N bayt tarandi, M VM izi silindi)` — M ≥ 1
5. Hedef **0xDEADC0DE olmadan** calisir; "Sorry, this application cannot run under a
   Virtual Machine." kutusu GELMEZ.
6. Olursa: EXIT_PROCESS yigin dokumundeki `hedef+ofset` satirlari karari veren bolgeyi
   gosterir — logun tamami gonderilir, sonraki adim oradan atilir.

## 5. Bilinmeyen (kullanici ortamina ozel)

- TF pencere davranisi gercek Windows cekirdegi/Zen'de birebir mi (Lab'da KVM+Linux
  SYSRET maskelemesi olculdu; pencere eslesmesi her iki ucu da kapsayacak sekilde
  secildi). Saha logu (`TF adimiyla yakalandi` satirindaki RIP) bunu netlestirir.
- 4'ten fazla 0x4C cagri noktasi olursa en fazla 4'u kancalanabilir (DR donanim siniri);
  SSN taramasi once keşifte gorulenleri, sonra en dusuk adresli olanlari secer.

---

# KozVM Standalone — v5 Denetim Raporu (0x4C uzunluk kök nedeni)

> Bu bolum, v4 paketinin sahada (Windows + VMProtect 3.9.4) **hala 0xDEADC0DE ile
> ölmesi** üzerine yapilan arastirmanin kaydidir. Onceki v4/v3/v2 denetimi asagidadir.

## 1. Saha kaniti (kullanicinin v4 logu)

```
23:17:37.585  0x4C (NtQuerySystemInformation) cagrildi; donuste FWINFO 31288FF3F8 temizlenecek.
23:17:37.601  0x4C temizligi: tampon (31288FF408, 131072 bayt) okunamadi.
...
23:17:59.651  OLAY EXIT_PROCESS — cikis kodu 0xDEADC0DE
SMBIOS/firmware temizligi (0x4C) : 0 kez yapildi
```

Dikkat ceken satirlar:
- Kesif **iki** raw 0x4C syscall noktasi gormustu (`7FF7CEFDD961` ve `7FF7CF010665`);
  v4 yalniz ilkini kancalamisti.
- Temizlik hic yapilmadi; islemden ~22 sn sonra (hata kutusu gosterilirken)
  0xDEADC0DE ile sonlandi.

## 2. Kok neden: FWINFO duzen yanlisligi (v4'un "+0x08 kapasite" inanci)

`SYSTEM_FIRMWARE_TABLE_INFORMATION` gercek duzeni (wdm.h):

| Ofset | Alan | v4'in sanyordugu |
| :--: | :-- | :-- |
| +0x00 | ProviderSignature | Provider |
| +0x04 | Action | Action |
| +0x08 | **TableID** (ACPI'de tablo FOURCC'si) | ~~kapasite~~ |
| +0x0C | **TableBufferLength** (cagiranin KAPASITESI) | ~~donen uzunluk~~ |
| +0x10 | TableBuffer (inline veri) | veri |

Cekirdek yapiyi **degistirmez**; donen boyut yalnizca `*ReturnLength`'e (4 bayt
ULONG) yazilir. Saha degerleriyle v4 hesabi: `cap = [+0x08] = 'FACP' = 0x50434146`,
`filled = [+0x0C] = 0x20000` → `filled <= cap` → **131072 bayt okuma** (logla birebir
ortusuyor). Cekirdegin yazmadigi stack kuyrugu RESERVE durumda kaldigindan
`ReadProcessMemory` tumuyle hata verdi → temizlik 0. RSMB/FIRM (TableID=0) sorgulari
ise `cap=0` nedeniyle 0 uzunlukla **sessizce atlaniyordu**. Sonuc: ham SMBIOS/ACPI
verisi VMProtect'e gitti → "Sorry, this application cannot run under a Virtual
Machine." → ExitProcess(0xDEADC0DE).

## 3. v5 duzeltmeleri ve kanitlari

| # | Duzeltme | Kanit |
| :- | :-- | :-- |
| 1 | Uzunluk cozumlemesi: donuste RAX (NTSTATUS) kontrolu; *ReturnLength (cagri aninda R9 kaydedilir) − 0x10 esas alindi; kapasite (+0x0C) ve R8 ust sinir | Simulasyon: saha degerlerinde v4 → 131072 (okuma patlar), v5 → **0x84 bayt** (temizlik yapilir). Lab (canli): 4 ve 303 baytilik basarili RSMB sorgulari dogru uzunlukla tarandi; C0000002/C0000023'lu probe'lar "veri yazilmadi" ile atlandi |
| 2 | Parcali okuma (0x800 bayt): okunamayan parca atlanir, okunabilenler temizlenir | Lab'da hic "okunamadi" satiri yok; birim testi `scripts/test_sanitize.sh` |
| 3 | Ikinci raw 0x4C cagri noktasi kancalanir (kesifte gorulen tum noktalar, <=4) | Saha logunda iki nokta vardi; v5 ikisini de kancalar (donus kancasina 1 DR slotu rezerve edilir) |
| 4 | VM iz listesi 8 → 17 dizge: + "Microsoft Corporation", "Virtual Machine", "Hyper-V", "Xen", "KVM", "Bochs", "TCG", "VBox", "BHYVE" | `kozSanitizeBytes` kaynak koddan birebir cikarildi; VMware/Hyper-V/FACP-VMWARE/UTF-16 vektor testleri gecti (uzunluk korunumu dahil) |
| 5 | Emulator modeli gercek cekirdek duzenine: kapasite +0x0C'den; TableID asla ezilmez; *RL ULONG (4 bayt); 'ACPI' (temiz FACP) modellendi | Lab: v4 emulasyonu "bilinmeyen dis calistirma"da takiliyordu; v5'te zincir **sbiedll'e kadar tamamlandi** ("temiz bitti") |
| 6 | Cikis aninda yigin dökümü (modul+ofset) + "silinen VM izi" istatistigi | Lab: Wine baglami vermedi ("alinamadi"); gercek Windows'ta calisir — bir sonraki saha logu dogrulayacak |
| 7 | ReturnLength IO 8 → 4 bayt (ULONG) | NtQSI sozlesmesi; yigin komşu slotunu bozmamak icin |

## 4. v5 laboratuvar sonuclari (KVM + Wine 10.0, tekrarlanabilir)

| Hedef | Cikis | 0x4C canli telemetri |
| :-- | :-- | :-- |
| `ImguimDemo.vmp2.exe` | **1** (0xDEADC0DE YOK; basliz GUI hatasi) | 5 cagri: C0000002 probe + 2× C0000023 "tampon kucuk" atlandi; 2 basarili RSMB sorgusu **4 ve 303 bayt** tarandi ("veri temiz" — Wine SMBIOS minimal); sbiedll kandirildi |
| `ImguimDemo.vmp.exe` | **1** (ayni) | 2 temizlik; sbiedll tamam |

Emulasyon asama 2 (v5): `FIRM → gereken 20 bayt → RSMB → gereken 48 bayt →
GetModuleHandleA("sbiedll.dll") → emulasyon sonlandirildi (temiz bitti)` — v4'te
emulasyon ayni adimda donguye girip "bilinmeyen dis calistirma 7FFD3E8E6350"ta
sonlaniyordu. Wine altinda canli yolu ntdll API girisi (tur 2) kullandi; gercek
Windows'ta (kullanici ortami) raw syscall noktalari (tur 3) bulunur ve v5 **her
ikisini** kancalar.

## 5. Beklenen v5 saha davranisi (kullanici ortami)

Basari olcutleri (logda arayin):
1. `SMBIOS/firmware tamponu temizlendi: saglayici ... tablo ..., ... bayt tarandi, N VM izi silindi` — N > 0 gercek Windows'ta beklenir.
2. Ozet: `SMBIOS/firmware temizligi (0x4C) : N kez yapildi` (N ≥ 1) ve `Temizlikte silinen VM izi sayisi : N`.
3. Hedef **0xDEADC0DE olmadan** calismaya devam etmeli; "Sorry, this application
   cannot run under a Virtual Machine." kutusu gelmemeli.
4. Hala olurse: EXIT_PROCESS dökümündeki `hedef+ofset` satirlari karari veren VMP kod
   bolgesini gosterir — logu gonderin; bir sonraki adim o bolgeye gore atilir.

## 6. Izlenmeyen (kullanici ortamina ozel)

- Gercek Windows'ta cekirdegin FWINFO'yu guncellemedigi (`*RL` esas) Emulasyon/Relay
  karisimindan cikarildi; saha logu birebir ortusuyor. Kesin nihai teyit kullanici
  kosusu olacak.
- "Microsoft Corporation" izi fiziksel Surface cihazlarinda da SMBIOS'ta gorulebilir;
  arac kendi arastirma ortami icin tasarlandi (README uyarisı).

---

# KozVM Standalone — v4 Denetim Raporu (0x4C SMBIOS yolu + NtContinue DR silinmesi)

> Bu bolum, v3 paketinden sonra yapilan arastirmanin, bulunan hatalarin,
> duzeltmelerin ve laboratuvar kanitlarinin kaydidir. Onceki v3 ve v2 denetimi
> asagidadir.

## 1. Yeni bulgu: CPUID'den sonra kontrol bitmiyor (0x4C firmware/SMBIOS sorgulari)

v3 denetimindeki "kontrol YALNIZCA CPUID tabanli" varsayimi EKSIKTI. Daha derin
Unicorn izleyici yuruyusu ve canli HWBP telemetrisi su cagri zincirini gosterdi
(VMP 3.9.4 stub'i, CPUID asamasindan sonra, kendi kontrol dizisinde):

```
CPUID (3 yaprak)  ->  ntdll cozumleme (GetModuleHandleW)
                  ->  NtQuerySystemInformation(0x4C, FWINFO{'FIRM'...})
                  ->  NtQuerySystemInformation(0x4C, FWINFO{'RSMB'...})
                  ->  GetModuleHandleA/W("sbiedll.dll")
```

`0x4C = SystemFirmwareTableInformation`: hedef SMBIOS (`'RSMB'`) ve ham BIOS
(`'FIRM'`) tablolarini ceker ve icinde VM satci dizgileri (VMware, QEMU,
VirtualBox, Parallels...) arar. Gercek Windows + VMware'de SMBIOS tablosu
"VMware, Inc." / "Virtual Platform" icerir; CPUID baypasi tek basina bu asamayi
gecemez. v3'un statik tarayicisi bu cagrilari goremedi cunku stub cozulene kadar
cagri kodu sifreli ve cozumleme tamamen dolayli.

## 2. v4'te bulunan ve duzeltulen hatalar

| # | Hata | Kanit | v4 duzeltmesi |
| :- | :-- | :--- | :------------ |
| 1 | FOURCC saglayici bayt duzeni: kod little-endian `0x424D5352` ('RSMB') bekliyordu; VMP MSVC cok-karakterli sabitiyle BIG-endian `0x52534D42` yazar | v4 ilk lab kosusu: `desteklenmeyen firmware saglayicisi 52534D42` ve `4649524D` ('FIRM' BE) — iki sorgu da yanlis reddedildi | `fwProviderIs()`: saglayici her iki bayt sirasinda da kabul edilir (keşif modeli + canli kancada) |
| 2 | `NtContinue` verilen CONTEXT'in DR alanlarini geri yukler; loader'in gectigi baglamda DR'ler sifirsa CPUID donanim kesme noktalari giris asamasinda kaybolur (MSDN belgeli davranis; Wine'da DR'lerin saglam kaldigi ayni lab'da teyit edildi) | v3 lab logunda DR dogrulama tek asamada vardi; giris sonrasi teyidi yoktu | Giris sayfasi PAGE_GUARD "giris bekcisi": NtContinue sonrasi DR'ler yeniden uygulanir ve geri okunarak dogrulanir (log: "DR dogrulama (giris noktasinda)") |
| 3 | PAGE_GUARD RIP ilerlemeden geri kurulursa sonsuz GUARD dongusu (spinlock) | v4 kod incelemesi (main.cpp) | Tek adim TF ile ilerle; SINGLE_STEP'te bekcigivi yeniden kur (`pendingGuardRearm`) |
| 4 | `SetThreadContext` CONTEXT_FULL ile FP/XMM alanlarini da geri yaziordu | v4 kod incelemesi | Yalniz `CONTEXT_CONTROL\|INTEGER\|DEBUG_REGISTERS` yazilir |
| 5 | UTF-16 (fUnicode) hata ayıklama mesajlerinde tek karakter okunuyordu | v4 kod incelemesi | Dizgi tamamen okunur |
| 6 | `remote.cpp` ".dll" son eki: "icinde .dll Varsa" yerine "sonunda .dll yoksa ekle" kosulu ters | v4 kod incelemesi | Son 4 karakter kontrolu duzeltildi |
| 7 | `__cpuidex` MSVC intrinsic'i MinGW/Zig derlemesinde yok | Zig derleme hatasi (v4 derlemesi sirasinda) | `kozCpuidex` (util.h): MSVC'de intrinsic, MinGW/Zig'de satir ici asm |
| 8 | Unicorn `syscall` kancasi kaynak davranisi belgelenmemisti | Unicorn 2.1.4 `target/i386/seg_helper.c` incelemesi + `wlab/test_syscall_final.py` kaniti | Kanca komuttan ONCE cagrilir, donus tipi yoksayilir (void), RIP otomatik +2 ilerler: kanca yalniz modelleme yapar, RIP yazmaz |

## 3. v4 laboratuvar sonuclari (KVM + Wine 10.0, tekrarlanabilir)

| Hedef | Kesif | Asama 2 | Canli 0x4C yakalama | Sonuc |
| :--- | :---- | :----- | :------------------ | :---- |
| `ImguimDemo.vmp2.exe` | 3,6 s / 3,7 s (iki kozus); 1 CPUID noktasi `140336FD0`; SSN=0x99 stub'tan cikarildi | 2 sorgu ('FIRM' + 'RSMB'); BUFFER_TOO_SMALL + gereken boyut (gercek Windows davranisi); sbiedll goruldu; "temiz bitti" | NtQSI girisi tur 2; 5 cagri yakalandi, her donuse tek-atimlik BP kuruldu, FWINFO kaydedildi | 3 yaprak islendi; DR dogrulamasi sistem bp + giris noktasinda 2 kez; ZwRaiseHardError YOK; hedef kontrolu gecti, basliz ortamda beklenen goruntu hatasiyla 0xDEADC0DE OLMADAN kapandi (cikis 1). Ikinci kozus birebir |
| `ImguimDemo.vmp.exe` | 29,1 s; 3 nokta `14088F84A / 140829C04 / 140887092` | ayni | ayni (5 cagri) | DR0-DR2 kuruldu, 3 yaprak yakalandi; sbiedll kandirildi; ayni temiz cikis |

Notlar:
- Wine altinda canli 0x4C cagrisi veri dondurmedi (Wine SMBIOS'u cekemedi); bu
  yuzden temizleme YAZMA yolu veriyle degil yapiyla dogrulandi: kanca kuruldu,
  5 cagrinin 5'inde FWINFO kaydedildi, donus BP'leri tetiklendi, tampon okundu,
  iz bulunamayinca sessizce gecildi. Gercek Windows + VMware'de ayni kod yolu
  dönen verideki izleri silecektir; log satiri "SMBIOS/firmware tamponu
  temizlendi ... VM izi silindi" kesin kanit olur.
- FOURCC duzeltmesi oncesi iki sorgu "desteklenmeyen saglayici 52534D42 /
  4649524D" diye REDDEDILIYORDU; duzeltme sonrasi ayni sorgular tanindi ve
  model gerekli boyutla yanitladi. Bu, kanca uclarinda iki duzeni de kabul
  etmenin gercek hedef uzerinde gerekli oldugunun kanitidir.
- KVM'de gorulen CPUID yanitlari VMware'dekinden farkli oldugundan laboratuvar
  dogrulamasi mekanizma duzeyindedir; Windows/VMware uzerinde nihai teyit
  kullanicinindir.

## 4. Izlenmeyen (kullanici ortamina ozel)

- VMP 3.9.4+ surumlerinde 0x4C cagrisinin Windows'ta raw `syscall` ile mi yoksa
  ntdll girişiyle mi yapilacagi ortama bagli olabilir. Kesif asama 2 her iki
  yolu da tespit eder (goruntu ici `syscall` komutu > API girisi onceliğiyle);
  Wine lab'inda ntdll girisi kullanildi. Kullanici logunda "tur 2" (NtQSI) veya
  "tur 3" (raw syscall) gorunecektir.
- `SmbiosSanitize=1` (varsayilan) 0x4C temizligini acar. Sorun cikarsa 0 yapip
  yalniz CPUID baypasina donulebilir (v3 davranisi).

---

# KozVM Standalone — v3 Denetim Raporu (saha hatasi + laboratuvar kaniti)

> Bu bolum, kullaniciinin ikinci saha raporunun (VMware + VMProtect 3.9.4, yalniz
> "virtualization tools", hedef `ImguimDemo.vmp2.exe`) ardindan yapilan arastirmanin,
> bulunan hatalarin, duzeltmelerin ve laboratuvar kanitlarinin kaydidir. Onceki v2
> denetimi asagidadir.

## 1. Kanit toplama (Linux laboratuvari, KVM sanal makinesi)

Sandbox ortaminin kendisi KVM hipervizoru uzerinde kosar (CPUID leaf 1 ECX bit 31 = 1).
Bu sayede hedef binary gercek bir "sanal makine algilama" ortaminda test edilebildi:

- `ImguimDemo.vmp2.exe` korumasiz calistirildiginda VMProtect kontrolu tetiklendi:
  Wine relay izinde goruldu:
  `ZwProtectVirtualMemory` (RW -> RWX -> RW; stub'in yerinde sifre cozmesi)
  -> `ZwRaiseHardError(0x50000018,...)` (kontrol BASARISIZ)
  -> `LoadLibraryA("user32.dll")` -> `MessageBoxW("Sorry, this application cannot run
  under a Virtual Machine.")` -> `ExitProcess(0xDEADC0DE)`.
- Statik PE analizi: TLS callback dizisi bos (VMP 3.9.4 bu binary'de TLS kullanmiyor);
  giris `0x2D74BE` VMP `.I C` stub'inda; orijinal `.text` degismemis (packing kapali);
  IAT `.A+$` bolumune tasinmis. Kontrol YALNIZCA CPUID tabanli: firmware/registry/servis
  API cagrisi hic yapilmiyor (relay izinde yok). KozVM yalniz CPUID kandirmasinin bu
  hedef icin yeterli oldugunu dogrulamaktadir.

## 2. v2'de bulunan hatalar (kok nedenler)

| # | Hata | Kanit | v3 duzeltmesi |
| :- | :--- | :--- | :--- |
| 1 | Giris noktasi DR tugasi kullanicinin Windows/VMware ortaminda hic tetiklenmiyor | Kullanici logu: sistem kesme noktasindan sonra tek istisna yok, hedef 0xDEADC0DE | Keşif artik SISTEM KESME NOKTASINDAN sentetik giris durumuyla (RCX=PEB, RDX=1, R8=0) calisiyor; giris tugasi yedek asamaya indirildi |
| 2 | Keşif komut limiti (300M) stub'in yerinde sifre cozmesinin ortasinda tukeniyordu | v2 wine altinda: `kesif butcesi/hata 0 @ 14037BB35 yapraklar=0` (uc=0 = komut limiti bitisi); ayni binary v3'te butce kaldirilinca CPUID'e ulasti | 3.8+ icin komut limiti 0 (sinirsiz); butce zaman asimina cevrildi (380+: 300 s, 3101: 600 s; `DiscoveryTimeoutMs`) |
| 3 | `handleCpuid` icindeki `native==snapshot` kontrolu 3.8+ icin TATMINKSIZ: yerinde cozulen stub'da kesif aninda hedefteki baytlar hala SIFRELIl | Relay izindeki RW->RWX->RW uclemesi (yerinde cozulme) + v2 logu: emulasyon CPUID'e hic ulasamadi | 3.8+ icin native karsilastirmasi kaldirildi; bayt dogrulamasi tugada (baytlar cozulmusken) `onHit` icinde yapilir; emulasyon hafizasindaki `0F A2` cozumlemesi yeterli |
| 4 | Wine altinda ilk firsat istisna teslimati `PEB.BeingDebugged=0` iken kiriliyor (yalniz Wine'da gecerli) | Wine'da DR tugasi adireste ateslendi (wine stderr: `Unhandled exception 0x80000004 @ 140336FD0`) ama debugger'a olay gelmedi | Wine icin belgeledik: `HideDebugger=0` gereklidir; gercek Windows'ta cekirdek teslimati bayraktan bagimsizdir (varsayilan 1 dogru) |
| 5 | Istatistik sayaclari yazdirilmadan sifirlaniyordu | v2 konsol ciktisi "0 kez islendi" (logda ise 3 CPUID islendi gozukuyordu) | yazdirma sirasi duzeltildi |
| 6 | `AlignedContext` 16 bayt hizalamasi beyan edilmemisti | MSDN: x64 `CONTEXT` 16 bayt hizalama ister | `alignas(16)` eklendi |
| 7 | DR kurulumunun gercekten uygulandigi teyit edilemiyordu | - | `hardwareVerifyOnce()`: kurulumdan sonra ana iplikten DR0-DR7 geri okunur ve loglanir |

## 3. v3 laboratuvar sonuclari (KVM + Wine 9.0, tekrarlanabilir)

| Hedef | Keşif | Sonuc |
| :--- | :--- | :--- |
| `ImguimDemo.vmp2.exe` (3,9 MB) | 3,6 s; 3 yaprak da ayni noktada: `0x140336FD0` (`.I C` icinde, statik adres) | DR0 kurulu ve geri okundu; hedef gercek kontrolu kosturdu: 3 CPUID de yakalandi ve Hyper-V root kiligina burunduruldu; **ZwRaiseHardError hic cagrilmadi**; hedef kontrolu gecti (GUI asamasina ilerledi; basliz ortamda beklenen goruntu hatasiyla, 0xDEADC0DE OLMADAN kapandi). Ikinci calistirmada birebir tekrar. |
| `ImguimDemo.vmp.exe` (11,2 MB) | 28,3 s; 3 ayri nokta: `0x14088F84A`, `0x140829C04`, `0x140887092` | DR0-DR2 kurulu; 3 yaprak sirayla yakalandi; `GetModuleHandleA("sbiedll.dll")` sorgusu da "bulunamadi" ile yanitlandi; hedef kontrolu gecti. |

Not: KVM'de CPUID satci yapragi "KVMKVMKVM", VMware'de "VMwareVMware"dir; her ikisi de
VMProtect tarafindan bilinen VM satcisi olarak eslesir. Laboratuvar dogrulamasi
mekanizma duzeyindedir; nihai VMware/Windows teyidi kullanicinin ortaminda yapilacaktir.

## 4. Bilinmeyen (kullanici ortamina ozel, izleniyor)

Kullanicinin VMware'inde v2'nin GIRIS tugasinin neden ateslenmedigi kesin olarak
belirlenemedi (wine labinda ayni mekanizma atesleniyor). v3 bu tugayi kritik yoldan
cikardi; ayrica "DR dogrulama" satiri, CPUID tugasinin hedefte gorunup gorunmedigini
bir sonraki kullanicida net gosterecektir. Hala sorun yasilirsa logun tamami gonderilmelidir.

---

# KozVM Standalone v2 — Denetim ve Düzeltme Raporu

Bu rapor, ilk sürümün (v1) VMware'deki başarısızlığını (**"Sorry, this application
cannot run under a virtual machine."** + çıkış kodu `0xDEADC0DE` + CPUID sayaçları 0)
kök nedeninden bulur, bulunan tüm hataları listeler, yapılan düzeltmeleri açıklar ve
bu ortamda (Linux) gerçekleştirilebilen doğrulamaların sonuçlarını dürüstçe sunar.

Hedef dosya: kullanıcının yüklediği **ImguimDemo.vmp.exe** (VMProtect Ultimate 3.9.4,
yalnız "sanallaştırma araçlarını algıla" açık, x64).

---

## 1. Kök neden (kanıtıyla)

v1 çıktısında şu satır hiç görünmüyordu:

```
[KozVM] Sistem kesme noktasina ulasildi; profil kuruluyor.
```

KozVM profili tam olarak **ilk sistem kesme noktasında** kurulur (orijinal eklentideki
`CB_SYSTEMBREAKPOINT → kvm_apply` akışının birebir karşılığı). Bu kesme noktası,
hedefin loader'ının (ntdll!LdrpInitializeProcess) `BeingDebugged` bayrağını okuyup
`DbgBreakPoint()` (int3) üretmesiyle oluşur.

**v1'in hatası:** `main.cpp`, `CREATE_PROCESS_DEBUG_EVENT` işlenirken — yani hedefin
loader'ı kullanıcı modunda **tek komut bile çalışmadan önce** — `hideDebugger()`
çağırıyor ve `PEB.BeingDebugged=0` yazıyordu. Loader bayrağı 0 görünce
`DbgBreakPoint()`'i **hiç üretmedi**:

```
CreateProcess(DEBUG)  →  [v1] PEB.BeingDebugged=0 yazılır  →
loader BeingDebugged=0 görür  →  int3 ÜRETİLMEZ  →
sistem kesme noktası yok  →  koz.apply() hiç çağrılmaz  →
guard/donanım kancası yok  →  CPUID hiç yakalanmaz (sayaçlar 0)  →
VMware, gerçek CPUID yanıtlarını görür  →  "virtual machine" uyarısı  →
ExitProcess(0xDEADC0DE = 3735929054)
```

Bu zincir, kullanıcının çıktısındaki her satırı (gizleme mesajı erken basılmış olması,
sistem-bp mesajının yokluğu, üç sayacın 0 olması, 0xDEADC0DE) eksiksiz açıklar.

**Düzeltme (v2):** gizleme artık ilk `EXCEPTION_BREAKPOINT` işlenirken, yani sistem
kesme noktası **geldikten sonra** uygulanır. Loader'ın bayrak kontrolü artık bozulmaz;
VMProtect'in TLS/entry aşamasındaki `IsDebuggerPresent` kontrolleri ise gizleme
yüzünden hâlâ temiz değer görür (kontroller bp'den sonra çalışır).

---

## 2. Bulunan hataların tam listesi

| # | Yer | Hata | Önem | Durum |
|:-:|:--|:--|:-:|:-:|
| 1 | `main.cpp` | PEB gizlemesi `CREATE_PROCESS` anında uygulanıyordu → loader'ın sistem kesme noktası bastırılıyordu (bkz. bölüm 1) | **Kritik — başarısızlığın asıl nedeni** | **Düzeltildi** |
| 2 | `main.cpp` | `STARTUPINFO.cb` doldurulmuyordu (`si.cb = sizeof(si)` eksikti) | Orta (Microsoft dokümantasyonuna aykırı; işletim sistemi eski alanları yorumlayabilir) | **Düzeltildi** |
| 3 | `debugger.cpp` | `NtGlobalFlag` (PEB+0xBC) **8 bayt** yazılıyordu; alan 4 baytlık ULONG'dur → PEB+0xC0 alanı da sıfırlanıyordu | Orta | **Düzeltildi (4 bayt)** |
| 4 | `debugger.cpp` | `hwApply()` bize ait olmayan DR0-3 slotlarını koşulsuz **siliyor**, hedefin DR7 L/RW/LEN bitlerini eziyordu (orijinal eklenti x64dbg'ın serbest-slot yönetimine saygı duyar) | Orta-yüksek (hedef kendi DR kullanıyorsa bozulur) | **Düzeltildi** (yabancı-slot koruması + bayat-değer temizliği; yalnız boş slotlar kullanılır, kaldırınca kaynaklar tam geri yüklenir) |
| 5 | `main.cpp` | `WaitForDebugEvent` dönüşü ayırt edilmeksizin `continue` ediliyordu (gerçek hata sessizdi) | Tanılama | **Düzeltildi** (ERROR_SEM_TIMEOUT hariç hatalar loglanır) |
| 6 | `main.cpp` | `ContinueDebugEvent` dönüşü hiç kontrol edilmiyordu | Tanılama | **Düzeltildi** (başarısızlık + GetLastError loglanır) |
| 7 | `main.cpp` | İşlenmeyen istisnalar hiçbir ayrıntı olmadan hedefe geçiyordu | Tanılama | **Düzeltildi** (kod/adres/firstChance telemetrisi) |
| 8 | `main.cpp` | Yeni ipliklerin DR senkronu vardı ama guard yeniden kurulumu/izleme eksikti; telemetri yoktu | Tanılama | **Düzeltildi** |
| 9 | `util.cpp` | Log dosyasında zaman damgası yoktu | Tanılama | **Düzeltildi** (`HH:MM:SS.mmm`) |
| 10 | `config` | `DetachAfterBypass` varsayılanı 1 idi; orijinal eklenti debugger'dan asla ayrılmaz ve ayrılma CPUID emülasyonunu sonlandırır | Tasarım | Varsayılan **0** yapıldı (INI'dan açılabilir; eski INI'deki açık değer korunur) |
| 11 | — | TLS callback kapsamı: hedefte **TLS callback yok** (aşağıdaki analiz). KozVM'in giriş noktalı keşfi bu hedef için doğrudur; orijinal eklenti de aynı sıralamayı kullanır | Bilgi | Eylem gerekmedi (analizle kanıtlandı) |
| 12 | — | Firmware imzası (394) hedefin **dinlenme halindeki** belleğinde yok: VMProtect bölümleri şifreli (bkz. bölüm 4). Orijinal eklenti bu durumda profili tümüyle reddeder | Tasarım sınırlaması | **FirmwareRetry** genişletmesi eklendi (INI'den kapatılabilir, logda işaretlenir) |

Denetçinin listelediği ve bu listede olmayan maddeler:

- "DR0-DR3 kayıtlarını temizleyerek hedefin kendi breakpoint'lerini ezebiliyor" → madde 4.
- "NtGlobalFlag için 8 byte yazılıyor" → madde 3.
- "STARTUPINFO.cb eksik" → madde 2.
- "WaitForDebugEvent/ContinueDebugEvent sonuçları kontrol edilmiyor" → maddeler 5-6.
- "Bilinmeyen istisnalar ayrıntılı kaydedilmiyor" → madde 7.
- "Meğer ilk sistem breakpoint'i doğrulanmamış" → madde 1 (haklısınız; kök neden buydu).

---

## 3. Orijinal ↔ Standalone davranış eşleme tablosu

| Orijinal (x64dbg SDK) | Standalone karşılığı | Eşdeğer mi? | Not |
|:--|:--|:-:|:--|
| `CB_SYSTEMBREAKPOINT` → `cleanSavedBreakpoints(); kvm_apply` | İlk `EXCEPTION_BREAKPOINT` olayında `koz.apply()` | **Evet** | v2'de gizleme de aynı anda (önce) uygulanır; PEB'e hiçbir yerde erken dokunulmaz |
| `DbgMemRead` | `Debuggee::read` → `ReadProcessMemory` | Evet | Tam-okuma (partial okuma reddedilir) |
| `Script::Register::Get/Set` | `GetThreadContext`/`SetThreadContext` (16-bayt hizalı `CONTEXT`) | Evet | DR yazıları `syncContextDrs` ile tazelenir |
| `bphws pc,x,1` | `Debuggee::hardwareAdd` (Dr0-3 + Dr7 L biti, RW=00, LEN=1 bayt) | Evet | v2: yalnız boş slotlar; hedefin DR'leri korunur |
| `bphwc` | `Debuggee::hardwareRemove` | Evet | v2: slot kaynağı tam geri yüklenir |
| `bpmrange pc,1000,x` | `guardAdd` (`VirtualProtectEx` + `PAGE_GUARD`) | Evet | İstisnada `guardRearm` ile yeniden kurulur |
| `bpmc` | `guardRemove`/`guardRefresh` | Evet | Bayat koruma `VirtualQueryEx` ile tazelenir |
| `DbgDisasmFastAt` | `src/lde.cpp` | Evet | Capstone ile bu pakette gerçek binary üzerinde de doğrulandı (bölüm 5) |
| `DbgValFromString("kernelbase.GetModuleHandleA")` | `remoteModuleExport` (hedefte PEB→LDR→export tablosu + forwarder) | Evet | `KERNELBASE.dll` büyük/küçük harf toleranslı aranır |
| `kvm_apply` / `kvm_hit` / `kvm_profile` komut durumu | `kozvm.cpp` `apply()`/`onHit()` | Evet | Durum makinesi satır-satır taşındı; `disarm`/`accelerate`/`hit` eşlemeleri korundu |
| x64dbg kullanıcı kesme noktası çakışması denetimi (`same()`, BPMAP) | Aracın kendi kayıt defteri + `hardwareActive` | Eşdeğer | Tek-debugger ortamında harici kesme noktası kaynağı yoktur; hedefin kendi DR'leri v2'de korunur |
| `CB_RESUMEDEBUG` (zamanlayıcı başlatma) | `ContinueDebugEvent` sonrası sayaç | Evet | |
| `CB_STOPPINGDEBUG/CB_DETACH → disarm(true)` | `onDebuggeeExit` + temizlik | Evet | |
| Firmware/modul imza taraması (`scan`) | Aynı bayt desenleriyle `scan()` | Evet | 3.9.4/3.10.1 imzaları birebir (prolog + 8 dizgi karşılaştırma dizisi) |
| Profil tümüyle reddedilir (imza yoksa) | Aynı davranış **+** `FirmwareRetry` (INI, varsayılan açık, logda işaretli) | Eşdeğer + açıkça işaretlenmiş genişletme | Orijinal davranış `FirmwareRetry=0` ile birebir elde edilir |
| Debugger'a bağlı kalır (ayrılma yok) | Varsayılan aynı; `DetachAfterBypass=1` isteğe bağlı | Eşdeğer + isteğe bağlı | |
| PEB'e hiç dokunmaz | `HideDebugger=1` (varsayılan; sistem bp'den sonra; 4 bayt NtGlobalFlag) | Genişletme (kullanıcı isteği) | INI'den kapatılabilir |
| Log (`_plugin_logprintf` + `ini.log`) | `logf`/`vlogf` → konsol + `KozVM-Standalone.log` | Eşdeğer + telemetri | v2: zaman damgalı, her olay |

CPUID emülasyon değerleri (leaf 1 bit 31; `Microsoft Hv`; CreatePartitions biti),
`accelerate` eşikleri (65536/8192), 4097 baytlık sayfa okuması, aday limitleri
(256/4096), `returnZero`, `sbiedll.dll` karşılaştırması, "kabul edilen CPUID yolu"
tamamlama koşulu — hepsi orijinalle birebir aynıdır.

---

## 4. Gerçek hedef (ImguimDemo.vmp.exe) analizi — bu ortamda yapıldı

Statik analiz (pefile + capstone):

- EP RVA `0x613a6c` → **`.PW{` VMP bölümü** içinde (orijinal EP `0x19f6` → `.text`):
  VMProtect girişi kendi stub'ıyla sarmış → KozVM'in **giriş-noktalı keşfi** doğru yol.
- **TLS callback yok** (TLS dizini var ama callback dizisi tümüyle NULL — korumalı ve
  orijinal dosyada aynı): denetçinin gündeme getirdiği TLS kaygısı bu hedef için
  geçerli değil; anti-VM kontrolleri giriş stub'ından çalışıyor (orijinalin test
  ettiği davranış).
- VMProtect **IAT'ı `.4^m` bölümüne taşımış** (0x600000-0x6005f0, 173 thunk, loader
  doldurur); `0x600600+` slotları stub'ın kendi çalışma anı çözümlemesi içindir.
- Çalıştırılabilir bölümlerde **311 adet `0F A2` (cpuid) bayt çifti** var → statik
  taramayla gerçek noktaların ayırt edilemeyeceğini, dinamik (Unicorn) keşfin
  zorunlu olduğunu doğruladı.
- "Sorry, this application cannot run..." dizgisi ve VMware/VirtualBox/QEMU dizgileri
  dosyada **düz metin değil** (VMP şifrelemesi); firmware imza prologu + 8 karşılaştırma
  dizisi de dinlenme halindeki dosyada **yok** → VMProtect bölümleri çalışma anında
  şifre çözüyor → **FirmwareRetry** gerekçesi.

İzole Unicorn çalıştırması (Linux, Unicorn 2.1.4 — dağıtılan unicorn.dll ile aynı sürüm):

- Gerçek EP stub'ı 88.062 blok (~2M komut) yürütüldü: **VMP 3.9.4 stub'ı Unicorn'da
  koşuyor** — keşif motorunun temel varsayımı bu hedef için doğru.
- Gözlemler: `TEB+0x60 → PEB+0x18 → InLoadOrderModuleList` yürüyüşü, girişlerin
  `+0x58 BaseDllName.Length / +0x60 Buffer` okuması, yığında `KERNEL32.dll` çözümleme
  dizisi, InLoadOrder listesinin `head->Blink` ile sonlandırılması — keşif motorunun
  modellediği PEB/TEB/LDR davranışının birebir teyidi.
- Bu yürüyüşte **syscall yürütülmedi** (stub'daki ham `syscall` komutu bu yolda alınmadı)
  → API-modellemeli yaklaşım (LocalAlloc/RtlAllocateHeap/NtOpenSection/... ) doğru tasarım.
- ~2M komutta bölüm şifre çözmesi **gözlenmedi**: stub başlangıçta toplu şifre çözmez →
  firmware kodu ancak kendi aşamasında görünür olur (FirmwareRetry tasarımının gerekçesi).

Not: sentetik Windows ortamımda (sahte TEB/PEB/LDR/ntdll) modül-adı karşılaştırması
tamamlanamadı (bu derlemenin harf/karma duyarlı çözümleyicisi sahte isimlerimi
reddediyor). Bu, **benim sahte ortamımın** sadakat sınırıdır; gerçek Windows çalışma
zamanında gerçek PEB/LDR/ntdll zaten vardır ve motor orijinal tasarımıyla ilerler.

## 5. LDE doğrulaması (gerçek binary üzerinde)

`src/lde.cpp`, capstone 5.0.7 ile `ImguimDemo.vmp.exe`'nin `.text`, `.qi:` ve `.PW{`
bölgelerinde ofset-ofset karşılaştırıldı:

| Bölge türü | Capstone ile çözülebilir ofset | Uzunluk uyumsuzluğu |
|:--|--:|--:|
| Gerçek kod (4KB blok entropisi < 6.0) | 1.955.949 | **0** |
| Şifreli veri (entropi ≥ 6.0) | 7.994.278 | 300 |

Şifreli bölgedeki 300 uyumsuzluğun tamamı bozuk/denerate dizilimlerdir (REX önekinin
66'dan önce gelmesi, x64'te geçersiz segment önekleri, EVEX çöpü) — `handler()` bu
durumda zaten reddeder ve bu bölgeler 3.9.4 profilinde kullanılmaz. Ayrıca önceki
sürümdeki doğrulamalar geçerlidir: ~40.000 opcode vakası + 300.000 fuzz = 0 uyumsuzluk.

## 6. Derleme

- Zig 0.17.1 ile `x86_64-windows-gnu` hedefinde çapraz derleme:
  `-std=c++17 -O2 -Wall -Wextra -static` → **0 uyarı**, geçerli x64 PE (Subsystem: CONSOLE).
- MSVC yapılandırması paketin içindedir (`CMakeLists.txt`, `DERLE-MSVC.bat`; `/W4 /EHsc /utf-8`).
  **Bu ortamda Windows/MSVC yoktur; MSVC derlemesi kullanıcı tarafında doğrulanmalıdır.**

## 7. Dürüst test durumu — ne doğrulandı, ne doğrulanmadı

**Bu ortamda (Linux) doğrulananlar:**

1. Kök nedenin kaynak kod düzeyinde kanıtı (bölüm 1) ve çıktıyla eksiksiz uyumu.
2. v2 kaynak kodundaki tüm düzeltmelerin derlemesi (0 uyarı) ve mantık gözden geçirmesi.
3. LDE'nin gerçek hedef kodu üzerinde capstone'a karşı %100 doğruluğu (bölüm 5).
4. Gerçek VMP stub'ının Unicorn'da yürüyebilmesi ve PEB/TEB/LDR çözümleme davranışı (bölüm 4).
5. Hedefin yerleşim analizi (EP stub, TLS yok, IAT taşıması, 311 cpuid adayı).

**Bu ortamda doğrulanamayanlar (gerçek Windows gerekir):**

1. Win32 debug döngüsünün gerçek Windows'ta uç-uca çalışması (sistem bp → profil →
   keşif → CPUID emülasyonu → uygulamanın açılması).
2. Unicorn keşfinin hedefteki gerçek noktaları bulması (motor orijinal birebir taşımadır;
   stub'ın Unicorn'da koştuğu kanıtlandı, ancak tüm çözümleme zinciri gerçek PEB'le ancak
   Windows'ta tamamlanır).
3. FirmwareRetry'ın hedefte imzayı bulup bulamayacağı (imza ancak çalışma anında görünür;
   log bunu kesin cevaplayacak).

**Bu yüzden v2, tam olay telemetrisiyle gelir:** her debug olayı, her istisna kodu/adresi,
`WaitForDebugEvent`/`ContinueDebugEvent` hataları ve tüm aşama geçişleri zaman damgalı
olarak `KozVM-Standalone.log`'a yazılır. Sorun kalırsa logun tamamı kesin teşhis verir.

## 8. Beklenen v2 çalışma çıktısı

Windows/VMware'de beklenti: logda sırasıyla

```
Hedef yuklendi: taban ..., giris ..., PEB ...
Sistem kesme noktasinda debugger gizlemesi uygulandi...
Sistem kesme noktasina ulasildi; profil kuruluyor.
394: korumali giris noktasinda salt-okunur CPUID kesfi bekleniyor...
394: izole goruntude CPUID noktalari kesfediliyor (30 saniye butce).
394: 3 CPUID noktasi ... ms'de kesfedildi...
CPUID leaf 00000001 islendi ...
CPUID leaf 40000000 islendi ...
CPUID leaf 40000003 islendi ...
(FirmwareRetry: imza bulundu ... ← imza açılırsa)
Kabul edilen CPUID yolu tamamlandi...
```

ve sayaçların 1/1/1 değerini aşmasıdır. CPUID aşaması geçtiği hâlde uygulama hâlâ VM
uyarısı verirse, bu **firmware taramasının** gerçek VMware SMBIOS dizgilerini
yakalaması demektir; logda "FirmwareRetry: imza bulundu/bulunamadı" satırı durumu
netleştirir (bulunamadıysa `FirmwareRetry` zaten varsayılan açık; bulunamadı + hâlâ
uyarı → logu gönderin).

## 9. Sonuç

- v1'in başarısızlığının tek **kritik** nedeni vardı ve kod + çıktı + binary analiziyle
  kanıtlandı: gizlemenin yanlış zamanda uygulanması. Düzeltildi.
- Denetçinin bulduğu tüm somut hatalar (si.cb, 8 baytlık NtGlobalFlag, DR ezme, hata
  denetimleri, telemetri) düzeltildi; bulamadığım hiçbir konu görmezden gelinmedi.
- Denetçinin eklenti-aşan özellikler ("god mode") talebi bilinçli olarak yerine
  getirilmedi: eklentide olmayan tek davranış değişikliği FirmwareRetry'dir ve o da
  INI anahtarıyla kapatılabilir, logda açıkça işaretlenir, README'de genişletme olarak
  tanımlanır.

---

# v7 ONARIM KAYDI — 0x4C SABİT ÇAĞIRICI (DISPATCHER) KANCASI · 2026-12-23

## Girdi: v6 saha koşusu (kullanıcı, VMware + Windows + VMP 3.9.4, KonsolHelloworld.vmp.exe)

v6 saha konsol çıktısının v6 lab koşusundan farkı yoktu: CPUID 1/1/1, giriş bekçisi
çalıştı, 2 raw 0x4C noktası kancalandı — ama finalde `SMBIOS/firmware temizliği 0 kez`
ve çıkış yine `0xDEADC0DE`. Kritik kanıt satırları:

- `v6: 0x4C cagri noktasi kancalandi: ...DB48923 (raw syscall; donus TF ile)` ve
  `...DB30737` — iki nokta kancalı.
- `SMBIOS/firmware temizliği (0x4C) : 0 kez` — **kancalanan gadget adreslerinden
  hiçbiri tetiklenmedi.**

## Kök neden (v6 saha kanıtıyla)

VMProtect 3.9.4, 0x4C (SystemFirmwareTableInformation) çağrılarında her çağrıda
**farklı bir `0F 05; C3` (syscall; ret) gadget'ı** seçiyor (v5 saha kanıtı: iki koşuda
aynı görüntü tabanında farklı gadget adresleri; probe vuruşunda `[RSP]` = gadget'tan
309 KB uzakta VMP kodunda dönüş adresi). Gadget **adresine** kancalamak piyangodur;
asıl büyük tamponlu yeniden-sorgu kancasız adresten geçer. Oysa aktarımı yapan
`call/jmp` komutu VMP kodunda **SABİTTİR** — kanca oraya konmalıdır.

## Yapılan değişiklikler (v7)

| # | Değişiklik | Dosya |
|---|---|---|
| 1 | `pattern.h` (yeni): `kvmBackwardCall` — [RSP] dönüş adresinden geriye call/jmp çözümleme (E8 hedef doğrulamalı, FF /2,//4 REX'li; legacy-prefix hayaletleri reddedilir) ve `kvmStaticDispatcher` — iki kademeli statik desen (SSN'li / SSN'siz) | `src/pattern.h` |
| 2 | Keşif aşama 2: sbiedll sonrası **tam koşu** (NULL dönüp devam); `recordDispatcher` her 0x4C raw syscall'da sabit çağırıcıyı kaydeder; aşama 2 sonlandırma sinirleri (başarı sonrası yeterli veri / zaman / sorgu limiti / ExitProcess) | `src/discovery.cpp` |
| 3 | Yeni API modelleri: HeapAlloc/HeapReAlloc (içerik korumalı)/HeapFree/GlobalAlloc/VirtualAlloc/VirtualProtect/NtAllocateVirtualMemory/GetTickCount(64)/QueryPerformanceCounter/GetCurrentProcess(Id/Thread)/RtlGetVersion/ExitProcess | `src/discovery.cpp` |
| 4 | NTSTATUS emüle düzeltmesi: raw syscall yolunda modelin döndürdüğü durum kodu artık RAX'a yazılır (v6'da atılıyordu) | `src/discovery.cpp` |
| 5 | Canlı: `fwDispatcher[4]` sabit çağırıcı kancaları; `armFwDispatchers` (öncelik), `scanDispatcherSites` (çözülmüş bellekte desen taraması), `interceptAtDispatcher` — çağrı TAMAMEN emüle: gerçek sorgu aracın kendi sürecinde, temiz veri hedefe, NTSTATUS/*RL/RIP kurulur | `src/kozvm.cpp` |
| 6 | SSN doğrulaması (yalnız RawSyscall türünde): yanlış gadget tetiklemesi önlenir | `src/kozvm.cpp` |
| 7 | sbiedll vuruşu artık **tam disarm yapmaz** (0x4C kancaları kalır; kritik yeniden-sorgu sbiedll'den SONRA gelir) | `src/kozvm.cpp` |
| 8 | İlk canlı gadget vuruşunda kendini-iyileştirme: kontrol kodu çözülmüşken dispatcher desen taraması bir kez daha koşar | `src/kozvm.cpp` |
| 9 | INI: `Dispatcher=1`, `Stage2Full=1` (kapatılabilir); istatistiğe `0x4C sabit cagirici yakalamasi` satırı; banner v7 | `src/config.*`, `src/main.cpp` |
| 10 | Yeni testler: `tests/test_dispatcher_pattern.cpp` (19 kontrol, Linux g++) ve `tests/test_rawtarget3.cpp` (piyango hedefi: 8 ayrı gadget, sabit çağırıcı, çağrı başına farklı gadget) | `tests/` |

## v7 LAB DOĞRULAMASI (Wine 10.0; tüm konsol dökümleri teslimatta)

| Koşu | Sonuç |
|---|---|
| `test_raw3.exe` (piyango hedefi) | 4 çağrının **4'ü de** `SABIT CAGIRICIDA yakalandi` (NTSTATUS=0, RL=319); temizlik **4 kez**; hedef `VMware SILINDI` + **çıkış 0** |
| `test_raw2.exe` (v6 inline-syscall hedefi) | `0x4C raw syscall donusu TF adimiyla yakalandi` — v6 gadget/TF yolu aynen çalışıyor |
| `ImguimDemo.vmp2.exe` (gerçek VMP 3.9.4) | çıkış **1** (0xDEADC0DE yok); CPUID 1/1/1; temizlik **2 kez** (4 + 303 bayt — v6 lab ile birebir) |
| `ImguimDemo.vmp.exe` (11 MB) | çıkış **1**; 3 CPUID noktası; temizlik 2 kez — **regresyon yok** |
| Derleme | Zig 0.17.1 `-target x86_64-windows-gnu -Wall -Wextra` → **0 uyarı**; `tests/test_dispatcher_pattern.sh` → **19/19 GEÇTİ** |

## Saha kabul ölçütleri (kullanıcı: VMware + Windows + VMP 3.9.4)

Logda şu satırlar aranır:
1. `Kesif asama 2: 0x4C cagrisinin SABIT cagiricisi kaydedildi: <adres> (call, ...)`
2. `v7: 0x4C SABIT CAGIRICI (dispatcher) kancalandi: <adres>`
3. Her 0x4C çağrısında: `v7: 0x4C cagrisi SABIT CAGIRICIDA yakalandi ve temizlendi: ... NTSTATUS=00000000`
4. Final: `SMBIOS/firmware temizligi (0x4C) : >= 1` VE `0x4C sabit cagirici yakalamasi : >= 1`
5. `Hedef surec sonlandi (cikis kodu ...)` — **0xDEADC0DE DEĞİL**

Not: gerçek VMware'de temizlikte `N VM izi silindi` (N ≥ 1) beklenir (lab'daki Wine
0x4C verisi zaten izsüz olduğundan 0 görünür — normaldir).
