// KozVM Standalone - cekirdek durum makinasi
// Orijinal src/plugin.cpp (Ivan Kozlovsky, GPLv2) mantiginin Win32 debug API tasi.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "kozvm.h"
#include "discovery.h"
#include "remote.h"
#include "util.h"
#include "lde.h"
#include "pattern.h"   // v7: kvmStaticDispatcher (desen taramasi)
#include <windows.h>
#include <intrin.h>
#include <algorithm>
#include <cstring>

// Kesif motoru geri cagrilari (tanimlar asagida)
bool kvmHandlerCheck(uint64_t pc, const void* user);
uint64_t kvmResolveApi(const char* api, const void* user);
uint64_t kvmModuleBase(const char* name, uint64_t* size, const void* user);

// v4: bayt tamponunda VMP firmware tarayici imzasini ara (hem canli bellek hem
// Unicorn'in cozulmus RAM anlik goruntusu icin tek dogrulama).
// Prolog (394: 48 89 5C 24 08 45 33 C0 48 85 D2 / 3101: 48 89 5C 24 08 45 2B C0 F9 48 85 D2)
// VE 8 VM dizgisinin karsilastirma dizisi birlikte aranir.
namespace {
bool kozFirmwareSignatureBytes(const unsigned char* b, unsigned len, int profile) {
    static const unsigned char head[] = {0x48, 0x89, 0x5c, 0x24, 0x08, 0x45, 0x33, 0xc0,
                                         0x48, 0x85, 0xd2};
    static const unsigned char head3101[] = {0x48, 0x89, 0x5c, 0x24, 0x08, 0x45, 0x2b, 0xc0,
                                             0xf9, 0x48, 0x85, 0xd2};
    const unsigned char* want = profile == 3101 ? head3101 : head;
    const unsigned wantLen = profile == 3101 ? sizeof(head3101) : sizeof(head);
    if (len < wantLen) return false;
    if (memcmp(b, want, wantLen)) return false;
    // Yalniz prolog degil, sekiz harfi karsilastirma dizisini de dogrula.
    for (const char* marker : {"QEMU", "Oracle", "innotek", "VirtualBox", "Virtual Platform",
                               "VMware", "Parallels", "777777"}) {
        size_t from = 0;
        for (size_t i = 0; marker[i]; ++i) {
            unsigned char first[] = {0x41, 0x80, 0x39, static_cast<unsigned char>(marker[i])};
            unsigned char rest[] = {0x41, 0x80, 0x7c, 0x08, static_cast<unsigned char>(i),
                                   static_cast<unsigned char>(marker[i])};
            const unsigned char* pattern = i ? rest : first;
            const size_t plen = i ? sizeof(rest) : sizeof(first);
            if (from + plen > len) return false;
            const unsigned char* match = std::search(b + from, b + len, pattern, pattern + plen);
            if (match == b + len) return false;
            from = static_cast<size_t>(match - b) + plen;
        }
    }
    return true;
}

// v5: bayt tamponundaki VM izlerini (ASCII + UTF-16LE, buyuk/kucuk harf duyarsiz)
// ayni uzunlukta notr ASCII dolguyla ustune yazar; silinen iz sayisini dondurur.
// Ilk 8 dizgi VMP'in firmware tarayicisinin aradiklaridir (orijinal KozVM 394
// imzasi). v5 ekleri: Hyper-V/Virtual PC ("Microsoft Corporation",
// "Virtual Machine"), KVM, Xen, Bochs, BHYVE. Not: "Microsoft Corporation"
// fiziksel Surface cihazlarinda da gorulebilir; arac yalnizca kendi
// arastirma ortaminizda kullanilmak uzere tasarlanmistir.
unsigned kozSanitizeBytes(unsigned char* buf, size_t len) {
    static const char* markers[] = {
        "QEMU", "Oracle", "innotek", "VirtualBox", "Virtual Platform", "VMware",
        "Parallels", "777777",
        // v5 eklemeleri (Hyper-V / Virtual PC / KVM / Xen / Bochs):
        "Microsoft Corporation", "Virtual Machine", "Hyper-V", "Xen", "KVM",
        "Bochs", "TCG", "VBox", "BHYVE"
    };
    static const char filler[] = "Generic";   // donusumlu notr ASCII dolgusu
    unsigned cleaned = 0;
    auto lowerByte = [](unsigned char c) {
        return static_cast<unsigned char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    };
    for (const char* m : markers) {
        const size_t mlen = strlen(m);
        if (!mlen) continue;
        // ASCII karsilastirma
        for (size_t i = 0; i + mlen <= len; ++i) {
            if (lowerByte(buf[i]) != lowerByte(static_cast<unsigned char>(m[0]))) continue;
            bool hit = true;
            for (size_t k = 1; k < mlen; ++k)
                if (lowerByte(buf[i + k]) != lowerByte(static_cast<unsigned char>(m[k]))) {
                    hit = false;
                    break;
                }
            if (!hit) continue;
            for (size_t k = 0; k < mlen; ++k) buf[i + k] = static_cast<unsigned char>(filler[k % 7]);
            ++cleaned;
            i += mlen - 1;
        }
        // UTF-16LE karsilastirma (karakter basina 2 bayt)
        for (size_t i = 0; i + mlen * 2 <= len; ++i) {
            if (lowerByte(buf[i]) != lowerByte(static_cast<unsigned char>(m[0])) || buf[i + 1] != 0)
                continue;
            bool hit = true;
            for (size_t k = 1; k < mlen; ++k)
                if (lowerByte(buf[i + k * 2]) != lowerByte(static_cast<unsigned char>(m[k])) ||
                    buf[i + k * 2 + 1] != 0) {
                    hit = false;
                    break;
                }
            if (!hit) continue;
            for (size_t k = 0; k < mlen * 2; ++k) buf[i + k] = 0;
            ++cleaned;
            i += mlen * 2 - 1;
        }
    }
    return cleaned;
}
} // namespace

// v4: DiscoveryInput.firmwareCheck geri cagrisi (Unicorn RAM taramasi icin).
bool kvmFirmwareCheck(const unsigned char* bytes, unsigned len, int profileId, const void* user) {
    (void)user;
    return kozFirmwareSignatureBytes(bytes, len, profileId);
}

const char* KozVM::profileLabel(int id) {
    switch (id) {
        case 331: return "VMProtect 3.3.1 - x64";
        case 340: return "VMProtect 3.4.0 - x64";
        case 350: return "VMProtect 3.5.0 - x64";
        case 360: return "VMProtect 3.6.0 - x64";
        case 380: return "VMProtect 3.8.0 - x64";
        case 394: return "VMProtect 3.9.4 - x64";
        case 3101: return "VMProtect 3.10.1 - x64";
    }
    return "bilinmeyen";
}

bool KozVM::fastDiscovery() const {
    const int id = cfg.profile;
    return id == 331 || id == 340 || id == 350 || id == 360 || id == 380 || id == 394 || id == 3101;
}

// v3: Unicorn izole kesfini verilen baglamla kostur. Basari: out bos degil.
// v4: 394/3101 icin kesif asama 2 (0x4C firmware + sbiedll yolu) ayni turda
// kosturulur; ciktilar disFw* alanlarina alinir (canli kancalar icin).
bool KozVM::runDiscovery(AlignedContext& ctx, std::vector<uint64_t>& out) {
    DiscoveryEngine explorer;
    const uint64_t start = GetTickCount64();
    DiscoveryInput in;
    in.dbg = &dbg;
    in.profileId = cfg.profile;
    in.live = &ctx;
    in.teb = dbg.tebAddress(dbg.mainTid);
    in.timeoutMs = cfg.discoveryTimeoutMs > 0
                       ? static_cast<uint64_t>(cfg.discoveryTimeoutMs) : 0ull;
    in.handlerCheck = kvmHandlerCheck;
    in.resolveApi = kvmResolveApi;
    in.moduleBase = kvmModuleBase;
    in.firmwareCheck = kvmFirmwareCheck;   // v4: cozulmus RAM tarama dogrulayicisi
    in.fullRun = cfg.stage2FullRun;         // v7: asama 2 sbiedll sonrasina kadar kosulsun
    in.user = this;
    disFwSite = 0;
    disFwSite2 = 0;
    disFwKind = 0;
    disFwScanner = 0;
    disSbiedll = false;
    disFwDispatcherCount = 0;   // v7
    for (unsigned i = 0; i < 4; ++i) {
        disFwDispatcher[i] = 0;
        disFwDispatcherLen[i] = 0;
        disFwDispatcherIsJmp[i] = 0;
    }
    if (!explorer.run(out, in)) {
        lastDiscoveryError = explorer.error;
        logf("%d hizli kesif basarisiz: %s (%llu ms).", cfg.profile, explorer.error.c_str(),
             static_cast<unsigned long long>(GetTickCount64() - start));
        return false;
    }
    lastDiscoveryError.clear();
    // v4: asama 2 ciktilarini al (varsa). Oncelik: goruntu ici raw syscall >
    // GetSystemFirmwareTable girisi > NtQuerySystemInformation girisi.
    // v6: goruntu ici raw syscall NOKTALARININ TAMAMI alinir (4'e kadar) — sahadaki
    // v5 kosusunda 2 nokta kancalanmis, basarili yeniden-sorgular 3. noktadan
    // gecmisti (v4 kesfi ayni binary'de 7FF7CF010665'i ayri gormustu).
    if (!explorer.fwSyscallSites.empty()) {
        disFwSite = explorer.fwSyscallSites[0];
        disFwKind = 3;
        if (explorer.fwSyscallSites.size() > 1)
            disFwSite2 = explorer.fwSyscallSites[1];
        if (explorer.fwSyscallSites.size() > 2)
            disFwSite3 = explorer.fwSyscallSites[2];
        if (explorer.fwSyscallSites.size() > 3)
            disFwSite4 = explorer.fwSyscallSites[3];
    } else if (explorer.fwApiSite) {
        disFwSite = explorer.fwApiSite;
        disFwKind = explorer.fwApiKind;
    }
    fwQsiSsn = explorer.qsiSsn();   // v6: SSN desen taramasi icin
    disFwScanner = explorer.fwScanner;
    disSbiedll = explorer.sbiedllSeen;
    // v7: kesif asama 2'nin buldugu sabit cagiricilari (dispatcher) al.
    // Bunlar gadget seciminden BAGIMSIZ deterministik yakalama noktalaridir.
    for (const auto& d : explorer.fwDispatchers) {
        if (disFwDispatcherCount >= 4 || !d.addr || !d.len || d.len > 15) continue;
        bool dup = false;
        for (unsigned i = 0; i < disFwDispatcherCount; ++i)
            if (disFwDispatcher[i] == d.addr) dup = true;
        if (dup) continue;
        disFwDispatcher[disFwDispatcherCount] = d.addr;
        disFwDispatcherLen[disFwDispatcherCount] = static_cast<uint8_t>(d.len);
        disFwDispatcherIsJmp[disFwDispatcherCount] = d.isJmp ? 1 : 0;
        ++disFwDispatcherCount;
    }
    if (!explorer.fwNote.empty())
        logf("Kesif asama 2 notu: %s.", explorer.fwNote.c_str());
    if (disFwDispatcherCount)
        logf("v7: kesif asama 2 %u sabit cagirici buldu (birincisi %s; gadget "
             "seciminden bagimsiz yakalanacak).", disFwDispatcherCount,
             hex64(disFwDispatcher[0]).c_str());
    if (explorer.fwSuccessSeen)
        logf("v7: kesif asama 2 basarili (STATUS_SUCCESS) 0x4C sorgusunu da gordu.");
    logf("%d hizli kesif tamamlandi: %u CPUID noktasi, %llu ms.", cfg.profile,
         static_cast<unsigned>(out.size()),
         static_cast<unsigned long long>(GetTickCount64() - start));
    return !out.empty();
}

// v3: kesif sonucunu gercek donanim kesme noktalarina cevir + durum kur.
bool KozVM::armDiscovered(const std::vector<uint64_t>& predicted) {
    // Kesif CPUID'de duruyor; sonraki firmware/modul asamasini da cozumle.
    if (scansFirmware()) {
        std::vector<uint64_t> checked;
        scan(checked);   // yan etki: firmwareScanner + moduleQuery cozumler
        // v4: Unicorn asama 2'de cozulmus RAM icinde tarayici imzasi bulunduysa
        // canli bellekte henuz cozulmemis olsa bile adres dogrudur (yerinde cozulme,
        // ayni RW->RWX->RW dongusu canli surecte tekrarlanir).
        if (!firmwareScanner && disFwScanner) {
            firmwareScanner = disFwScanner;
            logf("FirmwareRetry: tarayici imzasi kesfin COZULMUS RAM anlik goruntusunde "
                 "bulundu (%s); CPUID asamalarinda tekrar arama gerekmeyecek.",
                 hex64(firmwareScanner).c_str());
        }
        // v4: 0x4C temizleme kancasi icin kesif asama 2 cagri noktasi.
        if (sanitizeOption() && disFwSite) {
            fwSite = disFwSite;
            fwSiteKind = disFwKind == 1 ? FwSiteKind::ApiFirmwareTable
                       : disFwKind == 2 ? FwSiteKind::ApiNtQsi : FwSiteKind::RawSyscall;
            logf("SMBIOS temizleme kancagi icin 0x4C cagri noktasi kesifte bulundu: %s (tur %d).",
                 hex64(fwSite).c_str(), disFwKind);
            if (disFwSite2 && disFwSite2 != fwSite) {
                fwSite2 = disFwSite2;   // v5: ikinci nokta armExtra'da kancalanir
                logf("v5: ikinci 0x4C cagri noktasi kesifte bulundu: %s; ikisi birden "
                     "kancalanacak.", hex64(fwSite2).c_str());
            }
            // v6: ucuncu/dorduncu noktalar da (kesif gorduyse) kaydedilir — sahadaki
            // basarili yeniden-sorgularin gectigi nokta v5'te kancasiz kalmisti.
            if (disFwSite3 && disFwSite3 != fwSite && disFwSite3 != fwSite2) {
                fwSite3 = disFwSite3;
                logf("v6: ucuncu 0x4C cagri noktasi kesifte bulundu: %s.",
                     hex64(fwSite3).c_str());
            }
            if (disFwSite4 && disFwSite4 != fwSite && disFwSite4 != fwSite2 &&
                disFwSite4 != fwSite3) {
                fwSite4 = disFwSite4;
                logf("v6: dorduncu 0x4C cagri noktasi kesifte bulundu: %s.",
                     hex64(fwSite4).c_str());
            }
            if (fwSiteCount() > 1)
                logf("v6: toplam %u raw 0x4C cagri noktasi izlenecek.", fwSiteCount());
        }
        // v7: sabit cagiricilar (dispatcher) canli kayitlara alinir; armExtra
        // bunlari ONCE kancalar (gadget seciminden bagimsiz deterministik yol).
        if (sanitizeOption() && cfg.dispatcherHook && disFwDispatcherCount) {
            for (unsigned i = 0; i < disFwDispatcherCount && i < 4; ++i) {
                if (!fwDispatcher[i]) {
                    fwDispatcher[i] = disFwDispatcher[i];
                    fwDispatcherLen[i] = disFwDispatcherLen[i];
                    fwDispatcherIsJmp[i] = disFwDispatcherIsJmp[i];
                }
            }
            logf("v7: %u sabit cagirici (dispatcher) kurulum sirasinda kancalanacak.",
                 fwDispatcherCount());
        }
        if (moduleOption() && !moduleQuery) {
            logf("Firmware/modul kesfi basarisiz (modul API'si cozumlenemedi); "
                 "hizli profil kurulmadi. INI'de Sandboxie=0 denenebilir.");
            return false;
        }
        if (firmwareOption() && !firmwareScanner) {
            if (sanitizeActive()) {
                // 0x4C temizleme kancasi devrede: tarayici imzasi bulunamasa bile
                // firmware kontrolu veri seviyesinde etkisizlestirilecek.
                if (cfg.firmwareRetry) {
                    firmwarePending = true;
                    logf("Tarayici imzasi giriste yok; 0x4C temizleme kancasi devrede, "
                         "imza yine de CPUID asamalarinda aranacak.");
                } else {
                    logf("UYARI: tarayici imzasi bulunamadi; 0x4C temizleme kancasi "
                         "firmware kontrolunu kapsayacak.");
                }
            } else if (cfg.firmwareRetry && (!moduleOption() || moduleQuery)) {
                // Bolumler calisma aninda cozuluyor: imza giriste bellekte olmayabilir.
                // Standalone genisletmesi: CPUID asamalarinda tekrar aranacak.
                firmwarePending = true;
                logf("FirmwareRetry: tarayici imzasi giriste bellekte degil; CPUID "
                     "asamalarinda tekrar aranacak (Standalone genisletmesi).");
            } else {
                logf("Firmware/modul kesfi basarisiz; hizli profil kurulmadi. "
                     "INI'de Firmware=0 denenebilir.");
                return false;
            }
        }
    }
    for (uint64_t pc : predicted)
        if (!addHardware(pc)) {
            logf("Bulunan CPUID noktalari icin yeterli donanim slotu yok; kurulum geri alindi.");
            disarm();
            return false;
        }
    sites = predicted;
    leaf1Hits = vendorHits = privilegeHits = 0;
    armed = true;
    interceptionStarted = 0;
    logf("%d: %u CPUID noktasi salt-okunur kesifle bulundu; yalnizca donanim kesme "
         "noktasi, kod degismedi.", cfg.profile, static_cast<unsigned>(sites.size()));
    return true;
}

// v4: 0x4C temizleme kancasi gercekten devrede mi (fwSite kurulu sayilir mi)?
// v7: dispatcher kancalari da kancasi sayilir.
bool KozVM::sanitizeActive() const {
    return sanitizeOption() && (fwSite != 0 || fwDispatcher[0] != 0);
}

bool KozVM::scansFirmware() const {
    return cfg.profile == 394 || cfg.profile == 3101;
}

bool KozVM::disarm() {
    bool ok = true;
    for (const auto& o : owned) {
        if (o.kind == BpKind::Hardware) {
            if (!dbg.hardwareRemove(o.pc)) ok = false;
        } else {
            if (!dbg.guardRemove(o.pc)) ok = false;
        }
    }
    owned.clear();
    // v4: asma durumdaki 0x4C donus kancasini da temizle.
    if (fwSanitizePending && fwReturnAddr) {
        if (!dbg.hardwareRemove(fwReturnAddr)) ok = false;
    }
    fwSanitizePending = false;
    fwReturnAddr = 0;
    fwInfoAddr = 0;
    fwInfoLen = 0;
    fwSysLen = 0;      // v5
    fwRetLenPtr = 0;   // v5
    if (ok) {
        armed = false;
        discoveryEntry = 0;
        sites.clear();
        hot.clear();
    }
    return ok;
}

bool KozVM::addHardware(uint64_t pc) {
    if (!dbg.hardwareAdd(pc)) return false;
    owned.push_back({pc, BpKind::Hardware});
    return true;
}

bool KozVM::addGuard(uint64_t page) {
    page &= ~uint64_t(4095);
    if (!dbg.guardAdd(page)) return false;
    owned.push_back({page, BpKind::Memory});
    return true;
}

// Sinirli yerel CPUID isleyicisini izle, dogrudan jmp parcalanmasi dahil.
// Yigin ayarlamasini ve tek bir tabana yazilan dort cikti saklamasini iste.
bool KozVM::handler(uint64_t pc) const {
    unsigned char op[2] = {};
    if (!dbg.read(pc, op, 2) || op[0] != 0x0f || op[1] != 0xa2) return false;
    const uint64_t image = dbg.imageBase, imageSize = dbg.imageSize;
    uint64_t cursor = pc + 2;
    unsigned base = 16, found = 0, jumps = 0;
    std::vector<uint64_t> visited;
    for (unsigned n = 0; n < 64; ++n) {
        if (cursor < image || cursor - image >= imageSize ||
            std::find(visited.begin(), visited.end(), cursor) != visited.end())
            return false;
        visited.push_back(cursor);
        unsigned char bytes[16] = {};
        if (!dbg.read(cursor, bytes, sizeof(bytes))) return false;
        const LdeInstruction d = lde64_decode(bytes, sizeof(bytes));
        if (d.len == 0 || d.len > 15 || d.isRet) return false;
        if (d.isBranch) {
            if (++jumps > 4) return false;
            if (bytes[0] == 0xe9) {
                int32_t rel;
                memcpy(&rel, bytes + 1, 4);
                cursor = cursor + 5 + static_cast<uint64_t>(static_cast<int64_t>(rel));
                continue;
            }
            if (bytes[0] == 0xeb) {
                cursor = cursor + 2 + static_cast<uint64_t>(static_cast<int8_t>(bytes[1]));
                continue;
            }
            return false;
        }
        if ((bytes[0] == 0x48 || bytes[0] == 0x49) && bytes[1] == 0x81 && (bytes[2] & 0xf8) == 0xe8 &&
            bytes[3] == 12 && !bytes[4] && !bytes[5] && !bytes[6]) {
            if (base != 16) return false;
            base = (bytes[2] & 7u) + ((bytes[0] & 1u) ? 8u : 0u);
        }
        size_t pos = 0;
        unsigned rex = 0;
        if ((bytes[pos] & 0xf0) == 0x40) rex = bytes[pos++];
        if (base != 16 && bytes[pos] == 0x89 && !(rex & 12u)) {
            unsigned m = bytes[pos + 1], mode = m >> 6, reg = (m >> 3) & 7u, low = m & 7u;
            size_t offset = pos + 2;
            bool simple = mode != 3;
            if (low == 4) {
                unsigned sib = bytes[offset++];
                simple = simple && ((sib >> 3) & 7u) == 4 && !(rex & 2u);
                low = sib & 7u;
            }
            unsigned rm = low + ((rex & 1u) ? 8u : 0u);
            if (mode == 0 && low == 5) simple = false;
            if (simple && rm == base && reg < 4) {
                int32_t disp = 0;
                if (mode == 1) disp = static_cast<int8_t>(bytes[offset]);
                else if (mode == 2) memcpy(&disp, bytes + offset, 4);
                const int want = reg == 0 ? 12 : reg == 3 ? 8 : reg == 1 ? 4 : 0;
                if (disp == want) found |= 1u << reg;
            }
        }
        if (found == 15) return true;
        cursor += static_cast<uint64_t>(d.len);
    }
    return false;
}

bool KozVM::firmwareSignature(uint64_t pc) const {
    unsigned char b[1400] = {};
    if (!dbg.read(pc, b, sizeof(b))) return false;
    return kozFirmwareSignatureBytes(b, sizeof(b), cfg.profile);
}

bool KozVM::scan(std::vector<uint64_t>& result) {
    firmwareScanner = 0;
    moduleQuery = 0;
    const uint64_t base = dbg.imageBase, size = dbg.imageSize;
    IMAGE_DOS_HEADER dos{};
    if (!base || !dbg.read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < 0)
        return false;
    IMAGE_NT_HEADERS64 nt{};
    if (static_cast<uint64_t>(dos.e_lfanew) > size ||
        !dbg.read(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.NumberOfSections > 96)
        return false;
    const uint64_t sh = base + dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                        nt.FileHeader.SizeOfOptionalHeader;
    for (unsigned n = 0; n < nt.FileHeader.NumberOfSections; ++n) {
        IMAGE_SECTION_HEADER sec{};
        if (!dbg.read(sh + n * sizeof(sec), &sec, sizeof(sec))) return false;
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const uint64_t begin = sec.VirtualAddress, length = sec.Misc.VirtualSize;
        if (begin > size || length > size - begin) return false;
        for (uint64_t off = 0; off < length; off += 4096) {
            unsigned char buf[4097] = {};
            const uint64_t len = std::min<uint64_t>(sizeof(buf), length - off);
            if (!dbg.read(base + begin + off, buf, static_cast<size_t>(len))) {
                logf("Calistirilabilir bir sayfa okunamadi; eksik kurulum reddediliyor.");
                return false;
            }
            if (scansFirmware() && firmwareOption())
                for (uint64_t j = 0; j + 1 < len && j < 4096; ++j)
                    if (buf[j] == 0x48 && buf[j + 1] == 0x89 &&
                        firmwareSignature(base + begin + off + j)) {
                        if (firmwareScanner) {
                            logf("Birden fazla firmware tarayicisi; belirsiz kurulum reddediliyor.");
                            return false;
                        }
                        firmwareScanner = base + begin + off + j;
                    }
            for (uint64_t j = 0; j + 1 < len && j < 4096; ++j)
                if (buf[j] == 0x0f && buf[j + 1] == 0xa2 &&
                    (cfg.profile >= 380 || handler(base + begin + off + j))) {
                    result.push_back(base + begin + off + j);
                    const unsigned limit = cfg.profile >= 380 ? 4096u : 256u;
                    if (result.size() > limit) {
                        logf("Cok fazla aday; bu duzen reddediliyor.");
                        return false;
                    }
                }
        }
    }
    if (scansFirmware()) {
        if (moduleOption())
            moduleQuery = remoteModuleExport(dbg, L"kernelbase.dll", "GetModuleHandleA");
        if (moduleOption() && !moduleQuery) {
            logf("Modul API'si (kernelbase.GetModuleHandleA) cozumlenemedi.");
            return false;
        }
        if (firmwareOption() && !firmwareScanner) {
            // Bu noktada modul sorgusu cozuldu; tek eksik firmware imzasi.
            return false;
        }
    }
    return !cpuidOption() || !result.empty();
}

bool KozVM::armExtra() {
    if (!scansFirmware()) return true;
    // v7 kurulum onceligi — (1) SABIT CAGIRICI (dispatcher) kancalari: 0x4C
    // cagrisini gadget seciminden bagimsiz deterministik yakalar; (2) v6 gadget
    // noktalari (yedek kapsama; slot kalirsa), (3) sbiedll modul sorgusu,
    // (4) firmware tarayici imzasi (returnZero; 0x4C kancasi varsa yedek).
    // Bu an (CPUID yolu sonrasi yeniden kurulum) VMP kodu yerinde COZULMUS
    // durumdadir — dispatcher desen taramasi emulasyonun kacirdigi
    // cagiricilari da toplar.
    bool sanitizeArmed = armFwDispatchers();   // v7: once KESIFTEN gelen dispatcher'lar
    if (cfg.dispatcherHook && fwDispatcherCount() < 4)
        scanDispatcherSites();   // v7: statik desen taramasi kalan slotlari doldurur
    sanitizeArmed = armFwSites() || sanitizeArmed;   // v6 gadget/API noktalari (yedek kapsama)
    if (sanitizeActive() && fwSiteKind == FwSiteKind::RawSyscall)
        scanSyscallSites();   // v6: kalan slotlarla gadget yedegi
    if (moduleOption() && moduleQuery && !dbg.hardwareActive(moduleQuery)) {
        // v5: sbiedll kancasi donus rezervini yememeli — Sandboxie altinda degilsek
        // gercek GetModuleHandleA("sbiedll.dll") zaten NULL doner; kanca zorunlu degil.
        if (dbg.hardwareFreeSlots() >= 2 && addHardware(moduleQuery)) {
            // kuruldu (log armDiscovered akisinda yazilir)
        } else {
            logf("UYARI: sbiedll modul kancasi icin slot yok (donus rezervi); Sandboxie "
                 "ortami disinda kritik degil.");
        }
    }
    if (firmwareOption() && firmwareScanner && !dbg.hardwareActive(firmwareScanner)) {
        bool scannerArmed = dbg.hardwareFreeSlots() >= 2 && addHardware(firmwareScanner);
        if (!scannerArmed) {
            if (sanitizeArmed) {
                logf("UYARI: firmware imza kancasi kurulamadi (slot yok); 0x4C temizleme "
                     "kancasi firmware kontrolunu kapsayacak.");
            } else {
                logf("Firmware kesme noktasi kurulamadi; geri aliniyor.");
                disarm();
                return false;
            }
        }
    }
    if (firmwareOption() && !firmwareScanner)
        logf("UYARI: firmware tarayicisi hic bulunamadi; firmware kontrolu %s.",
             sanitizeArmed ? "0x4C temizleme kancasiyla kapsanacak" : "kanca ALINMADI");
    logf("Firmware ve modul izlemesi kuruldu.");
    return true;
}

// v6: kayitli 0x4C cagri noktasi sayisi (0 olanlar haric).
unsigned KozVM::fwSiteCount() const {
    unsigned n = 0;
    if (fwSite) ++n;
    if (fwSite2) ++n;
    if (fwSite3) ++n;
    if (fwSite4) ++n;
    return n;
}

// v7: kayitli sabit cagirici (dispatcher) sayisi.
unsigned KozVM::fwDispatcherCount() const {
    unsigned n = 0;
    for (unsigned i = 0; i < 4; ++i)
        if (fwDispatcher[i]) ++n;
    return n;
}

// v7: pc kayitli dispatcher'lardan hangisi? (-1 = degil)
int KozVM::dispatcherIndex(uint64_t pc) const {
    if (!pc) return -1;
    for (unsigned i = 0; i < 4; ++i)
        if (fwDispatcher[i] == pc) return static_cast<int>(i);
    return -1;
}

bool KozVM::knownDispatcher(uint64_t pc) const {
    return dispatcherIndex(pc) >= 0;
}

// v6: pc kayitli 0x4C cagri noktalarindan biri mi?
bool KozVM::siteIsFw(uint64_t pc) const {
    return pc && (pc == fwSite || pc == fwSite2 || pc == fwSite3 || pc == fwSite4);
}

// v6: tum kayitli 0x4C cagri noktalarini donanim kancasina bagla (4'e kadar).
// RawSyscall turunde donus TF ile yakalandigindan her nokta yalniz 1 slot ister;
// API turlerinde cagri anindaki donus kancasi icin 1 slot rezerv birakilir.
bool KozVM::armFwSites() {
    if (!sanitizeActive() || !fwSite) return sanitizeActive();
    const bool raw = fwSiteKind == FwSiteKind::RawSyscall;
    uint64_t list[4] = {fwSite, fwSite2, fwSite3, fwSite4};
    bool any = false, all = true;
    for (uint64_t site : list) {
        if (!site || dbg.hardwareActive(site)) {
            if (site && dbg.hardwareActive(site)) any = true;
            continue;
        }
        const unsigned need = raw ? 1 : 2;   // API turunde donus slotu rezervi
        if (dbg.hardwareFreeSlots() >= need && addHardware(site)) {
            any = true;
            logf("v6: 0x4C cagri noktasi kancalandi: %s (%s).", hex64(site).c_str(),
                 raw ? "raw syscall; donus TF ile" : "API girisi; donus HWBP ile");
        } else {
            all = false;
            logf("UYARI: 0x4C noktasi (%s) kancalanamadi (bos slot yok); bu noktadan "
                 "gelen sorgular temizlenmeyecek.", hex64(site).c_str());
        }
    }
    if (any && !all)
        logf("UYARI: 0x4C noktalarinin bir kismi kancalanamadi (DR slot limiti).");
    return any;
}

// v7: kayitli SABIT CAGIRICILARI (dispatcher) donanim kancasina bagla.
// Dispatcher cagri komutunun KENDISINDE yakalar: donus kancasi da TF donus
// kancasi da GEREKMEZ — cagri tamamen emule edilir. Her dispatcher 1 slot ister.
bool KozVM::armFwDispatchers() {
    if (!sanitizeOption() || !cfg.dispatcherHook) return false;
    bool any = false;
    for (unsigned i = 0; i < 4 && fwDispatcher[i]; ++i) {
        if (dbg.hardwareActive(fwDispatcher[i])) {
            any = true;
            continue;
        }
        if (dbg.hardwareFreeSlots() >= 1 && addHardware(fwDispatcher[i])) {
            any = true;
            logf("v7: 0x4C SABIT CAGIRICI (dispatcher) kancalandi: %s (%s, %u bayt; "
                 "cagri emule edilecek — gadget secimi onemsiz).",
                 hex64(fwDispatcher[i]).c_str(),
                 fwDispatcherIsJmp[i] ? "jmp" : "call",
                 static_cast<unsigned>(fwDispatcherLen[i]));
        } else {
            logf("UYARI: dispatcher %s kancalanamadi (bos DR slotu yok).",
                 hex64(fwDispatcher[i]).c_str());
        }
    }
    return any;
}

// v7: cozulmus bellekte 0x4C kontrol rutinlerinin SABIT cagirici deseni:
// 'mov eax,<SSN>' + yakinda '0x4C' kurulumu (mov r10d/ecx,0x4C) + sonra call/jmp.
// Emulasyonun yuruyemedigi kontrol yollarinin cagiricilari da boylece bulunur.
unsigned KozVM::scanDispatcherSites() {
    if (!sanitizeOption() || !cfg.dispatcherHook) return 0;
    if (fwDispatcherCount() >= 4) return 0;
    unsigned ssn = fwQsiSsn;
    if (!ssn) ssn = localNtqsiSsn();
    if (!ssn) {
        logf("v7: NtQSI SSN bilinmiyor; dispatcher desen taramasi atlandi.");
        return 0;
    }
    const uint64_t base = dbg.imageBase, size = dbg.imageSize;
    if (!base || !size) return 0;
    IMAGE_DOS_HEADER dos{};
    if (!dbg.read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew <= 0)
        return 0;
    IMAGE_NT_HEADERS64 nt{};
    if (static_cast<uint64_t>(dos.e_lfanew) > size ||
        !dbg.read(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.NumberOfSections > 96)
        return 0;
    const uint64_t sh = base + dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                        nt.FileHeader.SizeOfOptionalHeader;
    const unsigned kOverlap = 320;   // desen penceresi (96+5+176) sayfa siniri asabilir
    unsigned found = 0, armed = 0;
    // Iki kademe: (1) SSN'li guclu desen (B8 <ssn> + 0x4C kurulumu + cagri);
    // (2) SSN'siz gevsek desen (yalniz 0x4C kurulumu + cagri; SSN calisma
    // aninda cekiliyorsa v6 saha taramasinin B8-SSN deseni hic bulamamasi gibi).
    // Yanlis pozitifler vurus aninda R10/RAX dogrulamasiyla etkisizdir.
    for (int tier = 0; tier < 2 && fwDispatcherCount() < 4; ++tier) {
        const bool wantSsn = tier == 0;
        if (wantSsn && !ssn) continue;   // SSN yoksa kademe 1 atlanir
    for (unsigned n = 0; n < nt.FileHeader.NumberOfSections && fwDispatcherCount() < 4; ++n) {
        IMAGE_SECTION_HEADER sec{};
        if (!dbg.read(sh + n * sizeof(sec), &sec, sizeof(sec))) break;
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const uint64_t begin = sec.VirtualAddress, length = sec.Misc.VirtualSize;
        if (begin > size || length > size - begin) continue;
        for (uint64_t off = 0; off < length && fwDispatcherCount() < 4; off += 4096) {
            const uint64_t chunkLen = std::min<uint64_t>(4096 + kOverlap, length - off);
            std::vector<unsigned char> buf(static_cast<size_t>(chunkLen), 0);
            if (!dbg.read(base + begin + off, buf.data(), buf.size())) continue;
            size_t from = 0;
            while (fwDispatcherCount() < 4) {
                size_t callOff = 0;
                unsigned callLen = 0;
                bool isJmp = false;
                if (!kvmStaticDispatcher(buf.data(), buf.size(), ssn, wantSsn, from, &callOff,
                                         &callLen, &isJmp))
                    break;
                from = callOff + (callLen ? callLen : 1);
                const uint64_t addr = base + begin + off + callOff;
                if (callLen && callLen <= 15 && !knownDispatcher(addr) && !siteIsFw(addr)) {
                    const unsigned slot = fwDispatcherCount();
                    fwDispatcher[slot] = addr;
                    fwDispatcherLen[slot] = static_cast<uint8_t>(callLen);
                    fwDispatcherIsJmp[slot] = isJmp ? 1 : 0;
                    ++found;
                    logf("v7: desen taramasi SABIT CAGIRICI buldu: %s (%s; mov eax,%08X + "
                         "0x4C kurulumu + cagri).", hex64(addr).c_str(),
                         isJmp ? "jmp" : "call", ssn);
                    if (dbg.hardwareFreeSlots() >= 1 && !dbg.hardwareActive(addr) &&
                        addHardware(addr))
                        ++armed;
                }
            }
        }
    }
    }   // tier dongusu
    if (found)
        logf("v7: dispatcher desen taramasi %u yeni sabit cagirici buldu (%u kancalandi); "
             "toplam: %u.", found, armed, fwDispatcherCount());
    else
        logf("v7: dispatcher desen taramasi yeni cagirici bulamadi (toplam: %u).",
             fwDispatcherCount());
    return found;
}

// v7: 0x4C cagrisini SABIT CAGIRICIDA yakala ve TAMAMEN emule et: cagri hic
// isletilmez; sorgu aracin KENDI surecinde gercek cekirdege yaptirilir, donen
// gercek veri (VMware izleri dahil) kozSanitizeBytes ile temizlenip hedefin
// tamponuna yazilir. Boylece (a) gadget secimi onemsizdir, (b) C0000023 boyut
// sorgulari gercekle birebir ayni doner, (c) basarili sorguda veri hedefe
// HICbir VM iziyle ulasmaz.
bool KozVM::interceptAtDispatcher(AlignedContext& ctx, int idx) {
    const uint64_t site = fwDispatcher[idx];
    const unsigned dlen = fwDispatcherLen[idx] ? fwDispatcherLen[idx] : 2;
    const bool isJmp = fwDispatcherIsJmp[idx] != 0;
    const uint64_t infoAddr = ctx.ctx.Rdx;
    if (!infoAddr) {
        vlogf("  dispatcher %s: RDX=0 (tampon yok); cagri gercege birakiliyor.",
              hex64(site).c_str());
        return true;
    }
    // 1) Hedefin FWINFO basligini oku (+0x0C kapasite; cekirdek de boyle okur).
    uint32_t capacity = 0;
    dbg.read(infoAddr + 0x0C, &capacity, 4);
    const uint64_t cap = std::min<uint64_t>(capacity, 1ull * 1024 * 1024);
    // 2) Ayni istegi aracin kendi surecinde gercek cekirdege yaptir.
    //    Yerel tampon: 16 bayt baslik + kapasite; cekirdek veriyi kendisi yazar.
    std::vector<unsigned char> local(static_cast<size_t>(0x10 + cap), 0);
    if (!dbg.read(infoAddr, local.data(), 0x10)) {
        logf("v7: dispatcher %s: FWINFO basligi (%s) okunamadi; cagri gercege birakiliyor.",
             hex64(site).c_str(), hex64(infoAddr).c_str());
        return true;
    }
    using NtQsiFn = LONG(WINAPI*)(int, void*, ULONG, ULONG*);
    static NtQsiFn ntqsi = reinterpret_cast<NtQsiFn>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation")));
    ULONG rl = 0;
    LONG st = 0xC0000001;
    if (ntqsi)
        st = ntqsi(0x4C, local.data(), static_cast<ULONG>(local.size()), &rl);
    // 3) Basarili donuste VM izlerini temizle ve hedefe geri yaz.
    unsigned cleaned = 0;
    if (st == 0 && rl > 0x10 && rl <= local.size()) {
        if (sanitizeOption())
            cleaned = kozSanitizeBytes(local.data() + 0x10, static_cast<size_t>(rl - 0x10));
        if (dbg.write(infoAddr, local.data(), static_cast<size_t>(rl))) {
            ++fwSanitizeCount;
            fwTraceCount += cleaned;
        } else {
            logf("v7: dispatcher: temiz veri hedef tamponuna (%s, %lu bayt) yazilamadi.",
                 hex64(infoAddr).c_str(), rl);
        }
    } else {
        vlogf("  dispatcher: gercek sorgu NTSTATUS=%08lX (RL=%lu); durum ileri veriliyor.",
              static_cast<unsigned long>(st), rl);
    }
    if (ctx.ctx.R9) {
        const uint32_t rl32 = rl;
        dbg.write(ctx.ctx.R9, &rl32, 4);
    }
    // 4) Kayitlar kur: RAX=NTSTATUS; RCX/R11 syscall ABI taklidi (gercekte
    //    RCX=gadget+2 ve R11=RFLAGS olur); RIP cagriyi atlar (call ise yigin
    //    aynen kalir; kuyruk jmp ise donus emule edilir).
    ctx.ctx.Rax = static_cast<uint64_t>(static_cast<unsigned long>(st));
    ctx.ctx.Rcx = fwSite ? fwSite + 2 : site + dlen;
    ctx.ctx.R11 = ctx.ctx.EFlags & ~uint64_t(0x100);
    if (isJmp) {
        uint64_t dest = 0;
        if (!dbg.read(ctx.ctx.Rsp, &dest, 8)) return false;
        ctx.ctx.Rsp += 8;
        ctx.ctx.Rip = dest;
    } else {
        ctx.ctx.Rip = site + dlen;
    }
    ++fwDispatcherHits;
    logf("v7: 0x4C cagrisi SABIT CAGIRICIDA yakalandi ve temizlendi: cagirici %s, "
         "NTSTATUS=%08lX, RL=%lu, %u VM izi silindi (gadget secimi onemsiz).",
         hex64(site).c_str(), static_cast<unsigned long>(st), rl, cleaned);
    return true;
}

// v6: hedefin COZULMUS bellekte kalan tum NtQSI raw-syscall noktalarini SSN
// deseniyle bulup kayitlara ekle: 'B8 <ssn32> ... 0F 05' (mov eax,ssn; syscall;
// aradaki komsu komutlar <= 8 bayt). VMP kodu CPUID asamasindan itibaren yerinde
// cozulmus oldugundan bu tarama o asamada gercek noktalari verir — emulasyon
// yolu yariyda kalissa bile site seti eksik kalmaz.
unsigned KozVM::scanSyscallSites() {
    if (!sanitizeActive() || fwSiteKind != FwSiteKind::RawSyscall) return 0;
    unsigned ssn = fwQsiSsn;
    if (!ssn) ssn = localNtqsiSsn();
    if (!ssn) {
        logf("v6: NtQSI SSN bilinmiyor; SSN desen taramasi atlandi.");
        return 0;
    }
    const uint64_t base = dbg.imageBase, size = dbg.imageSize;
    if (!base || !size) return 0;
    IMAGE_DOS_HEADER dos{};
    if (!dbg.read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew <= 0)
        return 0;
    IMAGE_NT_HEADERS64 nt{};
    if (static_cast<uint64_t>(dos.e_lfanew) > size ||
        !dbg.read(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.NumberOfSections > 96)
        return 0;
    const uint64_t sh = base + dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                        nt.FileHeader.SizeOfOptionalHeader;
    const unsigned char ssnBytes[4] = {
        static_cast<unsigned char>(ssn & 0xFF),
        static_cast<unsigned char>((ssn >> 8) & 0xFF),
        static_cast<unsigned char>((ssn >> 16) & 0xFF),
        static_cast<unsigned char>((ssn >> 24) & 0xFF)};
    unsigned found = 0, armed = 0;
    for (unsigned n = 0; n < nt.FileHeader.NumberOfSections && fwSiteCount() < 4; ++n) {
        IMAGE_SECTION_HEADER sec{};
        if (!dbg.read(sh + n * sizeof(sec), &sec, sizeof(sec))) break;
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const uint64_t begin = sec.VirtualAddress, length = sec.Misc.VirtualSize;
        if (begin > size || length > size - begin) continue;
        for (uint64_t off = 0; off < length && fwSiteCount() < 4; off += 4096) {
            unsigned char buf[4097] = {};
            const uint64_t len = std::min<uint64_t>(sizeof(buf) - 1, length - off);
            if (!dbg.read(base + begin + off, buf, static_cast<size_t>(len))) continue;
            for (uint64_t j = 5; j < len && fwSiteCount() < 4; ++j) {
                if (buf[j] != 0x0f || buf[j + 1] != 0x05) continue;   // syscall
                // Onceki ~13 baytta 'B8 <ssn>' ara (mov eax, ssn; arada <= 8 bayt).
                const uint64_t lookback = j >= 13 ? 13 : j;
                for (uint64_t k = 5; k <= lookback; ++k) {
                    const uint64_t p = j - k;   // 'B8' konumu
                    if (buf[p] != 0xB8) continue;
                    if (memcmp(buf + p + 1, ssnBytes, 4) != 0) continue;
                    const uint64_t gap = j - (p + 5);
                    if (gap > 8) continue;
                    const uint64_t site = base + begin + off + j;
                    if (siteIsFw(site)) break;
                    // bos slota yaz: fwSite -> fwSite2 -> fwSite3 -> fwSite4
                    if (!fwSite) fwSite = site;
                    else if (!fwSite2) fwSite2 = site;
                    else if (!fwSite3) fwSite3 = site;
                    else if (!fwSite4) fwSite4 = site;
                    ++found;
                    logf("v6: SSN deseni yeni 0x4C noktasi buldu: %s (mov eax,%08X; "
                         "syscall).", hex64(site).c_str(), ssn);
                    if (dbg.hardwareFreeSlots() >= 1 && !dbg.hardwareActive(site) &&
                        addHardware(site))
                        ++armed;
                    break;
                }
            }
        }
    }
    if (found)
        logf("v6: SSN desen taramasi %u yeni 0x4C noktasi buldu (%u kancalandi); "
             "toplam izlenen: %u.", found, armed, fwSiteCount());
    else
        logf("v6: SSN desen taramasi yeni nokta bulamadi (toplam izlenen: %u).",
             fwSiteCount());
    return found;
}

// v6: aracin KENDI surecindeki ntdll!NtQuerySystemInformation stub'indan SSN
// cikar (SSN sistem geneli aynidir). Win10/11 duzeni: 4C 8B D1 B8 <ssn32>.
unsigned KozVM::localNtqsiSsn() const {
    const HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    const auto p = reinterpret_cast<const unsigned char*>(
        reinterpret_cast<void*>(GetProcAddress(nt, "NtQuerySystemInformation")));
    if (!p) return 0;
    for (unsigned i = 0; i + 6 < 16; ++i) {
        if (p[i] == 0x4C && p[i + 1] == 0x8B && p[i + 2] == 0xD1 && p[i + 3] == 0xB8 &&
            p[i + 8] == 0x0F && p[i + 9] == 0x05) {
            unsigned ssn = 0;
            memcpy(&ssn, p + i + 4, 4);
            return ssn;
        }
        if (p[i] == 0xB8 && p[i + 5] == 0x0F && p[i + 6] == 0x05) {
            unsigned ssn = 0;
            memcpy(&ssn, p + i + 1, 4);
            return ssn;
        }
    }
    return 0;
}

// v6: raw syscall 0x4C donusunun TF adimi (main.cpp EXCEPTION_SINGLE_STEP).
// Bizim bekledigimiz adim degilse false doner (hedefin kendi trap'ina karismaz).
bool KozVM::onTfReturn(AlignedContext& ctx, DWORD tid) {
    if (!fwTfPending || !fwSanitizePending) return false;
    if (fwTfTid && tid && fwTfTid != tid) return false;   // baska iplik
    // Bizim TF adimimiz: syscall'dan sonraki 1-2 komut penceresi. (Lab kaniti,
    // KVM+Wine: 'syscall' komutu RFLAGS'i R11'e kopyalayip TF'i maskeler; SYSRET
    // TF'i geri getirir ve tuzak syscall'dan SONRAKI komutun ardindan ateslenir
    // — RIP = site+2+X. Gercek Windows'ta da pencere iki ucu da kapsar.)
    if (ctx.ctx.Rip < fwReturnAddr || ctx.ctx.Rip > fwReturnAddr + 32)
        return false;   // bizim adimimiz degil
    fwTfPending = false;
    fwTfTid = 0;
    ctx.ctx.EFlags &= ~0x100u;                       // TF kapat
    // v6: gecici kaldirilan site kancasini geri tak (bir sonraki 0x4C cagrisi icin).
    const uint64_t site = fwReturnAddr - 2;
    logf("0x4C raw syscall donusu TF adimiyla yakalandi (RIP=%s, NTSTATUS=%llX).",
         hex64(ctx.ctx.Rip).c_str(), static_cast<unsigned long long>(ctx.ctx.Rax));
    sanitizeFirmwareBuffer(ctx);
    if (site && !dbg.hardwareActive(site) && dbg.hardwareFreeSlots() >= 1)
        addHardware(site);
    fwInfoAddr = 0;
    fwInfoLen = 0;
    fwSysLen = 0;
    fwRetLenPtr = 0;
    fwReturnAddr = 0;
    fwSanitizePending = false;
    return true;
}

bool KozVM::apply(AlignedContext& ctx) {
    if (!disarm()) return false;
    if (fastDiscovery() && cpuidOption()) {
        // --- v3 asama 1: 3.8+ icin SISTEM KESME NOKTASINDAN sentetik giris
        // durumuyla izole kesif. Giris donanim BP'si artik kritik yolda degil:
        // stub yerinde cozuluyor (RW->RWX->RW) ve kesif aninda baytlar zaten
        // sifreli; ayrica giristeki DR tugasi bazi ortamlarda guvenilmez.
        // Sentetik baglam x64 giris sozlesmesini uygular: RCX=PEB, RDX=1, R8=0.
        if (!entryStage && cfg.profile >= 380 && dbg.entryPoint &&
            ctx.ctx.Rip != dbg.entryPoint) {
            AlignedContext synthetic = ctx;
            synthetic.ctx.Rip = dbg.entryPoint;
            synthetic.ctx.Rcx = dbg.pebAddress;
            synthetic.ctx.Rdx = 1;
            synthetic.ctx.R8 = 0;
            logf("%d: sistem kesme noktasindan sentetik giris durumuyla izole kesif "
                 "baslatiliyor (bu adim bir sure donebilir).", cfg.profile);
            std::vector<uint64_t> predicted;
            if (runDiscovery(synthetic, predicted) && armDiscovered(predicted)) {
                dbg.hardwareVerifyOnce("sistem bp");
                // v4: Windows 10/11'de LdrInitializeThunk cikisindaki NtContinue,
                // sistem kesme noktasinda kurulan DR0-DR7'yi SIFIRLAR (x64dbg
                // Issue #2297/#2468; mrexodia: "debug registers are reset no matter
                // what"). Kod baytina dokunmadan, giris sayfasina tek-seferlik
                // PAGE_GUARD koyup EP aninda DR'leri yeniden uyguluyoruz.
                if (dbg.entryPoint && dbg.guardAdd(dbg.entryPoint)) {
                    entryGuardPage = dbg.entryPoint & ~uint64_t(4095);
                    logf("Giris bekcisi kuruldu (NtContinue sonrasi DR yenileme icin): "
                         "sayfa %s, EP %s.", hex64(entryGuardPage).c_str(),
                         hex64(dbg.entryPoint).c_str());
                } else {
                    logf("UYARI: giris bekcisi kurulamadi; NtContinue DR'leri "
                         "sifirlayabilir!");
                }
                return true;
            }
            logf("%d: sentetik kesif basarisiz oldu; giris donanim BP'sine dusuluyor.",
                 cfg.profile);
        }
        const uint64_t entry = dbg.entryPoint;
        if (ctx.ctx.Rip != entry) {
            // v4: eski akista giris icin DR tabanli HWBP kullaniyorduk; ayni
            // NtContinue sifirlamasi bu profilde de kanca yiyordu. Artik DR
            // yerine giris sayfasina tek-seferlik PAGE_GUARD: EP aninda kesif
            // baslatilir (DR'ler o andan sonra kurulur).
            if (entry && dbg.guardAdd(entry)) {
                entryGuardPage = entry & ~uint64_t(4095);
                entryStage = true;
                logf("%d: giris sayfasi bekcisi kuruldu (%s); EP'de Unicorn kesfi "
                     "baslatilacak (NtContinue DR sifirlamasina dayanikli).",
                     cfg.profile, hex64(entryGuardPage).c_str());
                return true;
            }
            if (!entry || !addHardware(entry)) {
                logf("Giris bekcisi ve giris kesme noktasi kurulamadi.");
                return false;
            }
            discoveryEntry = entry;   // yedek: guard kurulamadiysa eski yol
            entryStage = true;
            logf("%d: korumali giris noktasinda salt-okunur CPUID kesfi bekleniyor.",
                 cfg.profile);
            return true;
        }
        entryStage = false;
        std::vector<uint64_t> predicted;
        if (runDiscovery(ctx, predicted) && armDiscovered(predicted))
            return true;
        logf("%d: giriste kesif de basarisiz; yavas guard sayfali kesfe geciliyor.",
             cfg.profile);
    }
    std::vector<uint64_t> candidates;
    if (!scan(candidates)) {
        if (cfg.firmwareRetry && firmwareOption() && !firmwareScanner &&
            (!moduleOption() || moduleQuery) && cpuidOption() && !candidates.empty()) {
            firmwarePending = true;
            logf("FirmwareRetry: guard sayfali kesif kuruluyor; tarayici imzasi CPUID "
                 "asamalarinda tekrar aranacak (Standalone genisletmesi).");
        } else {
            logf("Desteklenen bir CPUID isleyici duzeni yok ya da tarama basarisiz. Profil kurulmadi.");
            return false;
        }
    }
    if (!cpuidOption()) {
        if (!scansFirmware()) {
            logf("CPUID kapali; bu profilin bagimsiz firmware/modul kancasi yok.");
            bypassComplete = true;
            return true;
        }
        return armExtra();
    }
    std::vector<uint64_t> pages;
    for (auto pc : candidates) {
        const uint64_t page = pc & ~uint64_t(4095);
        if (std::find(pages.begin(), pages.end(), page) == pages.end()) pages.push_back(page);
    }
    for (auto page : pages)
        if (!addGuard(page)) {
            logf("Guard sayfasi kurulumu basarisiz; geri aliniyor.");
            disarm();
            return false;
        }
    sites = std::move(candidates);
    hot.clear();
    leaf1Hits = vendorHits = privilegeHits = 0;
    armed = true;
    logf("Profil %d kuruldu: %u CPUID adayi; kod baytlari degismedi.", cfg.profile,
         static_cast<unsigned>(sites.size()));
    return true;
}

void KozVM::accelerate(uint64_t pc) {
    const uint64_t page = pc & ~uint64_t(4095);
    Owned guard{};
    bool haveGuard = false;
    for (const auto& o : owned)
        if (o.kind == BpKind::Memory && o.pc == page) {
            guard = o;
            haveGuard = true;
            break;
        }
    // 3.6, yogun dongusunden once daha daginik baslangi calismasi yapar.
    // Erken ve orta sikliktaki sayfalarin tum slotlari doldurmasini engelle.
    const unsigned threshold = cfg.profile >= 360 ? 65536u : 8192u;
    if (!haveGuard) return;
    const unsigned visits = ++hot[page];
    if (scansFirmware() ? visits % threshold != 0 : visits != threshold) return;
    unsigned free = dbg.hardwareFreeSlots();
    std::vector<uint64_t> targets;
    for (auto x : sites)
        if ((x & ~uint64_t(4095)) == page) targets.push_back(x);
    if (targets.empty() || targets.size() > 4) return;
    if (scansFirmware() && targets.size() > free) {
        // Iliskisiz soguk donanim slotlarini geri donustur; once sayfa kapsamini geri yukle.
        std::vector<uint64_t> evict;
        for (const auto& o : owned)
            if (o.kind == BpKind::Hardware) {
                const uint64_t old = o.pc & ~uint64_t(4095);
                if (hot[old] * 2u < visits && std::find(evict.begin(), evict.end(), old) == evict.end())
                    evict.push_back(old);
            }
        for (auto old : evict) {
            if (targets.size() <= free) break;
            if (!addGuard(old)) return; // once sayfa kapsamini geri yukle
            for (const auto& o : owned)
                if (o.kind == BpKind::Hardware && (o.pc & ~uint64_t(4095)) == old) {
                    if (!dbg.hardwareRemove(o.pc)) return;
                    ++free;
                }
            owned.erase(std::remove_if(owned.begin(), owned.end(), [&](const Owned& v) {
                return v.kind == BpKind::Hardware && (v.pc & ~uint64_t(4095)) == old;
            }), owned.end());
            logf("Sahip olunan donanim slotlari geri donusturuldu; onceki sayfa korunuyor.");
        }
    }
    if (targets.size() > free) return;
    std::vector<uint64_t> added;
    for (auto x : targets) {
        if (!dbg.hardwareAdd(x)) break;
        added.push_back(x);
        owned.push_back({x, BpKind::Hardware});
    }
    if (added.size() != targets.size()) {
        for (auto x : added) {
            dbg.hardwareRemove(x);
            owned.erase(std::remove_if(owned.begin(), owned.end(), [&](const Owned& v) {
                return v.kind == BpKind::Hardware && v.pc == x;
            }), owned.end());
        }
        return;
    }
    if (!dbg.guardRemove(page)) {
        for (auto x : added) {
            dbg.hardwareRemove(x);
            owned.erase(std::remove_if(owned.begin(), owned.end(), [&](const Owned& v) {
                return v.kind == BpKind::Hardware && v.pc == x;
            }), owned.end());
        }
        return;
    }
    owned.erase(std::remove_if(owned.begin(), owned.end(), [&](const Owned& o) {
        return o.kind == BpKind::Memory && o.pc == page;
    }), owned.end());
    logf("Sicak guard sayfasi bos donanim slotlarina tasindi.");
}

bool KozVM::returnZero(AlignedContext& ctx) const {
    uint64_t dest = 0;
    const uint64_t sp = ctx.ctx.Rsp;
    if (!dbg.read(sp, &dest, sizeof(dest))) return false;
    ctx.ctx.Rax = 0;
    ctx.ctx.Rsp = sp + sizeof(uint64_t);
    ctx.ctx.Rip = dest;
    return true;
}

// v4: Giris sayfasi bekcisi (PAGE_GUARD) istisnasi. NtContinue tarafindan DR'ler
// silindikten sonra EP aninda donanim kesme noktalarini YENIDEN uygular.
// - hitPage bekcimizin sayfasi degilse false doner (cagiran hedefe gecirir).
// - RIP == EP ise: NtContinue kesin geride; bekcinin kaydini dusur (PAGE_GUARD'i
//   Windows zaten kaldirdi) ve DR'leri tum ipliklere yeniden yaz.
// - RIP != EP ise: ayni sayfaya loader/TLS erismis olabilir; TF ile 1 komut
//   ilerleyip bekcigi yeniden kur (sonsuz GUARD dongusu engellenir).
bool KozVM::onEntryGuardHit(AlignedContext& ctx, uint64_t hitPage, bool* needTfRearm) {
    *needTfRearm = false;
    if (!entryGuardPage || (hitPage & ~uint64_t(4095)) != entryGuardPage) return false;
    if (ctx.ctx.Rip == dbg.entryPoint) {
        // NtContinue tamamlandi; EP'teyiz. Windows PAGE_GUARD'i zaten dusurdu:
        // sadece kaydi sil, sayfa normal RX kalsin.
        dbg.guardUntrack(entryGuardPage);
        entryGuardPage = 0;
        if (entryStage) {
            // <380 akisi: EP'te Unicorn kesfini BASLAT (DR kurulumu burada olur,
            // NtContinue'tan sonra → silinmez).
            entryStage = false;
            logf("Giris noktasina ulasildi; EP baglamiyla kesif baslatiliyor.");
            return apply(ctx);
        }
        // >=380 sentetik akisi: kesif zaten sistem bp'de yapildi; sadece DR'leri
        // yeniden uygula.
        dbg.hardwareApplyAll();
        dbg.syncContextDrs(ctx);
        logf("Giris noktasina ulasildi (NtContinue sonrasi); donanim kesme noktalari "
            "yeniden uygulandi.");
        dbg.hardwareVerifyOnce("giris noktasinda");
        return true;
    }
    // Henuz EP'ye ulasilmadi (ornegin loader ayni 4 KiB sayfadan veri okudu).
    // PAGE_GUARD su an dusuk durumda: 1 komut TF ile ilerleyip cagiran taraf
    // bekcigi yeniden kuracak.
    *needTfRearm = true;
    return true;
}

// v5: donen firmware/SMBIOS/ACPI verisindeki VM izlerini ayni uzunlukta notr
// ASCII ile ustune yazar (kozSanitizeBytes) ve istatistikleri gunceller.
//
// UZUNLUK COZUMLEMESI (v4'un kok hatasi buradaydi):
// v4, FWINFO duzenini "+0x08 kapasite / +0x0C donen uzunluk" saniyordu. Gercek
// duzen (wdm.h SYSTEM_FIRMWARE_TABLE_INFORMATION): +0x08 = TableID (ACPI'de
// tablo FOURCC'si!), +0x0C = TableBufferLength = cagiranin KAPASITESI. Kernel
// yapiyi degistirmez; gercek donen boyut *ReturnLength'e yazilir.
// Sonuc: sahadaki 394 kosusunda v4, TableID'yi ('FACP' gibi bir FOURCC) "kapasite"
// sanip 0x20000 bayt okumaya calisti; stack'in yazilmayan kuyrugu commit edilmedigi
// icin ReadProcessMemory tumuyle patladi ("tampon ... okunamadi") ve temizlik HIC
// yapilmadi. RSMB/FIRM (TableID=0) sorgulari ise 0 uzunlukla sessizce atlandi.
//
// Yeni siralama: 1) NTSTATUS (RAX) basarisizsa veri yok -> atla; 2) *ReturnLength
// (cagri aninda R9) - 0x10 = donen tablo boyutu; 3) ust sinirlar: yapi kapasitesi
// (+0x0C) ve NtQSI uzunluk argümani (R8). Okuma parcali (0x800 bayt) yapilir:
// okunamayan parcalar atlanir, okunabilenler taranir.
bool KozVM::sanitizeFirmwareBuffer(AlignedContext& ctx) {
    uint64_t addr = 0, len = 0;
    uint32_t provider = 0, tableID = 0, capacity = 0;
    if (fwSiteKind == FwSiteKind::ApiNtQsi || fwSiteKind == FwSiteKind::RawSyscall) {
        struct FwHdr { uint32_t provider, action, tableID, cap; } hdr{};
        if (!dbg.read(fwInfoAddr, &hdr, sizeof(hdr))) {
            logf("0x4C temizligi: FWINFO basligi (%s) okunamadi; temizleme atlandi.",
                 hex64(fwInfoAddr).c_str());
            return false;
        }
        provider = hdr.provider;
        tableID = hdr.tableID;
        capacity = hdr.cap;
        const uint64_t status = ctx.ctx.Rax;
        if (status != 0) {
            logf("0x4C sorgusu basarisiz dondu (NTSTATUS=%08llX): veri yazilmadi, "
                 "temizlik gereksiz; VMP buyuk olasilikla buyuk tamponla yeniden "
                 "deneyecek (tekrar cagri kancali noktalardan gelirse temizlenecek).",
                 static_cast<unsigned long long>(status));
            return false;
        }
        addr = fwInfoAddr + 0x10;         // veri FWINFO'nun +0x10'unda INLINE durur
        uint64_t fromRL = 0;
        uint32_t rl = 0;                  // NtQSI ReturnLength ULONG'dir (4 bayt)
        if (fwRetLenPtr && dbg.read(fwRetLenPtr, &rl, 4) && rl > 0x10 && rl < 0x200000)
            fromRL = rl - 0x10;
        uint64_t limit = capacity && capacity <= 0x100000 ? capacity : 0;
        if (fwSysLen > 0x10 && fwSysLen < 0x100010) {
            const uint64_t bySys = fwSysLen - 0x10;
            if (!limit || bySys < limit) limit = bySys;
        }
        len = fromRL ? fromRL : limit;
        if (fromRL && limit && limit < len) len = limit;
        if (!addr || !len) {
            logf("0x4C temizligi: donen uzunluk cozumlenemedi (*RL=%s, kapasite=%u, "
                 "NtQSI-arg=%s); temizleme atlandi.", hex64(rl).c_str(), capacity,
                 hex64(fwSysLen).c_str());
            return false;
        }
    } else if (fwSiteKind == FwSiteKind::ApiFirmwareTable) {
        addr = fwInfoAddr;                       // cikis tamponu dogrudan (baslik yok)
        const uint64_t raxLen = ctx.ctx.Rax;     // GetSystemFirmwareTable donus degeri
        if (raxLen && raxLen <= fwInfoLen) len = raxLen;
        else if (raxLen > fwInfoLen) {
            logf("0x4C temizligi: GetSystemFirmwareTable tamponu kucuk (gerekli %llu); "
                 "veri yazilmadi, temizlik gereksiz.",
                 static_cast<unsigned long long>(raxLen));
            return false;
        }
        if (!addr || !len) {
            logf("0x4C temizligi: donen veri yok; temizleme atlandi.");
            return false;
        }
    } else {
        return false;
    }
    if (len > 1ull * 1024 * 1024) len = 1ull * 1024 * 1024;   // kapsam siniri

    // Parcali okuma: stack tamponlarinin kernel tarafindan yazilmayan kuyrugu
    // RESERVE durumda kalabilir; tek buyuk ReadProcessMemory orada patlar (v4 hatasi).
    static const size_t kChunk = 0x800;
    std::vector<unsigned char> buf;
    unsigned chunksRead = 0, chunksFailed = 0, cleaned = 0;
    uint64_t scanned = 0;
    for (uint64_t off = 0; off < len; off += kChunk) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, len - off));
        buf.assign(n, 0);
        if (!dbg.read(addr + off, buf.data(), n)) {
            ++chunksFailed;          // commit edilmemis sayfa vb. — bu parcayi atla
            continue;
        }
        ++chunksRead;
        scanned += n;
        const unsigned hits = kozSanitizeBytes(buf.data(), n);
        if (hits) {
            if (dbg.write(addr + off, buf.data(), n))
                cleaned += hits;
            else
                logf("0x4C temizligi: parca %s+%llX geri yazilamadi.",
                     hex64(addr).c_str(), static_cast<unsigned long long>(off));
        }
    }
    if (chunksFailed)
        logf("0x4C temizligi: %u parca okunamadi (commit edilmemis bellek); "
             "okunabilen %u parca tarandi.", chunksFailed, chunksRead);
    if (!chunksRead) {
        logf("0x4C temizligi: tampon (%s, %llu bayt) hic okunamadi; temizleme yapilamadi "
             "(donus uzunlugu yanlis olabilir — logu iletin).",
             hex64(addr).c_str(), static_cast<unsigned long long>(len));
        return false;
    }
    ++fwSanitizeCount;
    fwTraceCount += cleaned;
    if (cleaned)
        logf("SMBIOS/firmware tamponu temizlendi: saglayici %08X tablo %08X, %s "
             "(%llu bayt tarandi, %u VM izi silindi).", provider, tableID,
             hex64(addr).c_str(), static_cast<unsigned long long>(scanned), cleaned);
    else
        logf("SMBIOS/firmware tamponu tarandi: saglayici %08X tablo %08X, %s "
             "(%llu bayt; VM izi yok, veri temiz).", provider, tableID,
             hex64(addr).c_str(), static_cast<unsigned long long>(scanned));
    return true;
}

bool KozVM::onHit(AlignedContext& ctx) {
    const uint64_t pc = ctx.ctx.Rip;
    // v7: 0x4C cagrisinin SABIT CAGIRICISI (dispatcher) — cagri tamamen emule
    // edilir; gadget secimi (VMP'nin cagri basina degistirdigi 0F 05 adresi)
    // yakalamayi etkilemez. v6 saha kaniti: kancalanan gadget noktalarindan
    // HICBIRI tetiklenmeden asil buyuk tamponlu sorgu gecmisti.
    const int dispIdx = dispatcherIndex(pc);
    if (dispIdx >= 0) {
        unsigned ssn = fwQsiSsn;
        if (!ssn) ssn = localNtqsiSsn();
        const unsigned cls = static_cast<unsigned>(ctx.ctx.R10) & 0xFFFFFFFFu;
        const unsigned eax = static_cast<unsigned>(ctx.ctx.Rax) & 0xFFFFFFFFu;
        if (cls == 0x4C && (!ssn || eax == ssn))
            return interceptAtDispatcher(ctx, dispIdx);
        vlogf("  dispatcher %s: R10=%08X RAX=%08X (0x4C/NtQSI degil); cagri normal yuruyor.",
              hex64(pc).c_str(), cls, eax);
        return true;   // RF main.cpp'te kurulur (gecis)
    }
    // v4: 0x4C sorgusunun DONUSU — tek-atimlik donus kancasinda tamponu temizle.
    // v5: temizlik donusteki RAX (NTSTATUS / API boyutu) ve cagri aninda kaydedilen
    // R8/R9 (uzunluk / *ReturnLength) ile birlikte yapilir.
    if (fwSanitizePending && pc == fwReturnAddr) {
        fwSanitizePending = false;
        const uint64_t done = fwReturnAddr;
        fwReturnAddr = 0;
        if (!dbg.hardwareActive(done) || dbg.hardwareRemove(done)) {
            sanitizeFirmwareBuffer(ctx);
        } else {
            sanitizeFirmwareBuffer(ctx);   // kalan kayit yine de silinir
            dbg.hardwareRemove(done);
        }
        fwInfoAddr = 0;
        fwInfoLen = 0;
        fwSysLen = 0;
        fwRetLenPtr = 0;
        return true;
    }
    // v4: 0x4C cagri noktasi (temizleme kancasi) — cagriyi kaydet, donusune
    // tek-atimlik kancayi kur. RIP degismez: RF ihtiyaci main.cpp'te.
    // v6: kayitli TUM noktalar (fwSite..fwSite4) eslesir — sahadaki v5 kosusunda
    // basarili yeniden-sorgu kancasiz 3. noktadan gectigi icin temizlik 0 kalmisti.
    if (fwSite && siteIsFw(pc)) {
        if (fwSiteKind == FwSiteKind::ApiFirmwareTable) {
            // FOURCC her iki bayt sirasinda da kabul: MSVC 'RSMB' = 0x52534D42
            // (big-endian sabit), MinGW/yerinde = 0x424D5352. VMP MSVC duzenini
            // gonderir; iki duzen de saglayici olarak gecerli sayilir.
            const auto fwIs = [](uint32_t provider, uint32_t leFourcc) {
                const uint32_t swapped = (provider << 24) | ((provider << 8) & 0x00FF0000u) |
                                         ((provider >> 8) & 0x0000FF00u) |
                                         static_cast<uint32_t>(provider >> 24);
                return provider == leFourcc || swapped == leFourcc;
            };
            const uint32_t provider = static_cast<uint32_t>(ctx.ctx.Rcx);
            if (fwIs(provider, 0x424D5352u /* 'RSMB' */) || fwIs(provider, 0x4D524946u /* 'FIRM' */) ||
                fwIs(provider, 0x49504341u /* 'ACPI' */) || fwIs(provider, 0x42415352u /* 'RSDE' */)) {
                if (!ctx.ctx.R8) {
                    // boyut sorgusu (Buffer=NULL): veri donmez, temizlik gerekmez
                    vlogf("  GetSystemFirmwareTable(%08X) boyut sorgusu; temizlik yok.", provider);
                    return true;
                }
                fwInfoAddr = ctx.ctx.R8;                     // cikis tamponu
                fwInfoLen = ctx.ctx.R9 & 0xFFFFFFFFull;      // istenen boyut
                uint64_t ret = 0;
                if (fwInfoAddr && dbg.read(ctx.ctx.Rsp, &ret, 8) && ret && !dbg.hardwareActive(ret) &&
                    dbg.hardwareFreeSlots() >= 1 && addHardware(ret)) {
                    fwReturnAddr = ret;
                    fwSanitizePending = true;
                    vlogf("  0x4C (GetSystemFirmwareTable %08X) cagrildi; donuste tampon %s "
                          "temizlenecek (%llu bayt).", provider, hex64(fwInfoAddr).c_str(),
                          static_cast<unsigned long long>(fwInfoLen));
                } else {
                    logf("UYARI: 0x4C donus kancasi kurulamadi (slot yok veya donus "
                         "okunamadi); bu sorgunun tamponu temizlenmeyecek.");
                    fwInfoAddr = 0;
                    fwInfoLen = 0;
                }
            }
            return true;    // hedefe gec (RF main.cpp'te kurulur)
        }
        if (fwSiteKind == FwSiteKind::ApiNtQsi || fwSiteKind == FwSiteKind::RawSyscall) {
            const unsigned qclass = static_cast<unsigned>(
                fwSiteKind == FwSiteKind::RawSyscall ? ctx.ctx.R10 : ctx.ctx.Rcx) & 0xFFFFFFFFu;
            if (qclass == 0x4C) {
                // v7: SSN dogrulamasi — yalniz RAW SYSCALL turunde (orada RAX=SSN
                // syscall ABI'sidir). API girisinde RAX rastgele kalintidir; SSN
                // kontrolu yapilmaz. Ayni gadget baska bir syscall icin de
                // kullanilabilir; R10=0x4C yetmez, RAX'in da SSN olmasi gerekir.
                if (fwSiteKind == FwSiteKind::RawSyscall) {
                    unsigned ssnV = fwQsiSsn;
                    if (!ssnV) ssnV = localNtqsiSsn();
                    const unsigned eaxV = static_cast<unsigned>(ctx.ctx.Rax) & 0xFFFFFFFFu;
                    if (ssnV && eaxV != ssnV) {
                        vlogf("  raw syscall noktasinda RAX=%08X (SSN %08X degil; baska syscall); "
                              "geciliyor.", eaxV, ssnV);
                        return true;
                    }
                }
                // v7: ilk canli gadget vurusunda kontrol kodu kesin cozulmustur —
                // dispatcher desen taramasini bir kez daha kostur (kendini
                // iyilestirme: armExtra aninda henuz sifreli olabilir).
                if (cfg.dispatcherHook && !fwDispatchRescanned) {
                    fwDispatchRescanned = true;
                    if (fwDispatcherCount() < 4)
                        scanDispatcherSites();
                    armFwDispatchers();
                }
                fwInfoAddr = ctx.ctx.Rdx;                   // FWINFO yapisi
                fwInfoLen = 0;                              // donuste *ReturnLength'ten
                fwSysLen = ctx.ctx.R8;                      // v5: SystemInformationLength
                fwRetLenPtr = ctx.ctx.R9;                    // v5: *ReturnLength adresi
                if (fwSiteKind == FwSiteKind::RawSyscall) {
                    // v6: donus TF ile yakalanir — DR slotu GEREKTIRMEZ.
                    // ANA INCELIK (lab kaniti, KVM): RF+TF birlikte verildiginde RF,
                    // syscall komutunun TF tuzağini DA bastiriyor; tuzak bir SONRAKI
                    // komuttan sonra atesleniyor ve RAX'i kaybediyoruz. Cozum: RF hic
                    // kullanma — site kancasini gecici kaldir (yeniden tetiklenemez),
                    // yalniz TF kur: tuzak KESIN syscall+2'de gelir (RAX = NTSTATUS),
                    // temizlikten sonra kancayi geri tak (bir sonraki 0x4C icin).
                    const uint64_t site = pc;
                    if (dbg.hardwareActive(site))
                        dbg.hardwareRemove(site);   // RF ihtiyacini kokten kaldirir
                    fwReturnAddr = site + 2;
                    fwSanitizePending = true;
                    fwTfPending = true;
                    fwTfTid = 0;                             // main.cpp DR-BP yolunda doldurulur
                    ctx.ctx.EFlags &= ~0x10000u;             // RF kapali (temiz olmasi icin)
                    ctx.ctx.EFlags |= 0x100u;                // TF: donus adimi
                    vlogf("  0x4C raw syscall cagrildi (nokta %s); kancasi gecici "
                          "kaldirildi, donus TF ile izlenecek, FWINFO %s.",
                          hex64(site).c_str(), hex64(fwInfoAddr).c_str());
                } else {
                    uint64_t ret = 0;
                    if (fwInfoAddr && dbg.read(ctx.ctx.Rsp, &ret, 8) && ret &&
                        !dbg.hardwareActive(ret) && dbg.hardwareFreeSlots() >= 1 &&
                        addHardware(ret)) {
                        fwReturnAddr = ret;
                        fwSanitizePending = true;
                        vlogf("  0x4C (NtQuerySystemInformation) cagrildi; donuste FWINFO %s "
                              "temizlenecek.", hex64(fwInfoAddr).c_str());
                    } else {
                        logf("UYARI: 0x4C donus kancasi kurulamadi; bu sorgunun tamponu "
                             "temizlenmeyecek.");
                        fwInfoAddr = 0;
                    }
                }
            }
            return true;
        }
        return true;   // bilinmeyen tur: hedefe gec
    }
    if (discoveryEntry && pc == discoveryEntry) {
        discoveryEntry = 0;
        entryStage = false;
        return apply(ctx);
    }
    if (scansFirmware() && firmwareOption() && pc == firmwareScanner) {
        if (!returnZero(ctx)) {
            logf("Firmware donus emulasyonu basarisiz.");
            return false;
        }
        logf("Firmware tarayici temiz dondu.");
        return true;
    }
    if (scansFirmware() && moduleOption() && pc == moduleQuery) {
        char name[13] = {};
        if (dbg.read(ctx.ctx.Rcx, name, sizeof(name) - 1) && _stricmp(name, "sbiedll.dll") == 0) {
            if (!returnZero(ctx)) return false;
            logf("Sandboxie modul sorgusu 'bulunamadi' dondu.");
            // v7: sbiedll vurusu artik TAM disarm yapmaz — emulasyon/saha
            // kanitina gore asil buyuk tamponlu 0x4C yeniden-sorgusu sbiedll
            // kontrolunden SONRA gelir; v6'nin disarm'i bu kritik cagriyi
            // kancasiz birakiyordu. Yalnizca bu kanca kaldirilir, 0x4C
            // dispatcher/gadget kancalari surecin sonuna dek kalir.
            if (dbg.hardwareActive(moduleQuery))
                dbg.hardwareRemove(moduleQuery);
            owned.erase(std::remove_if(owned.begin(), owned.end(), [&](const Owned& v) {
                return v.kind == BpKind::Hardware && v.pc == moduleQuery;
            }), owned.end());
            bypassComplete = true;
        }
        return true;
    }
    if (!armed) return true;
    accelerate(pc);
    if (std::find(sites.begin(), sites.end(), pc) == sites.end()) return true;
    unsigned char opcode[2] = {};
    if (!dbg.read(pc, opcode, 2) || opcode[0] != 0x0f || opcode[1] != 0xa2) {
        logf("CPUID adayi degisti; calistirilis degistirilmiyor.");
        return true;
    }
    const unsigned leaf = static_cast<unsigned>(ctx.ctx.Rax) & 0xFFFFFFFFu;
    // Standalone genisletmesi: bolumler calisma aninda cozuluyorsa imza artik 
    // gorunur olabilir; her CPUID asamasinda bir kez tekrar ara.
    // v6: ayni anda SSN desen taramasi da yapilir — CPUID asamasindan itibaren
    // VMP kodu yerinde cozulmus durumdadir; emulasyonun kacirdigi 0x4C noktalari
    // burada deterministik bulunur ve aninda kancalanir.
    if (firmwarePending && firmwareOption() && (leaf == 1 || leaf == 0x40000000 ||
                                                 leaf == 0x40000003)) {
        std::vector<uint64_t> dummy;
        const uint64_t savedQuery = moduleQuery;
        moduleQuery = 0;   // yeniden cozumlenir; eski degeri yedekte tut
        scan(dummy);        // sonuc onemli degil; firmwareScanner set edilirse yeter
        moduleQuery = moduleQuery ? moduleQuery : savedQuery;
        if (firmwareScanner) {
            firmwarePending = false;
            logf("FirmwareRetry: tarayici imzasi bulundu (%s).", hex64(firmwareScanner).c_str());
            if (!dbg.hardwareActive(firmwareScanner) && dbg.hardwareFreeSlots() >= 1)
                addHardware(firmwareScanner);
            else if (!dbg.hardwareActive(firmwareScanner))
                logf("FirmwareRetry: bos slot yok; asama sonunda kurulacak.");
        }
    }
    if (sanitizeActive() && fwSiteKind == FwSiteKind::RawSyscall &&
        (leaf == 1 || leaf == 0x40000000 || leaf == 0x40000003))
        scanSyscallSites();   // v6: cozulmus bellekte kalan noktalari topla
    if (leaf != 1 && leaf != 0x40000000 && leaf != 0x40000003) return true;
    int raw[4] = {};
    kozCpuidex(raw, static_cast<int>(leaf), static_cast<int>(ctx.ctx.Rcx & 0xFFFFFFFFu));
    unsigned a = static_cast<unsigned>(raw[0]), b = static_cast<unsigned>(raw[1]);
    unsigned c = static_cast<unsigned>(raw[2]), d = static_cast<unsigned>(raw[3]);
    if (leaf == 1) {
        c |= 0x80000000u; // ECX bit 31: hipervizor mevcut
        ++leaf1Hits;
    } else if (leaf == 0x40000000) {
        a = std::max(a, 0x40000003u);
        b = 0x7263694d; // "Micr"
        c = 0x666f736f; // "osof"
        d = 0x76482074; // " Hv t"
        ++vendorHits;
    } else {
        b |= 1u; // CreatePartitions yetkisi
        ++privilegeHits;
    }
    ctx.ctx.Rax = a;
    ctx.ctx.Rbx = b;
    ctx.ctx.Rcx = c;
    ctx.ctx.Rdx = d;
    ctx.ctx.Rip = pc + 2;
    logf("CPUID leaf %08X islendi (%llX).", leaf, static_cast<unsigned long long>(pc));
    if (leaf == 0x40000003 && leaf1Hits && vendorHits) {
        bool clean = disarm();
        if (clean) {
            if (interceptionStarted) {
                logf("Yerel CPUID asamasi %llu ms'de tamamlandi.",
                     static_cast<unsigned long long>(GetTickCount64() - interceptionStarted));
                interceptionStarted = 0;
            }
            logf("Profil %d kabul edilen CPUID yolu tamamlandi; tum KozVM korumalari kaldirildi.",
                 cfg.profile);
            if (scansFirmware()) {
                if (!armExtra()) {
                    logf("Firmware/modul kesme noktasi kurulumu basarisiz; hedef duraklatildi.");
                    return false;
                }
                // armExtra() kendi kurulum logunu yazar.
            } else {
                bypassComplete = true;
            }
        } else {
            logf("Koruma temizligi basarisiz; devam etmeden once kontrol edin.");
        }
    }
    return true;
}

// --- Kesif motoru geri cagrilari (DiscoveryInput) ---

bool kvmHandlerCheck(uint64_t pc, const void* user) {
    const KozVM* k = static_cast<const KozVM*>(user);
    return k->handler(pc);
}

uint64_t kvmResolveApi(const char* api, const void* user) {
    const KozVM* k = static_cast<const KozVM*>(user);
    const std::vector<std::wstring> libs = {L"kernel32.dll", L"kernelbase.dll", L"ntdll.dll"};
    return remoteExport(k->dbg, libs, api);
}

uint64_t kvmModuleBase(const char* name, uint64_t* size, const void* user) {
    const KozVM* k = static_cast<const KozVM*>(user);
    std::string want(name);
    std::transform(want.begin(), want.end(), want.begin(), [](char ch) {
        return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + 32) : ch;
    });
    if (want.size() > 4 && want.rfind(".dll") == want.size() - 4) want.resize(want.size() - 4);
    const std::vector<RemoteModule> mods = remoteModules(k->dbg);
    for (const auto& m : mods) {
        std::wstring have = m.name;
        if (have.size() > 4 && have.rfind(L".dll") == have.size() - 4) have.resize(have.size() - 4);
        std::string cmp(have.begin(), have.end());
        if (cmp == want) {
            if (size) *size = m.size;
            return m.base;
        }
    }
    return 0;
}

void KozVM::onDebuggeeExit() {
    armed = false;
    entryStage = false;
    discoveryEntry = 0;
    interceptionStarted = 0;
    firmwarePending = false;
    sites.clear();
    owned.clear();
    hot.clear();
    leaf1Hits = vendorHits = privilegeHits = 0;
    // v4 durumlari
    entryGuardPage = 0;
    fwSite = 0;
    fwSite2 = 0;       // v5
    fwSite3 = 0;       // v6
    fwSite4 = 0;       // v6
    fwSiteKind = FwSiteKind::None;
    for (unsigned i = 0; i < 4; ++i) {   // v7
        fwDispatcher[i] = 0;
        fwDispatcherLen[i] = 0;
        fwDispatcherIsJmp[i] = 0;
    }
    fwDispatcherHits = 0;   // v7
    fwDispatchRescanned = false;   // v7
    fwInfoAddr = 0;
    fwInfoLen = 0;
    fwSysLen = 0;       // v5
    fwRetLenPtr = 0;    // v5
    fwReturnAddr = 0;
    fwSanitizePending = false;
    fwTfPending = false;   // v6
    fwTfTid = 0;           // v6
    disFwSite = 0;
    disFwSite2 = 0;     // v5
    disFwSite3 = 0;     // v6
    disFwSite4 = 0;     // v6
    fwQsiSsn = 0;       // v6
    disFwKind = 0;
    disFwScanner = 0;
    disSbiedll = false;
    for (unsigned i = 0; i < 4; ++i) {   // v7
        disFwDispatcher[i] = 0;
        disFwDispatcherLen[i] = 0;
        disFwDispatcherIsJmp[i] = 0;
    }
    disFwDispatcherCount = 0;   // v7
}
