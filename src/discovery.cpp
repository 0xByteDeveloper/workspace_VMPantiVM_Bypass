// KozVM Standalone - Unicorn tabanli izole CPUID kesif motoru
// Orijinal src/cpuid_discovery.h (Ivan Kozlovsky, GPLv2) tasi.
// Hedefin salt-okunur anlik goruntusu Unicorn'da kosturulur; modellenmis API'ler
// hedef surecte hic cagrilmaz. Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky)
#include "discovery.h"
#include "util.h"
#include "lde.h"
#include "remote.h"   // v6: remoteExportByAddress (dis cagri geri cozumu)
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#include <windows.h>
#include <intrin.h>
#include <algorithm>
#include <vector>

// Dinamik yuklenen uc_* imzalari (unicorn.dll 2.x)
typedef int (*uc_open_fn)(uc_arch, uc_mode, void**);
typedef int (*uc_close_fn)(void*);
typedef int (*uc_mem_map_fn)(void*, uint64_t, size_t, uint32_t);
typedef int (*uc_mem_unmap_fn)(void*, uint64_t, size_t);
typedef int (*uc_mem_read_fn)(void*, uint64_t, void*, size_t);
typedef int (*uc_mem_write_fn)(void*, uint64_t, const void*, size_t);
typedef int (*uc_reg_read_fn)(void*, int, void*);
typedef int (*uc_reg_write_fn)(void*, int, const void*);
typedef int (*uc_hook_add_fn)(void*, uc_hook*, int, void*, void*, uint64_t, uint64_t, ...);
typedef int (*uc_emu_start_fn)(void*, uint64_t, uint64_t, uint64_t, uint64_t);
typedef int (*uc_emu_stop_fn)(void*);

bool DiscoveryEngine::load() {
    std::vector<wchar_t> self(32768);
    if (!GetModuleFileNameW(nullptr, self.data(), 32768)) {
        error = "yol alinamadi";
        return false;
    }
    std::wstring dir(self.data());
    dir.resize(dir.find_last_of(L"\\/") + 1);
    const wchar_t* names[] = {L"unicorn.dll", L"runtime\\unicorn.dll", L"KozVM\\unicorn.dll",
                              L"runtime\\x64\\unicorn.dll"};
    for (const wchar_t* n : names) {
        const std::wstring full = dir + n;
        library = LoadLibraryExW(full.c_str(), nullptr,
                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (library) break;
    }
    if (!library) library = LoadLibraryW(L"unicorn.dll");
    if (!library) {
        error = "unicorn.dll yuklenemedi (arac yanina runtime/unicorn.dll koyun)";
        return false;
    }
#define KVM_LOAD(var, name) \
    var = reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(library), name)); \
    if (!var) { error = "unicorn.dll uyumsuz"; return false; }
    KVM_LOAD(fOpen, "uc_open");
    KVM_LOAD(fClose, "uc_close");
    KVM_LOAD(fMemMap, "uc_mem_map");
    KVM_LOAD(fMemUnmap, "uc_mem_unmap");
    KVM_LOAD(fMemRead, "uc_mem_read");
    KVM_LOAD(fMemWrite, "uc_mem_write");
    KVM_LOAD(fRegRead, "uc_reg_read");
    KVM_LOAD(fRegWrite, "uc_reg_write");
    KVM_LOAD(fHookAdd, "uc_hook_add");
    KVM_LOAD(fEmuStart, "uc_emu_start");
    KVM_LOAD(fEmuStop, "uc_emu_stop");
#undef KVM_LOAD
    void* engine = nullptr;
    if (reinterpret_cast<uc_open_fn>(fOpen)(UC_ARCH_X86, UC_MODE_64, &engine) != UC_ERR_OK || !engine) {
        error = "unicorn x64 motoru acilamadi";
        return false;
    }
    uc = engine;
    return true;
}

void DiscoveryEngine::fail(const std::string& why) {
    // v4: asama 2 (CPUID sonrasi firmware/sbiedll yuruyusu) sirasindaki hatalar
    // kesfin asama 1 basarisini (leaves==7 + CPUID noktalari) bozmaz.
    if (fwPhase) {
        softFail(why);
        return;
    }
    if (error.empty()) error = why;
    if (uc) rawEmuStop();
}

// v4: asama 2 yumusak hatasi: notu fwNote'a yaz, emulasyonu durdur; error KALMAZ.
void DiscoveryEngine::softFail(const std::string& why) {
    if (fwNote.empty()) fwNote = why;
    if (fwNote.size() < 500) {
        // ayni notu tekrar tekrar biriktirme: sadece onun ekleyen ilk iki farkli not
    }
    if (uc) rawEmuStop();
}

uint64_t DiscoveryEngine::reg(int id) {
    uint64_t x = 0;
    if (reinterpret_cast<uc_reg_read_fn>(fRegRead)(uc, id, &x) != UC_ERR_OK) fail("kayit okuma");
    return x;
}

void DiscoveryEngine::set(int id, uint64_t x) {
    if (reinterpret_cast<uc_reg_write_fn>(fRegWrite)(uc, id, &x) != UC_ERR_OK) fail("kayit yazma");
}

bool DiscoveryEngine::rawMemMap(uint64_t addr, uint64_t len) {
    return reinterpret_cast<uc_mem_map_fn>(fMemMap)(uc, addr, static_cast<size_t>(len), UC_PROT_ALL) ==
           UC_ERR_OK;
}

bool DiscoveryEngine::rawMemUnmap(uint64_t addr, uint64_t len) {
    return reinterpret_cast<uc_mem_unmap_fn>(fMemUnmap)(uc, addr, static_cast<size_t>(len)) ==
           UC_ERR_OK;
}

bool DiscoveryEngine::rawMemRead(uint64_t addr, void* out, size_t len) {
    return reinterpret_cast<uc_mem_read_fn>(fMemRead)(uc, addr, out, len) == UC_ERR_OK;
}

bool DiscoveryEngine::rawMemWrite(uint64_t addr, const void* data, size_t len) {
    return reinterpret_cast<uc_mem_write_fn>(fMemWrite)(uc, addr, data, len) == UC_ERR_OK;
}

bool DiscoveryEngine::rawEmuStop() {
    return reinterpret_cast<uc_emu_stop_fn>(fEmuStop)(uc) == UC_ERR_OK;
}

bool DiscoveryEngine::page(uint64_t address) {
    address &= ~uint64_t(4095);
    if (mapped.count(address)) return true;
    if (mapped.size() >= 32768) {
        fail("anlik goruntu 128 MiB asiyor");
        return false;
    }
    unsigned char data[4096] = {};
    if (!in.dbg->read(address, data, sizeof(data))) {
        fail("okunamayan anlik goruntu sayfasi " + hex64(address));
        return false;
    }
    if (!rawMemMap(address, 4096) || !rawMemWrite(address, data, sizeof(data))) {
        fail("anlik goruntu eslemesi");
        return false;
    }
    mapped.insert(address);
    return true;
}

bool DiscoveryEngine::read(uint64_t address, void* out, size_t length) {
    if (!length || address + length < address) return false;
    for (uint64_t p = address & ~uint64_t(4095); p < address + length; p += 4096)
        if (!page(p)) return false;
    return rawMemRead(address, out, length);
}

bool DiscoveryEngine::write(uint64_t address, const void* data, size_t length) {
    if (!length || address + length < address) return false;
    for (uint64_t p = address & ~uint64_t(4095); p < address + length; p += 4096)
        if (!page(p)) return false;
    return rawMemWrite(address, data, length);
}

uint64_t DiscoveryEngine::qword(uint64_t at) {
    uint64_t x = 0;
    if (!read(at, &x, 8)) fail("anlik goruntu okuma " + hex64(at));
    return x;
}

std::string DiscoveryEngine::apiString(uint64_t at) {
    std::string text;
    for (unsigned i = 0; i < 512; ++i) {
        char c = 0;
        if (!read(at + i, &c, 1)) {
            fail("API dizgisi okuma");
            break;
        }
        if (!c) return text;
        text += c;
    }
    fail("API dizgisi limiti");
    return std::string();
}

// v4: UTF-16 API adi okuma (GetModuleHandleW parametresi gibi).
std::wstring DiscoveryEngine::apiStringW(uint64_t at) {
    std::wstring text;
    for (unsigned i = 0; i < 512; ++i) {
        wchar_t c = 0;
        if (!read(at + i * 2, &c, 2)) {
            fail("API dizgisi okuma (W)");
            break;
        }
        if (!c) return text;
        text += c;
    }
    fail("API dizgisi limiti (W)");
    return std::wstring();
}

// Elenmeyen bellek erisimi: sayfayi hedeften yukle (salt-okunur model).
bool DiscoveryEngine::handleMissing(void*, int, uint64_t address, int length, int64_t, void* data) {
    auto& e = *static_cast<DiscoveryEngine*>(data);
    if (length < 1 || address + static_cast<uint64_t>(length) < address) return false;
    for (uint64_t p = address & ~uint64_t(4095); p < address + static_cast<uint64_t>(length); p += 4096)
        if (!e.page(p)) return false;
    return true;
}

// Ana goruntu disina cikis: modellenmis API yoksa kesif basarisiz olur.
void DiscoveryEngine::handleBlock(void*, uint64_t address, uint32_t, void* data) {
    auto& e = *static_cast<DiscoveryEngine*>(data);
    if (address >= e.base && address - e.base < e.size) return;
    auto api = e.apis.find(address);
    // v6: sahadaki 394 kosusunda emulasyon tam burada yariyda kaliyordu: VMP
    // IAT cagrilarini GERCEK ntdll/kernelbase adreslerine yapiyor (sentezik
    // cozumleme tablosunda degil). Once adresi hedefin gercek modul
    // listesinden (modul adi + export adi) geri cozumle; cozulurse onbellekle.
    if (api == e.apis.end() && e.in.dbg) {
        char rmod[96] = {}, rapi[160] = {};
        if (remoteExportByAddress(*e.in.dbg, address, rmod, sizeof(rmod), rapi, sizeof(rapi))) {
            logf("Kesif asama 2: dis cagri %s -> %s!%s (gercek modulden cozumlendi).",
                 hex64(address).c_str(), rmod, rapi);
            e.apis[address] = rapi;          // sonraki cagrilar icin onbellek
            api = e.apis.find(address);
        }
    }
    if (api == e.apis.end()) {
        // v6: bilinmeyen dis cagri artik kesifi oldurmuyor — asama 2'de genel
        // modelle (STATUS_UNSUCCESSFUL + donus) devam edilir; VMP yolunun
        // kalan 0x4C cagri noktalari boylece toplanabilir. Asama 1'de orijinal
        // davranis (fail) korunur: kesif butunlugu.
        if (e.fwPhase && ++e.genericApiFalls <= 64) {
            logf("Kesif asama 2: bilinmeyen dis calistirma %s -> genel model (devam).",
                 hex64(address).c_str());
            const uint64_t sp0 = e.reg(UC_X86_REG_RSP);
            const uint64_t ret0 = e.qword(sp0);
            e.set(UC_X86_REG_RAX, 0xC0000001ull);
            e.set(UC_X86_REG_RSP, sp0 + 8);
            e.set(UC_X86_REG_RIP, ret0);
            return;
        }
        e.fail("bilinmeyen dis calistirma " + hex64(address));
        return;
    }
    const std::string& name = api->second;
    uint64_t result = 0;
    const uint64_t sp = e.reg(UC_X86_REG_RSP);
    const uint64_t a = e.reg(UC_X86_REG_RCX), b = e.reg(UC_X86_REG_RDX);
    // v4: 0x4C firmware yolunda kullanilan API girisini kaydet (canli HWBP icin).
    if (e.fwPhase && !e.fwApiSite) {
        if (name == "GetSystemFirmwareTable") e.fwApiSite = address, e.fwApiKind = 1;
        else if (name == "NtQuerySystemInformation" || name == "ZwQuerySystemInformation")
            e.fwApiSite = address, e.fwApiKind = 2;
    }
    e.modelApi(name, result, sp, a, b);
    const uint64_t ret = e.qword(sp);
    e.set(UC_X86_REG_RAX, result);
    e.set(UC_X86_REG_RSP, sp + 8);
    e.set(UC_X86_REG_RIP, ret);
}

// v4 -------------------------------------------------------------------------
// FOURCC saglayici karsilastirmasi: MSVC cok-karakterli sabitleri BIG-endian
// ('RSMB' = 0x52534D42), MinGW/GCC ve yerinde dizgi yazimi LITTLE-endian
// (0x424D5352) uretir. VMProtect MSVC sabiti kullanir; iki duzeni de kabul et.
static bool fwProviderIs(uint32_t provider, uint32_t leFourcc) {
    const uint32_t swapped = (provider << 24) | ((provider << 8) & 0x00FF0000u) |
                              ((provider >> 8) & 0x0000FF00u) |
                              static_cast<uint32_t>(provider >> 24);
    return provider == leFourcc || swapped == leFourcc;
}

void DiscoveryEngine::modelApi(const std::string& name, uint64_t& result, uint64_t sp, uint64_t a,
                               uint64_t b) {
    if (name == "LocalAlloc" || name == "RtlAllocateHeap" || name == "HeapAlloc" ||
        name == "GlobalAlloc" || name == "VirtualAlloc") {
        uint64_t size = b;   // LocalAlloc/GlobalAlloc(uFlags,uSize) / VirtualAlloc(addr,size,..)
        if (name == "RtlAllocateHeap" || name == "HeapAlloc") size = reg(UC_X86_REG_R8);
        if (!size || size > 16ull * 1024 * 1024) {
            fail("ayirma boyutu model disinda");
            return;
        }
        const uint64_t bytes = (size + 4095) & ~uint64_t(4095);
        result = allocation;
        if (!rawMemMap(result, bytes)) {
            fail("emule ayirma");
            return;
        }
        for (uint64_t p = result; p < result + bytes; p += 4096) mapped.insert(p);
        allocSizes[result] = size;   // v7: HeapReAlloc icin boyut kaydi
        allocation += bytes + 4096;
    } else if (name == "HeapReAlloc") {
        // HeapReAlloc(hHeap, flags, pvOld, size): icerigi koruyarak buyut.
        const uint64_t oldPtr = reg(UC_X86_REG_R8);
        const uint64_t size = reg(UC_X86_REG_R9);
        if (!size || size > 16ull * 1024 * 1024) {
            fail("ayirma boyutu model disinda");
            return;
        }
        const uint64_t bytes = (size + 4095) & ~uint64_t(4095);
        result = allocation;
        if (!rawMemMap(result, bytes)) {
            fail("emule ayirma");
            return;
        }
        for (uint64_t p = result; p < result + bytes; p += 4096) mapped.insert(p);
        const auto it = allocSizes.find(oldPtr);
        const uint64_t oldSize = it != allocSizes.end() ? it->second : 0;
        if (oldSize) {
            const uint64_t copy = std::min<uint64_t>(oldSize, size);
            std::vector<unsigned char> moved(static_cast<size_t>(copy));
            if (!rawMemRead(oldPtr, moved.data(), moved.size()) ||
                !rawMemWrite(result, moved.data(), moved.size())) {
                fail("HeapReAlloc kopyasi");
                return;
            }
        }
        allocSizes[result] = size;
        allocation += bytes + 4096;
    } else if (name == "HeapFree" || name == "LocalFree" || name == "GlobalFree" ||
               name == "RtlFreeHeap" || name == "VirtualFree" || name == "RtlSizeHeap" ||
               name == "HeapSize" || name == "GlobalSize" || name == "LocalSize") {
        result = 1;   // serbest birakma modelde islemsiz: basari don
    } else if (name == "VirtualProtect") {
        // VirtualProtect(addr, size, new, &old): gercek korumayi &old'ya yaz.
        MEMORY_BASIC_INFORMATION mbi{};
        uint32_t protection = 0;
        if (VirtualQueryEx(in.dbg->hProcess, reinterpret_cast<void*>(a), &mbi, sizeof(mbi)))
            protection = mbi.Protect;
        const uint64_t oldPtr = reg(UC_X86_REG_R9);
        result = protection && write(oldPtr, &protection, sizeof(protection)) ? 1 : 0;
    } else if (name == "NtAllocateVirtualMemory" || name == "ZwAllocateVirtualMemory") {
        // (h, &BaseAddress, zeroBits, &RegionSize, prot): sayfa hizali ayir.
        const uint64_t basePtr = reg(UC_X86_REG_RDX), sizePtr = reg(UC_X86_REG_R9);
        uint64_t want = qword(sizePtr);
        if (!want) want = 0x1000;
        if (want > 16ull * 1024 * 1024) {
            fail("ayirma boyutu model disinda");
            return;
        }
        const uint64_t bytes = (want + 4095) & ~uint64_t(4095);
        result = 0;
        const uint64_t destination = allocation;
        if (!rawMemMap(destination, bytes)) {
            fail("emule ayirma");
            return;
        }
        for (uint64_t p = destination; p < destination + bytes; p += 4096) mapped.insert(p);
        allocSizes[destination] = bytes;
        allocation += bytes + 4096;
        if (!write(basePtr, &destination, 8) || !write(sizePtr, &bytes, 8)) {
            fail("ayirma cikisi");
            return;
        }
    } else if (name == "GetTickCount" || name == "GetTickCount64") {
        static uint64_t tick = 100;
        tick += 37;
        result = tick;   // makul artan sayaç (zamanlama tuzaklarina takilmamak icin)
    } else if (name == "QueryPerformanceCounter") {
        static uint64_t qpc = 1000000;
        qpc += 600;
        if (a) write(a, &qpc, 8);
        result = 1;
    } else if (name == "GetCurrentProcess") {
        result = ~uint64_t(0);   // sahte islem taniticisi (-1)
    } else if (name == "GetCurrentProcessId" || name == "GetCurrentThreadId") {
        result = 4316;
    } else if (name == "RtlGetVersion") {
        // RTL_OSVERSIONINFOW: Win10 19045 sahte dolgu.
        if (a) {
            static const uint32_t ver[4] = {284, 10, 0, 19045};
            write(a, ver, sizeof(ver));
        }
        result = 0;
    } else if (name == "ExitProcess" || name == "RtlExitUserProcess" ||
               name == "TerminateProcess") {
        logf("Kesif asama 2: %s(%s) goruldu; hedef emulasyonda normal sonlandi.",
             name.c_str(), hex64(a).c_str());
        result = 0;
        endStage2(name.c_str());   // v7: cikis cagrisi = asama 2 basariyla bitti
    } else if (name == "NtOpenSection" || name == "ZwOpenSection") {
        const uint64_t object = qword(reg(UC_X86_REG_R8) + 16);
        uint16_t length = 0;
        if (!read(object, &length, 2) || !length || length > 1024 || length % 2) {
            fail("bolum nesnesi adi");
            return;
        }
        std::vector<wchar_t> path(length / 2 + 1, 0);
        std::vector<unsigned char> raw(length);
        if (!read(qword(object + 8), raw.data(), length)) {
            fail("bolum nesnesi adi");
            return;
        }
        memcpy(path.data(), raw.data(), length);
        const wchar_t want[] = L"\\KnownDlls\\ntdll.dll";
        if (_wcsicmp(path.data(), const_cast<wchar_t*>(want)) != 0) {
            fail("desteklenmeyen bolum adi");
            return;
        }
        sectionHandle = 0x4b564d01; // 'KVM' temsili tanitic
        result = 0;
        if (!write(a, &sectionHandle, 8)) {
            fail("bolum tanitic cikisi");
            return;
        }
    } else if (name == "NtMapViewOfSection" || name == "ZwMapViewOfSection") {
        if (!sectionHandle || a != sectionHandle || b != ~uint64_t(0)) {
            fail("desteklenmeyen bolum eslemesi");
            return;
        }
        const uint64_t basePtr = reg(UC_X86_REG_R8), sizePtr = qword(sp + 0x38);
        uint64_t sourceSize = 0;
        const uint64_t source = in.moduleBase ? in.moduleBase("ntdll.dll", &sourceSize, in.user) : 0;
        if (!source || !sourceSize || sourceSize > 16ull * 1024 * 1024 || qword(basePtr)) {
            fail("bolum esleme yerlesimi");
            return;
        }
        const uint64_t destination = allocation;
        const uint64_t bytes = (sourceSize + 4095) & ~uint64_t(4095);
        if (!rawMemMap(destination, bytes)) {
            fail("bolum anlik goruntusu eslemesi");
            return;
        }
        for (uint64_t off = 0; off < bytes; off += 4096) {
            unsigned char page[4096] = {};
            if (!in.dbg->read(source + off, page, sizeof(page)) ||
                !rawMemWrite(destination + off, page, sizeof(page))) {
                fail("bolum anlik goruntusu okuma");
                return;
            }
            mapped.insert(destination + off);
        }
        allocation += bytes + 4096;
        sectionBase = destination;
        sectionSize = bytes;
        std::map<uint64_t, std::string> copy = apis;
        for (const auto& item : copy)
            if (item.first >= source && item.first - source < sourceSize)
                apis[destination + item.first - source] = item.second;
        if (!write(basePtr, &destination, 8) || !write(sizePtr, &bytes, 8)) {
            fail("bolum esleme cikisi");
            return;
        }
    } else if (name == "NtUnmapViewOfSection" || name == "ZwUnmapViewOfSection") {
        if (a != ~uint64_t(0) || !sectionBase || b != sectionBase) {
            fail("bilinmeyen bolum gorunumu");
            return;
        }
        if (!rawMemUnmap(sectionBase, sectionSize)) {
            fail("bolum kaldirma");
            return;
        }
        for (uint64_t p = sectionBase; p < sectionBase + sectionSize; p += 4096) mapped.erase(p);
        for (auto it = apis.begin(); it != apis.end();)
            if (it->first >= sectionBase && it->first - sectionBase < sectionSize)
                it = apis.erase(it);
            else
                ++it;
        sectionBase = sectionSize = 0;
    } else if (name == "NtClose" || name == "ZwClose") {
        if (!sectionHandle || a != sectionHandle) {
            fail("bilinmeyen emule tanitic");
            return;
        }
        sectionHandle = 0;
    } else if (name == "GetModuleHandleA") {
        if (a) {
            const std::string asked = apiString(a);
            // v4: sbiedll sorgusu 3.9.4+ kontrol dizisinin SON adimidir; gorulunce
            // emulasyonu durduruyoruz (asama 2 tamamlandi).
            if (_stricmp(asked.c_str(), "sbiedll.dll") == 0) {
                sbiedllSeen = true;
                result = 0;                    // sbiedll yuklu degil: NULL don
                // v7: emulasyon DURDURULMAZ — sbiedll kontrolunden SONRA gelen
                // asil buyuk tamponlu 0x4C yeniden-sorgusu (sahada temizligi
                // kaciran cagri) ve onu yapan SABIT cagirici da kaydedilir.
                if (!in.fullRun) {
                    logf("Kesif asama 2: GetModuleHandleA(\"sbiedll.dll\") goruldu; emulasyon "
                         "sonlandiriliyor (Stage2Full=0).");
                    if (uc) rawEmuStop();
                } else {
                    logf("Kesif asama 2: GetModuleHandleA(\"sbiedll.dll\") goruldu; NULL donuldu, "
                         "yuruyus suruyor (v7 tam kosu).");
                    tickStage2();
                }
            } else {
                result = in.moduleBase ? in.moduleBase(asked.c_str(), nullptr, in.user) : 0;
            }
        } else {
            result = base;
        }
    } else if (name == "GetModuleHandleW") {
        // v4: Wine relay dogrulamasi — 3.9.4 stub ntdll cozumlemesi icin
        // GetModuleHandleW cagriyor; sbiedll sorgusu A/W iki varyantla gelebilir.
        if (a) {
            const std::wstring asked = apiStringW(a);
            std::string narrow;
            for (wchar_t ch : asked) {
                if (!ch) break;
                narrow.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
            }
            if (_wcsicmp(asked.c_str(), L"sbiedll.dll") == 0) {
                sbiedllSeen = true;
                result = 0;
                // v7: A varyantiyla ayni — NULL don, yuruyusu surdur.
                if (!in.fullRun) {
                    logf("Kesif asama 2: GetModuleHandleW(L\"sbiedll.dll\") goruldu; emulasyon "
                         "sonlandiriliyor (Stage2Full=0).");
                    if (uc) rawEmuStop();
                } else {
                    logf("Kesif asama 2: GetModuleHandleW(L\"sbiedll.dll\") goruldu; NULL donuldu, "
                         "yuruyus suruyor (v7 tam kosu).");
                    tickStage2();
                }
            } else {
                result = in.moduleBase ? in.moduleBase(narrow.c_str(), nullptr, in.user) : 0;
            }
        } else {
            result = base;
        }
    } else if (name == "NtQuerySystemInformation" || name == "ZwQuerySystemInformation") {
        // v4: dogrudan sistem bilgi sorgusu modeli (parametreler RCX RDX R8 R9).
        // v6: modelFirmwareQuery artk NTSTATUS'i DONDERIR; result'a yazilir.
        // (v5'te modelFirmwareQuery RAX'i iceriden kuruyordu ama handleBlock
        //  result=0 ile uzerine yazyordu: BUFFER_TOO_SMALL emulasyonda SUCCESS'e
        //  donuyor, emule yol sahadan sapyordu.)
        const uint64_t infoLen = reg(UC_X86_REG_R8), returnLenPtr = reg(UC_X86_REG_R9);
        const unsigned qclass = static_cast<unsigned>(a & 0xFFFFFFFFu);
        ++fwQueryCount;
        if (qclass == 0x4C) {
            result = modelFirmwareQuery(b, infoLen, returnLenPtr);
            return;   // RAX'i handleBlock result'tan kurar
        }
        if (qclass == 0 || qclass == 1 || qclass == 0x23) {
            const uint64_t bytes = std::min<uint64_t>(infoLen, 0x100);
            for (uint64_t off = 0; off + 8 <= bytes; off += 8) {
                const uint64_t zero = 0;
                if (!write(b + off, &zero, 8)) break;
            }
            if (returnLenPtr) {
                const uint32_t bytes32 = static_cast<uint32_t>(bytes);   // v5: ULONG (4 bayt)
                write(returnLenPtr, &bytes32, 4);
            }
            result = 0;
        } else {
            result = 0xC0000003ull;   // STATUS_INVALID_INFO_CLASS
        }
    } else if (name == "GetSystemFirmwareTable") {
        // v4: GetSystemFirmwareTable(Provider, TableId, Buffer, Size) modeli.
        // Emulasyonda temiz sahte tablo doner; canli surecte ayni cagri noktasi
        // HWBP ile yakalanip gercek donen tampon temizlenir.
        static const unsigned char smbios[] = {
            0x01, 0x02, 0x08, 0x00,
            0x18, 0x00, 0x00, 0x00,
            0x7F, 0x04, 0x00, 0x07,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        };
        const uint64_t buffer = reg(UC_X86_REG_R8);
        const uint64_t size32 = reg(UC_X86_REG_R9) & 0xFFFFFFFFull;
        ++fwQueryCount;
        if (fwProviderIs(static_cast<uint32_t>(a), 0x424D5352u)) {   // 'RSMB'
            const uint64_t len = sizeof(smbios);
            if (!buffer) {
                result = len;                        // gereken boyut sorgusu
            } else if (size32 >= len) {
                if (!write(buffer, smbios, static_cast<size_t>(len))) {
                    softFail("GetSystemFirmwareTable model yazimi basarisiz");
                    return;
                }
                result = len;
                // Ilk basarili firmware tablosu aninda stub cozulmustur.
                if (!fwScannerDone) scanUnicornRamForScanner();
            } else {
                result = len;                        // tampon kucukse gereken boyut
            }
        } else if (fwProviderIs(static_cast<uint32_t>(a), 0x4D524946u)) {   // 'FIRM'
            result = buffer ? 0 : 4;
        } else {
            result = 0;                              // desteklenmeyen saglayici
        }
        (void)b;
    } else if (name == "NtProtectVirtualMemory" || name == "ZwProtectVirtualMemory") {
        const uint64_t addr = qword(b), old = qword(sp + 0x28);
        MEMORY_BASIC_INFORMATION mbi{};
        uint32_t protection = 0;
        if (VirtualQueryEx(in.dbg->hProcess, reinterpret_cast<void*>(addr), &mbi, sizeof(mbi)))
            protection = mbi.Protect;
        if (!protection || !write(old, &protection, sizeof(protection))) {
            fail("koruma modeli");
            return;
        }
    } else {
        // v6: bilinen ama modellenmemis API — asama 2'de genel modelle devam
        // (kesifi oldurmek yerine); asama 1'de orijinal fail korunur.
        if (fwPhase) {
            logf("Kesif asama 2: modellenmemis API %s -> STATUS_UNSUCCESSFUL (devam).",
                 name.c_str());
            result = 0xC0000001ull;
        } else {
            fail("desteklenmeyen baslangic API'si " + name);
            return;
        }
    }
}

int DiscoveryEngine::handleCpuid(void*, void* data) {
    auto& e = *static_cast<DiscoveryEngine*>(data);
    const uint64_t pc = e.reg(UC_X86_REG_RIP);
    const unsigned leaf = static_cast<unsigned>(e.reg(UC_X86_REG_RAX));
    const unsigned bit = leaf == 1 ? 1u : leaf == 0x40000000 ? 2u : leaf == 0x40000003 ? 4u : 0u;
    unsigned char native[2] = {}, snapshot[2] = {};
    bool valid = pc >= e.base && pc - e.base + 2 <= e.size;
    if (valid)
        valid = e.rawMemRead(pc, snapshot, 2) && snapshot[0] == 0x0f && snapshot[1] == 0xa2;
    // v3: 3.8+ surumlerinde kontrol kodu calisma aninda yerinde cozulur
    // (ZwProtectVirtualMemory RW->RWX->RW uclemesi). Kesif aninda hedefteki
    // gercek baytlar henuz SIFRELI olabilir; bu durum hatadir degil, raporlanir.
    // Gercek zamanli dogrulama onHit'te (baytlar cozulmussa 0F A2) yapilir.
    bool nativeReadable = e.in.dbg->read(pc, native, 2);
    if (e.in.profileId < 380) {
        valid = valid && nativeReadable && native[0] == 0x0f && native[1] == 0xa2 &&
                memcmp(native, snapshot, 2) == 0;
    } else if (valid && (!nativeReadable || native[0] != 0x0f || native[1] != 0xa2)) {
        logf("Kesif: CPUID adresi %s hedefte henuz sifreli (yerinde cozulme bekleniyor); "
             "bayt kontrolu calisma anina birakildi.", hex64(pc).c_str());
    }
    // 3.8 ve sonrasi cikti saklamalarini cagirlar ve indeksli isleyicilere dagitir.
    // Bitlesik govde yerine gercek emule calistirmayi ve sirali yaprak yolunu dogrula.
    if (e.in.profileId >= 380) {
        const LdeInstruction ins = lde64_decode(snapshot, 2);
        valid = valid && ins.len == 2 &&
                bit == (e.leaves == 0 ? 1u : e.leaves == 1 ? 2u : e.leaves == 3 ? 4u : 0u);
    } else {
        valid = valid && e.in.handlerCheck && e.in.handlerCheck(pc, e.in.user);
    }
    if (!bit || !valid) {
        e.fail("beklenmeyen CPUID yolu");
        return 1;
    }
    if (std::find(e.found.begin(), e.found.end(), pc) == e.found.end()) e.found.push_back(pc);
    if (e.found.size() > 3) {
        e.fail("uc noktadan fazla CPUID");
        return 1;
    }
    logf("Kesif: CPUID leaf %08X @ %s bulundu (%u/3).", leaf, hex64(pc).c_str(),
         static_cast<unsigned>(e.found.size()));
    int raw[4] = {};
    kozCpuidex(raw, static_cast<int>(leaf), static_cast<int>(e.reg(UC_X86_REG_RCX)));
    if (leaf == 1) raw[2] |= static_cast<int>(0x80000000u);
    else if (leaf == 0x40000000) {
        raw[0] = std::max(raw[0], 0x40000003);
        raw[1] = 0x7263694d;
        raw[2] = 0x666f736f;
        raw[3] = 0x76482074;
    } else raw[1] |= 1;
    const int regs[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX};
    for (unsigned i = 0; i < 4; ++i) e.set(regs[i], static_cast<uint64_t>(static_cast<unsigned>(raw[i])));
    e.leaves |= bit;
    if (e.leaves == 7) {
        // v4: 3.9.4 / 3.10.1'de CPUID kabul edilse bile koruma DURMAZ; ardindan
        // NtQuerySystemInformation(0x4C) firmware/SMBIOS ve sbiedll sorgulari gelir.
        // Bu profillerde emulasyonu durdurmuyoruz; asama 2 yuruyusu basliyor.
        if (e.in.profileId == 394 || e.in.profileId == 3101) {
            if (!e.fwPhase) {
                e.fwPhase = true;
                e.fwStage2Start = GetTickCount64();   // v7: tam-kosu sinirleri icin
                logf("Kesif: CPUID asamasi tamam; asama 2 (0x4C firmware + sbiedll yolu) "
                     "izleniyor.");
            }
        } else {
            e.rawEmuStop();
        }
    }
    return 1;
}

// UC_X86_INS_SYSCALL kancasi (Unicorn 2.1.4 kaynak davranisi dogrulandi):
//  - kanca komuttan ONCE cagrilir (RIP = syscall komutunun adresi)
//  - kancanin donus tipi YOKSAYILIR (uc_cb_insn_syscall_t void'dir)
//  - kancadan sonra helper_syscall RIP'i OTOMATIK +2 ilerletir: RIP YAZILMAZ
//  - kanca aninda RAX=ssn, R10=param1, RCX=param1 (mov r10,rcx kopyalar),
//    RDX=param2, R8/R9 kalabilir
void DiscoveryEngine::handleSyscall(void* ucRaw, void* data) {
    (void)ucRaw;   // uc_cb_insn_syscall_t imzasi: ucEngine* parametresi kullanilmaz
    DiscoveryEngine& e = *static_cast<DiscoveryEngine*>(data);
    if (!e.fwPhase || !e.uc) return;      // asama 2 disinda raw syscall modellemiyoruz
    const uint64_t rip = e.reg(UC_X86_REG_RIP);
    const unsigned ssn = static_cast<unsigned>(e.reg(UC_X86_REG_RAX) & 0xFFFFFFFFu);
    const uint64_t p1 = e.reg(UC_X86_REG_R10);   // raw syscall'ta 1. parametre R10'da
    const uint64_t p2 = e.reg(UC_X86_REG_RDX);
    const uint64_t p3 = e.reg(UC_X86_REG_R8);
    const uint64_t p4 = e.reg(UC_X86_REG_R9);
    const bool isQsi = (e.ssnQsi != 0 && ssn == e.ssnQsi) ||
                       (e.ssnQsi == 0 && (p1 & 0xFFFFFFFFull) == 0x4C);
    if (!isQsi) {
        logf("Kesif asama 2: bilinmeyen raw syscall ssn=%08X @ %s -> STATUS_NOT_IMPLEMENTED.",
             ssn, hex64(rip).c_str());
        e.set(UC_X86_REG_RAX, 0xC0000002ull);   // STATUS_NOT_IMPLEMENTED ile ilerle
        return;
    }
    const unsigned qclass = static_cast<unsigned>(p1 & 0xFFFFFFFFu);
    logf("Kesif asama 2: raw NtQuerySystemInformation sinif=%08X @ %s.", qclass,
         hex64(rip).c_str());
    if (qclass == 0x4C) {
        // v5: goruntu ici TUM 0x4C syscall noktalarini topla (sahada ayni zincirin
        // tekrar cagrisi IKINCI noktadan geldi; v4 yalniz ilkini kancaliyordu).
        if (rip >= e.base && rip - e.base < e.size) {
            if (!e.fwSyscallSite) e.fwSyscallSite = rip;             // goruntu ici syscall komutu: canli BP adresi
            if (e.fwSyscallSites.size() < 4 &&
                std::find(e.fwSyscallSites.begin(), e.fwSyscallSites.end(), rip) ==
                    e.fwSyscallSites.end()) {
                e.fwSyscallSites.push_back(rip);
                if (e.fwSyscallSites.size() > 1)
                    logf("Kesif asama 2: ek 0x4C cagri noktasi kaydedildi: %s (toplam %u).",
                         hex64(rip).c_str(),
                         static_cast<unsigned>(e.fwSyscallSites.size()));
            }
        }
        ++e.fwQueryCount;
        e.recordDispatcher(rip);                     // v7: sabit cagiriciyi de kaydet
        // v7: modelin dondurdugu NTSTATUS gercekten uygula (v6'da dondurulen
        // deger atiliyor ve RAX eski SSN'de kaliyordu).
        e.set(UC_X86_REG_RAX, e.modelFirmwareQuery(p2, p3, p4));
        e.tickStage2();
        return;
    }
    // Diger bilinen zararsiz siniflar (0 temel bilgi, 1 performans, 0x23 kernel
    // hata ayiklayici bilgisi): sifir dolgulu basari donduruveriyoruz.
    if (qclass == 0 || qclass == 1 || qclass == 0x23) {
        const uint64_t bytes = std::min<uint64_t>(p3, 0x100);
        for (uint64_t off = 0; off + 8 <= bytes; off += 8) {
            const uint64_t zero = 0;
            if (!e.write(p2 + off, &zero, 8)) break;
        }
        if (p4) {
            const uint32_t bytes32 = static_cast<uint32_t>(bytes);   // v5: ULONG (4 bayt)
            e.write(p4, &bytes32, 4);
        }
        e.set(UC_X86_REG_RAX, 0);
        return;
    }
    logf("Kesif asama 2: bilinmeyen NtQSI sinif=%08X -> STATUS_INVALID_INFO_CLASS.", qclass);
    e.set(UC_X86_REG_RAX, 0xC0000003ull);
}

// v7: 0x4C raw syscall aninda gadget'a aktarimi yapan SABIT cagiriciyi coz.
// Gadget'a bir CALL ile gelindiyse [RSP] cagri komutunun hemen sonrasidir;
// komut donus adresinden geriye dogru cozulur (kvmBackwardCall).
void DiscoveryEngine::recordDispatcher(uint64_t gadget) {
    const uint64_t sp = reg(UC_X86_REG_RSP);
    const uint64_t ret = qword(sp);          // gadget anindaki [RSP]
    if (!ret) return;
    if (ret >= base && ret - base < size) {
        if (std::find(fwDispatchReturns.begin(), fwDispatchReturns.end(), ret) ==
                fwDispatchReturns.end() &&
            fwDispatchReturns.size() < 8)
            fwDispatchReturns.push_back(ret);
        const unsigned back = 16;
        const uint64_t start = ret - back;
        unsigned char window[16] = {};
        if (!read(start, window, back)) return;
        KvmDisp d;
        if (kvmBackwardCall(window, back, start, gadget, &d)) {
            for (const auto& x : fwDispatchers)
                if (x.addr == d.addr) return;   // dedup
            if (fwDispatchers.size() < 8) {
                fwDispatchers.push_back({d.addr, d.len, d.isJmp});
                logf("Kesif asama 2: 0x4C cagrisinin SABIT cagiricisi kaydedildi: %s "
                     "(%s, donus %s, gadget %s).", hex64(d.addr).c_str(),
                     d.isJmp ? "jmp" : "call", hex64(ret).c_str(), hex64(gadget).c_str());
            }
        } else {
            logf("Kesif asama 2: 0x4C gadget donus adresi %s; cagri komutu cozumlenemedi "
                 "(inline/serbest gecis — gadget tabanli yedek devrede).", hex64(ret).c_str());
        }
    } else {
        vlogf("Kesif asama 2: 0x4C gadget [RSP]=%s (goruntu disi; dispatcher yok).",
              hex64(ret).c_str());
    }
}

// v7: asama 2'yi bilincli olarak sonlandir (emulasyonu durdur, kesif basarili kalir).
void DiscoveryEngine::endStage2(const char* why) {
    if (fwEnded) return;
    fwEnded = true;
    logf("Kesif asama 2: %s; emulasyon durduruluyor (toplanan: %u sabit cagirici, "
         "%u gadget, basarili 0x4C=%s).", why,
         static_cast<unsigned>(fwDispatchers.size()),
         static_cast<unsigned>(fwSyscallSites.size()), fwSuccessSeen ? "evet" : "hayir");
    if (uc) rawEmuStop();
}

// v7: asama 2 tam-kosu sinirlarini kontrol et: basarili 0x4C sonrasi yeterli
// veri toplandiysa ya da duvar saati siniri asildiysa emulasyonu durdur.
void DiscoveryEngine::tickStage2() {
    if (!fwPhase || fwEnded || !in.fullRun) return;
    if (!fwStage2Start) fwStage2Start = GetTickCount64();
    const uint64_t now = GetTickCount64();
    if (fwSuccessSeen && fwQueryCount - fwQueriesAtSuccess >= 6) {
        endStage2("basarili 0x4C sonrasi yeterli veri toplandi");
        return;
    }
    if (fwSuccessSeen && now - fwStage2Start > 45000) {
        endStage2("asama 2 zaman siniri (basari sonrasi)");
        return;
    }
    if (!fwSuccessSeen && now - fwStage2Start > 90000) {
        endStage2("basarili 0x4C gorulmedi; asama 2 zaman siniri");
        return;
    }
    if (fwQueryCount > 48) {
        endStage2("0x4C sorgu siniri asildi");
        return;
    }
}

// v5: SystemFirmwareTableInformation (sinif 0x4C) emulasyon modeli.
// GERCEK duzen (wdm.h SYSTEM_FIRMWARE_TABLE_INFORMATION):
//   +0x00 Provider ('RSMB'/'FIRM'/'ACPI'...)  +0x04 Action (1=Get)
//   +0x08 TableID (ACPI icin tablo FOURCC'si)  +0x0C TableBufferLength (KAPASITE)
//   +0x10 INLINE veri
// Kernel giris yapisini DEGISTIRMEZ; donen boyut yalnizca *ReturnLength'e
// yazilir (baslik dahil). v4'un "+0x08 kapasite / +0x0C donen uzunluk" inanci
// YANLISTI (sahadan kanit: canli 394 kosusunda +0x08=TableID=ACPI FOURCC
// okunup 128 KB 'kapasite' sanildi). Bu yanlislk emulasyonda surekli
// BUFFER_TOO_SMALL dongusu uretiyordu; v5'te duzeltildi.
// v6: NTSTATUS doner (v5'te RAX'i iceriden kurup handleBlock'un result=0
// yazimiyla eziliyordu: BUFFER_TOO_SMALL emulasyonda SUCCESS gorunuyordu).
// Amac: kucuk, TEMIZ (VM dizgisi icermez) tablolar dondurup emulasyonun
// sbiedll asamasina kadar ilerlemesini saglamak.
uint64_t DiscoveryEngine::modelFirmwareQuery(uint64_t infoAddr, uint64_t infoLen,
                                             uint64_t returnLenPtr) {
    if (!infoAddr) {
        return 0xC0000003ull;   // STATUS_INVALID_INFO_CLASS
    }
    // Sahte temiz RSMB (ham SMBIOS) blogu: kullanilan cagri yontemi + SMBIOS 2.8
    // basligi + tek bir 127 (End of Table) yapisindan olusan gecerli tablo.
    static const unsigned char smbios[] = {
        0x01, 0x02, 0x08, 0x00,             // UsedCalling=1, Major=2, Minor=8, DmiRev=0
        0x18, 0x00, 0x00, 0x00,             // Length = 0x18 (tablo 24 bayt)
        0x7F, 0x04, 0x00, 0x07,             // Tip 127 (End of Table), uzunluk 4, handle 0x700
        0x00, 0x00, 0x00, 0x00,             // bos dizgi alani + tablo sonlandirici
        0x00, 0x00, 0x00, 0x00,             // (dolguya gore 24 bayta tamamla)
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    static const unsigned char firmEmpty[] = {0x00, 0x00, 0x00, 0x00};
    // v5: temiz FACP (ACPI) tablosu — sahadaki 394 kosusunda VMP 'ACPI' saglayicisi
    // ile sorgu yapiyordu; OEMID/OEM TableID alanlari notr tutulur.
    static const unsigned char facp[0x84] = {
        'F','A','C','P', 0x84,0x00,0x00,0x00,     // imza + uzunluk
        0x01, 0x00,                                // revizyon + checksum
        'G','E','N','U','I','N',                  // OEMID (6)
        'P','C','A','T','B','L',' ',' ',           // OEM Table ID (8)
    };                                            // gerisi sifir
    uint32_t provider = 0, action = 0, tableID = 0, capacity = 0;
    read(infoAddr + 0x00, &provider, 4);
    read(infoAddr + 0x04, &action, 4);
    read(infoAddr + 0x08, &tableID, 4);
    read(infoAddr + 0x0C, &capacity, 4);
    const unsigned char* blob = smbios;
    const char* blobName = "RSMB";
    uint32_t blobLen = 0;
    if (fwProviderIs(provider, 0x424D5352u)) {           // 'RSMB'
        blob = smbios;
        blobName = "RSMB";
        blobLen = sizeof(smbios);
    } else if (fwProviderIs(provider, 0x4D524946u)) {     // 'FIRM'
        blob = firmEmpty;
        blobName = "FIRM";
        blobLen = sizeof(firmEmpty);
    } else if (fwProviderIs(provider, 0x49504341u)) {     // 'ACPI' (v5)
        blob = facp;
        blobName = "ACPI";
        blobLen = sizeof(facp);
    } else {
        logf("Kesif asama 2: desteklenmeyen firmware saglayicisi %08X.", provider);
        if (returnLenPtr) {
            const uint32_t zero32 = 0;                       // v5: ULONG (4 bayt)
            write(returnLenPtr, &zero32, 4);
        }
        return 0xC0000001ull;   // STATUS_UNSUCCESSFUL
    }
    const uint64_t needed = 0x10ull + blobLen;
    if (capacity < blobLen || infoLen < needed) {
        // Kapasite yetersiz: kernel yapiya DOKUNMAZ; gereken uzunluk *ReturnLength'e
        // yazilir (baslik dahil). (Canlida kernelbase once boyle sorgular.)
        if (returnLenPtr) {
            const uint32_t needed32 = static_cast<uint32_t>(needed);   // v5: ULONG (4 bayt)
            write(returnLenPtr, &needed32, 4);
        }
        logf("Kesif asama 2: 0x4C sorgusu tampon kucuk; gereken %llu bayt istendi.",
             static_cast<unsigned long long>(needed));
        return 0xC0000023ull;    // STATUS_BUFFER_TOO_SMALL
    }
    if (action != 0) {                        // Get: inline veriyi yapinin +0x10'una yaz
        if (!write(infoAddr + 0x10, blob, blobLen)) {
            softFail("0x4C model yazimi basarisiz");
            return 0xC0000001ull;
        }
    }
    // Donen boyut *ReturnLength'te (baslik dahil); +0x08 (TableID) ve +0x0C
    // (kapasite) kernel tarafindan degistirilmez — gercek cekirdek boyle yapar.
    if (returnLenPtr) {
        const uint32_t needed32 = static_cast<uint32_t>(needed);   // v5: ULONG (4 bayt)
        write(returnLenPtr, &needed32, 4);
    }
    logf("Kesif asama 2: temiz sahte %s tamponu dondu (%u bayt).", blobName, blobLen);
    // v7: emulasyonda basarili (STATUS_SUCCESS) 0x4C goruldu — sahadaki
    // kritik yeniden-sorgu adiminin emule karsiligi.
    if (!fwSuccessSeen) {
        fwSuccessSeen = true;
        fwQueriesAtSuccess = fwQueryCount;
    }
    // Ilk basarili 0x4C aninda stub cozulmus olmali: firmware tarayici imzasini
    // Unicorn'un COZULMUS RAM anlik goruntusunde ara.
    if (!fwScannerDone) scanUnicornRamForScanner();
    return 0;                                  // STATUS_SUCCESS
}

// v4: Unicorn RAM'inin anlik goruntusunu tek cekimde okuyup VMP firmware
// tarayicisinin 8-dizgili karsilastirma imzasini ara (kozvm.cpp geri cagrisi).
bool DiscoveryEngine::scanUnicornRamForScanner() {
    fwScannerDone = true;
    if (!in.firmwareCheck || !base || !size) return false;
    if (size > 128ull * 1024 * 1024) return false;
    std::vector<unsigned char> buf(static_cast<size_t>(size));
    if (!rawMemRead(base, buf.data(), static_cast<size_t>(size))) {
        logf("Kesif asama 2: cozulmus RAM anlik goruntusu okunamadi (tarama atlandi).");
        return false;
    }
    unsigned hits = 0;
    uint64_t where = 0;
    const size_t n = buf.size();
    for (size_t j = 0; j + 1 < n; ++j) {
        if (buf[j] != 0x48 || buf[j + 1] != 0x89) continue;
        const unsigned window = static_cast<unsigned>(n - j < 1400 ? n - j : 1400);
        if (in.firmwareCheck(&buf[j], window, in.profileId, in.user)) {
            ++hits;
            if (hits == 1) where = base + j;
            if (hits > 4) break;
        }
    }
    if (hits == 1) {
        fwScanner = where;
        logf("Kesif asama 2: firmware tarayici imzasi cozulmus bellekte bulundu: %s.",
             hex64(where).c_str());
    } else if (hits == 0) {
        logf("Kesif asama 2: firmware tarayici imzasi cozulmus bellekte de yok "
            "(temizleme kancasina guvenilecek).");
    } else {
        logf("Kesif asama 2: %u tarayici adayi bulundu; belirsizlik yuzunden imza "
             "kancasi kurulmayacak (0x4C temizligi devrede).", hits);
    }
    return hits == 1;
}

bool DiscoveryEngine::run(std::vector<uint64_t>& output, const DiscoveryInput& input) {
    in = input;
    if (!load()) return false;
    base = in.dbg->imageBase;
    size = in.dbg->imageSize;
    if (!base || !size || size > 128ull * 1024 * 1024) {
        error = "goruntu boyutu kesif siniri disinda";
        return false;
    }
    // v4: canli ntdll!NtQuerySystemInformation stub baytlarindan SSN cikar.
    // Win10/11 ve Wine 10 ntdll stub duzeni: 4C 8B D1 B8 <ssn32> (mov r10,rcx;
    // mov eax,ssn; ...) ya da eski duzen B8 <ssn32>. Iki desen de denenir.
    if (in.resolveApi) {
        uint64_t qsi = in.resolveApi("NtQuerySystemInformation", in.user);
        if (!qsi) qsi = in.resolveApi("ZwQuerySystemInformation", in.user);
        if (qsi) {
            unsigned char stub[8] = {};
            if (in.dbg->read(qsi, stub, sizeof(stub))) {
                if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
                    memcpy(&ssnQsi, stub + 4, 4);
                else if (stub[0] == 0xB8)
                    memcpy(&ssnQsi, stub + 1, 4);
            }
        }
    }
    vlogf("Kesif: NtQuerySystemInformation SSN=%08X (%s).", ssnQsi,
          ssnQsi ? "stub'tan cikarildi" : "cikarilamadi; raw syscall 0x4C parametresiyle taninacak");
    for (uint64_t p = base; p < base + size; p += 4096)
        if (!page(p)) return false;
    // Gecerli baglamdan tum genel amacli kayitlari tasi.
    const CONTEXT& c = in.live->ctx;
    const int emu[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                       UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
                       UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                       UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
    const uint64_t live[] = {c.Rax, c.Rbx, c.Rcx, c.Rdx, c.Rsi, c.Rdi, c.Rbp, c.Rsp,
                             c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15};
    for (unsigned i = 0; i < 16; ++i) set(emu[i], live[i]);
    set(UC_X86_REG_RIP, c.Rip);
    set(UC_X86_REG_EFLAGS, c.EFlags & ~uint64_t(0x10100));
    set(UC_X86_REG_GS_BASE, in.teb);
    // Modellenmis API adresleri: kernel32 -> kernelbase -> ntdll (forwarder'lar izlenir).
    // v4: asama 2 yuruyusu icin firmware/sbiedll yolunun API'leri de modellendi
    // (Wine relay dogrulamasi: VMP 3.9.4 GetSystemFirmwareTable('RSMB') ->
    //  NtQuerySystemInformation(0x4C) ve GetModuleHandleW(ntdll) cagriyor).
    static const char* names[] = {"LocalAlloc", "RtlAllocateHeap", "NtOpenSection", "ZwOpenSection",
                                  "NtMapViewOfSection", "ZwMapViewOfSection", "NtUnmapViewOfSection",
                                  "ZwUnmapViewOfSection", "NtClose", "ZwClose", "GetModuleHandleA",
                                  "NtProtectVirtualMemory", "ZwProtectVirtualMemory",
                                  "GetModuleHandleW", "GetSystemFirmwareTable",
                                  "NtQuerySystemInformation", "ZwQuerySystemInformation",
                                  // v7: asama 2 tam kosusu icin ek modeller
                                  "HeapAlloc", "HeapReAlloc", "HeapFree", "HeapSize",
                                  "GlobalAlloc", "GlobalFree", "GlobalSize", "LocalFree",
                                  "VirtualAlloc", "VirtualFree", "VirtualProtect",
                                  "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory",
                                  "NtFreeVirtualMemory", "ZwFreeVirtualMemory",
                                  "RtlAllocateHeap", "RtlFreeHeap", "RtlSizeHeap",
                                  "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
                                  "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThreadId",
                                  "RtlGetVersion", "ExitProcess", "RtlExitUserProcess",
                                  "TerminateProcess"};
    if (in.resolveApi)
        for (const char* n : names) {
            const uint64_t address = in.resolveApi(n, in.user);
            if (address) apis[address] = n;
        }
    uc_hook h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0;
    if (reinterpret_cast<uc_hook_add_fn>(fHookAdd)(uc, &h1, UC_HOOK_MEM_UNMAPPED,
            reinterpret_cast<void*>(handleMissing), this, 1, 0) != UC_ERR_OK ||
        reinterpret_cast<uc_hook_add_fn>(fHookAdd)(uc, &h2, UC_HOOK_BLOCK,
            reinterpret_cast<void*>(handleBlock), this, 0, base - 1) != UC_ERR_OK ||
        reinterpret_cast<uc_hook_add_fn>(fHookAdd)(uc, &h4, UC_HOOK_BLOCK,
            reinterpret_cast<void*>(handleBlock), this, base + size, ~uint64_t(0)) != UC_ERR_OK ||
        reinterpret_cast<uc_hook_add_fn>(fHookAdd)(uc, &h3, UC_HOOK_INSN,
            reinterpret_cast<void*>(handleCpuid), this, 1, 0, UC_X86_INS_CPUID) != UC_ERR_OK ||
        reinterpret_cast<uc_hook_add_fn>(fHookAdd)(uc, &h5, UC_HOOK_INSN,
            reinterpret_cast<void*>(handleSyscall), this, 1, 0, UC_X86_INS_SYSCALL) != UC_ERR_OK) {
        error = "emulator kancalari";
        return false;
    }
    // v3 butceler: 3.8+ yerinde cozulme milyarlarca komut kosturabilir.
    // Komut sayisi siniri kaldirildi (0 = sinirsiz); gercek butce zaman asimi.
    // INI'den DiscoveryTimeoutMs gelirse o kullanilir.
    const bool modern = in.profileId >= 380;
    uint64_t timeoutMs = in.timeoutMs;
    if (!timeoutMs)
        timeoutMs = in.profileId == 3101 ? 600000ull : modern ? 300000ull : 60000ull;
    const uint64_t count = modern ? 0ull : 100000000ull;
    logf("Kesif butcesi: %s ms, komut limiti %s.",
         std::to_string(timeoutMs).c_str(), modern ? "sinirsiz" : "100M");
    const uint64_t started = GetTickCount64();
    const int result = reinterpret_cast<uc_emu_start_fn>(fEmuStart)(uc, c.Rip, 0,
                                                                    timeoutMs * 1000ull, count);
    logf("Kesif emulasyonu %llu ms surdu (uc=%d, RIP=%s, yaprak=%u, adet=%u).",
         static_cast<unsigned long long>(GetTickCount64() - started), result,
         hex64(reg(UC_X86_REG_RIP)).c_str(), leaves, static_cast<unsigned>(found.size()));
    // v4: asama 1 basarisi (leaves==7 + CPUID noktalari) yeterli; asama 2 zaman
    // asimi veya yumusak hatayla bitse de kesif BASARILI sayilir ve ek bilgiler
    // (0x4C cagri noktasi, cozulmus tarayici, sbiedll) elden geldigince iletilir.
    if (leaves != 7 || !error.empty()) {
        if (error.empty())
            error = "kesif butcesi/hata " + std::to_string(result) + " @ " + hex64(reg(UC_X86_REG_RIP)) +
                    " yapraklar=" + std::to_string(leaves);
        return false;
    }
    if (fwPhase) {
        if (result != UC_ERR_OK && fwNote.empty())
            fwNote = "asama 2 butce/hata kodu " + std::to_string(result);
        logf("Kesif asama 2 ozeti: 0x4C sorgusu=%u, API noktasi=%s, raw syscall=%s, "
             "tarayici=%s, sbiedll=%s (%s).",
             static_cast<unsigned>(fwQueryCount), fwApiSite ? hex64(fwApiSite).c_str() : "yok",
             fwSyscallSite ? hex64(fwSyscallSite).c_str() : "yok",
             fwScanner ? hex64(fwScanner).c_str() : "yok",
             sbiedllSeen ? "goruldu" : "gorulmedi",
             fwNote.empty() ? "temiz bitti" : fwNote.c_str());
    }
    output = found;
    return true;
}

DiscoveryEngine::~DiscoveryEngine() {
    if (uc) reinterpret_cast<uc_close_fn>(fClose)(uc);
    if (library) FreeLibrary(static_cast<HMODULE>(library));
}
