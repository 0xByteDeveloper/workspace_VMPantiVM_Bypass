// KozVM Standalone - hedef surecte uzak cozumleme (modul listesi, export tablolari)
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "remote.h"
#include "debugger.h"
#include <tlhelp32.h>
#include <cstring>
#include <algorithm>

namespace {

std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
    });
    return s;
}

// PEB uzerinden InLoadOrderModuleList yuruyusu. peb adresi 0 ise basarisiz.
// x64 LDR_DATA_TABLE_ENTRY: +0x30 DllBase, +0x40 SizeOfImage, +0x58 BaseDllName
std::vector<RemoteModule> modulesFromPeb(const Debuggee& dbg, uint64_t peb) {
    std::vector<RemoteModule> out;
    if (!peb) return out;
    uint64_t ldr = 0;
    if (!dbg.read(peb + 0x18, &ldr, sizeof(ldr)) || !ldr) return out; // PEB.Ldr
    const uint64_t head = ldr + 0x10; // InLoadOrderModuleList
    uint64_t link = 0;
    if (!dbg.read(head, &link, sizeof(link)) || !link) return out;
    for (unsigned i = 0; i < 512 && link != head; ++i) {
        uint64_t dllBase = 0, next = 0;
        uint32_t sizeOfImage = 0;
        struct US { uint16_t len, max; uint32_t pad; uint64_t buf; } us{};
        if (!dbg.read(link + 0x30, &dllBase, 8) ||
            !dbg.read(link + 0x40, &sizeOfImage, 4) ||
            !dbg.read(link + 0x58, &us, sizeof(us)) ||
            !dbg.read(link, &next, 8)) break;
        if (dllBase && sizeOfImage && us.len && us.len < 1024 && us.buf && (us.len % 2) == 0) {
            std::vector<wchar_t> buf(us.len / 2 + 1, 0);
            if (dbg.read(us.buf, buf.data(), us.len)) {
                RemoteModule m;
                m.name = lower(buf.data());
                m.base = dllBase;
                m.size = sizeOfImage;
                out.push_back(m);
            }
        }
        link = next;
    }
    return out;
}

std::vector<RemoteModule> modulesFromToolhelp(const Debuggee& dbg) {
    std::vector<RemoteModule> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, dbg.pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            RemoteModule m;
            m.name = lower(me.szModule);
            m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            m.size = me.modBaseSize;
            out.push_back(m);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

// Export tablosunda isim ara; forwarder ise "modul.api" dizgesini ayristirip dondur.
struct ExportResult {
    uint64_t address = 0;
    std::string forwarder; // bos degilse forwarder hedefi
};

ExportResult findExport(const Debuggee& dbg, uint64_t moduleBase, const char* apiName) {
    ExportResult r;
    unsigned char head[0x400] = {};
    if (!dbg.read(moduleBase, head, sizeof(head))) return r;
    IMAGE_DOS_HEADER dos{};
    memcpy(&dos, head, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<uint64_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > 0x100000) return r;
    IMAGE_NT_HEADERS64 nt{};
    if (!dbg.read(moduleBase + dos.e_lfanew, &nt, sizeof(nt))) return r;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return r;
    const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return r;
    const uint64_t dirStart = moduleBase + dir.VirtualAddress;
    const uint64_t dirEnd = dirStart + dir.Size;
    IMAGE_EXPORT_DIRECTORY ed{};
    if (!dbg.read(dirStart, &ed, sizeof(ed))) return r;
    if (!ed.NumberOfNames || ed.NumberOfNames > 0x100000) return r;
    // Isim dizisi cok buyukse parca parca tara (bellek dostu).
    const uint32_t names = ed.NumberOfNames;
    std::vector<uint32_t> rvas(names);
    if (!dbg.read(moduleBase + ed.AddressOfNames, rvas.data(), names * sizeof(uint32_t))) return r;
    // Ikili arama icin once butun isimleri okumak yerine sirali tarama yeterli degil;
    // isimler tabloda alfabetik sirali oldugundan ikili arama kullan.
    uint32_t lo = 0, hi = names - 1;
    bool found = false;
    uint32_t hit = 0;
    while (true) {
        const uint32_t mid = lo + ((hi - lo) / 2);
        char midName[128] = {};
        dbg.read(moduleBase + rvas[mid], midName, sizeof(midName) - 1);
        const int cmp = strcmp(midName, apiName);
        if (cmp == 0) { found = true; hit = mid; break; }
        if (lo >= hi) break;
        if (cmp < 0) lo = mid + 1;
        else { if (mid == 0) break; hi = mid - 1; }
        if (lo > hi) break;
    }
    if (!found) return r;
    std::vector<uint16_t> ords(1);
    if (!dbg.read(moduleBase + ed.AddressOfNameOrdinals + hit * sizeof(uint16_t), ords.data(), sizeof(uint16_t)))
        return r;
    uint32_t funcRva = 0;
    if (!dbg.read(moduleBase + ed.AddressOfFunctions + ords[0] * sizeof(uint32_t), &funcRva, sizeof(funcRva)))
        return r;
    const uint64_t funcAddr = moduleBase + funcRva;
    // Forwarder: islev RVA'si export dizini icinde kalirsa isim dizgisidir.
    if (funcAddr >= dirStart && funcAddr < dirEnd) {
        char fwd[512] = {};
        if (dbg.read(funcAddr, fwd, sizeof(fwd) - 1) && fwd[0]) {
            r.forwarder = fwd;
            return r;
        }
    }
    r.address = funcAddr;
    return r;
}

uint64_t resolveWithForwarders(const Debuggee& dbg, const std::vector<RemoteModule>& modules,
                                const std::wstring& moduleName, const std::string& apiName, int depth);

uint64_t resolveForwarder(const Debuggee& dbg, const std::vector<RemoteModule>& modules,
                          const std::string& forwarder, int depth) {
    if (depth > 4) return 0;
    // "kernelbase.LocalAlloc" veya "ntdll.RtlxUnicodeString" ya da "modul.#42"
    const std::size_t dot = forwarder.find('.');
    if (dot == std::string::npos || dot == 0) return 0;
    std::string mod = forwarder.substr(0, dot);
    std::string api = forwarder.substr(dot + 1);
    std::transform(mod.begin(), mod.end(), mod.begin(), [](char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    });
    if (!api.empty() && api[0] == '#') { // ordinal forwarder: cok nadir, desteklenmez
        return 0;
    }
    std::wstring wmod(mod.begin(), mod.end());
    wmod = lower(wmod);
    // v4 duzeltmesi: eski kosul 'iCINDE .dll varsa' anlamina geliyordu; amaclar
    // 'SONUNDA .dll yoksa ekle'ydi. Son 4 karakter kontrolu dogrusu budur.
    if (wmod.size() < 4 || wmod.rfind(L".dll") != wmod.size() - 4) wmod += L".dll";
    return resolveWithForwarders(dbg, modules, wmod, api, depth + 1);
}

uint64_t resolveWithForwarders(const Debuggee& dbg, const std::vector<RemoteModule>& modules,
                               const std::wstring& moduleName, const std::string& apiName, int depth) {
    if (depth > 4) return 0;
    for (const auto& m : modules) {
        const bool nameOk = m.name == moduleName || m.name == moduleName + L".dll" ||
                            m.name + L".dll" == moduleName;
        if (!nameOk) continue;
        const ExportResult r = findExport(dbg, m.base, apiName.c_str());
        if (!r.forwarder.empty())
            return resolveForwarder(dbg, modules, r.forwarder, depth);
        if (r.address) return r.address;
        return 0;
    }
    return 0;
}

} // namespace

std::vector<RemoteModule> remoteModules(const Debuggee& dbg) {
    std::vector<RemoteModule> out = modulesFromPeb(dbg, dbg.pebAddress);
    if (out.empty()) out = modulesFromToolhelp(dbg);
    return out;
}

uint64_t remoteExport(const Debuggee& dbg, const std::vector<std::wstring>& moduleNames,
                      const char* apiName) {
    const std::vector<RemoteModule> modules = remoteModules(dbg);
    for (const auto& mn : moduleNames) {
        const uint64_t addr = resolveWithForwarders(dbg, modules, lower(mn), apiName, 0);
        if (addr) return addr;
    }
    return 0;
}

uint64_t remoteModuleExport(const Debuggee& dbg, const wchar_t* moduleName, const char* apiName) {
    const std::vector<RemoteModule> modules = remoteModules(dbg);
    return resolveWithForwarders(dbg, modules, lower(moduleName), apiName, 0);
}

// v6: adres -> (modul, export) geri cozumu. Export tablosundaki islevlerden
// RVA'si (adres - modul tabani) en buyuk olup adresi asmayan secelir: adres
// bir islev girisi degilse bile en kapsayan islevi verir.
bool remoteExportByAddress(const Debuggee& dbg, uint64_t address,
                           char* modOut, size_t modCap, char* apiOut, size_t apiCap) {
    if (!modOut || !modCap || !apiOut || !apiCap) return false;
    modOut[0] = apiOut[0] = '\0';
    if (!address) return false;
    const std::vector<RemoteModule> modules = remoteModules(dbg);
    for (const auto& m : modules) {
        if (address < m.base || address - m.base >= m.size) continue;
        const uint64_t rva = address - m.base;
        // Modul basligini oku, export dizinini cek
        IMAGE_DOS_HEADER dos{};
        if (!dbg.read(m.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew <= 0)
            return false;
        IMAGE_NT_HEADERS64 nt{};
        if (!dbg.read(m.base + dos.e_lfanew, &nt, sizeof(nt)) ||
            nt.Signature != IMAGE_NT_SIGNATURE)
            return false;
        const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dir.VirtualAddress || !dir.Size) return false;
        IMAGE_EXPORT_DIRECTORY ed{};
        if (!dbg.read(m.base + dir.VirtualAddress, &ed, sizeof(ed)) || !ed.NumberOfFunctions)
            return false;
        const uint32_t funcs = ed.NumberOfFunctions;
        if (funcs > 0x100000) return false;
        std::vector<uint32_t> frvas(funcs);
        if (!dbg.read(m.base + ed.AddressOfFunctions, frvas.data(), funcs * sizeof(uint32_t)))
            return false;
        uint32_t best = 0;   // en yakin kucuk RVA'li gercek (0 olmayan) islev
        for (uint32_t i = 0; i < funcs; ++i)
            if (frvas[i] && frvas[i] <= rva && frvas[i] > best) best = frvas[i];
        if (!best) return false;
        // Isim: ordinalesi best olan islevi isim tablosundan bul (tek gecis).
        const uint32_t names = ed.NumberOfNames;
        if (!names) return false;
        std::vector<uint32_t> nrvas(names);
        if (!dbg.read(m.base + ed.AddressOfNames, nrvas.data(), names * sizeof(uint32_t)))
            return false;
        std::vector<uint16_t> ords(names);
        if (!dbg.read(m.base + ed.AddressOfNameOrdinals, ords.data(), names * sizeof(uint16_t)))
            return false;
        for (uint32_t i = 0; i < names; ++i) {
            if (ords[i] < funcs && frvas[ords[i]] == best) {
                char name[160] = {};
                if (dbg.read(m.base + nrvas[i], name, sizeof(name) - 1) && name[0]) {
                    const char* dot = strrchr(name, '.');   // "ntdll.9F2" benzeri ordinal isim olabilir
                    if (dot && dot != name && dot[1] >= '0' && dot[1] <= '9')
                        return false;                      // ordinal isim: modellenemez, bilinmez say
                    strncpy(apiOut, name, apiCap - 1);
                    apiOut[apiCap - 1] = '\0';
                    // Modul adindan .dll uzantisini at (kernelbase.dll -> kernelbase)
                    std::wstring bare = m.name;
                    if (bare.size() > 4 && bare.rfind(L".dll") == bare.size() - 4)
                        bare.resize(bare.size() - 4);
                    std::string narrow;
                    for (wchar_t ch : bare) {
                        if (!ch) break;
                        narrow.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
                    }
                    strncpy(modOut, narrow.c_str(), modCap - 1);
                    modOut[modCap - 1] = '\0';
                    return true;
                }
                return false;
            }
        }
        return false;
    }
    return false;
}
