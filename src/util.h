// KozVM Standalone - ortak yardimcilar (log, hex)
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include <string>
#include <cstdint>

// Konsola "[KozVM] ..." yazar ve exe yanindaki KozVM-Standalone.log'a ekler.
// Log dosyasi satirlari "HH:MM:SS.mmm " zaman damgasiyla baslar.
void logf(const char* fmt, ...);
// VerboseLog=1 iken ayni sekilde yazar (telemetri); degilse sessiz.
void vlogf(const char* fmt, ...);
// VerboseLog bayragini main ayarlar; 0 = telemetri kapali.
extern int g_verboseLog;
// Tek sinifli guvenli log (kaynaktan dogrudan cagrilir).
std::string hex64(uint64_t x);

// v4: MSVC __cpuidex'in MinGW/Zig derleyicilerinde bulunmayan karsiligi.
// Gercek MSVC intrinsic'i kullanir; digerlerinde satir ici cpuid asm'i.
static inline void kozCpuidex(int raw[4], int leaf, int subLeaf) {
#if defined(_MSC_VER) && !defined(__clang__)
    __cpuidex(raw, leaf, subLeaf);
#else
    __asm__ volatile ("cpuid"
                     : "=a"(raw[0]), "=b"(raw[1]), "=c"(raw[2]), "=d"(raw[3])
                     : "a"(leaf), "c"(subLeaf));
#endif
}
