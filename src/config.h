// KozVM Standalone - ayar dosyasi (INI)
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include <string>
#include <cstdint>

struct Config {
    int      profile = 331;        // 331|340|350|360|380|394|3101
    bool     cpuidOption = true;   // CPUID uyumlulugu
    bool     firmwareOption = true;// firmware tarayici (yalniz 394/3101)
    bool     moduleOption = true;  // sbiedll sorgusu   (yalniz 394/3101)
    bool     smbiosSanitize = true; // v4: NtQSI(0x4C) firmware/SMBIOS tampon temizligi (394/3101)
    bool     hideDebugger = true;  // PEB.BeingDebugged / NtGlobalFlag temizligi
    bool     detachAfterBypass = false; // baypas bitince debugger ayrisin (varsayilan KAPALI)
    bool     autoStart = true;     // acilista otomatik kurulum (x64dbg 'AutoArm' karsiligi)
    bool     firmwareRetry = true; // Standalone genisletmesi: firmware imzasi giriste yoksa CPUID asamalarinda tekrar ara
    bool     verboseLog = true;    // her debug olayini log dosyasina yaz (teshis)
    int      discoveryTimeoutMs = 0; // 0 = profil varsayilani (>=380: 300s, 3101: 600s, diger: 60s)
    bool     dispatcherHook = true; // v7: 0x4C sabit cagirici (dispatcher) kancasi
    bool     stage2FullRun = true;  // v7: kesif asama 2 sbiedll sonrasina kadar tam kosulur

    std::wstring path() const;      // exe yanindaki INI yolu
    void load();
    void save() const;
};
