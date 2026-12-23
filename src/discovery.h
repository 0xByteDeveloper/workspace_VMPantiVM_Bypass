// KozVM Standalone - Unicorn tabanli izole CPUID kesif motoru
// Orijinal src/cpuid_discovery.h (Ivan Kozlovsky, GPLv2) tasi.
// unicorn.dll 2.1.4 dinamik yuklenir; bulunamazsa arayan taraf statik taramaya duser.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include "debugger.h"
#include "pattern.h"   // v7: kvmBackwardCall (dispatcher geri cozumu)
#include <cstdint>
#include <set>
#include <map>
#include <string>
#include <vector>

// kozvm.cpp tarafindan doldurulan geri cagrilar:
//  - handlerCheck: <380 profilleri icin yerel CPUID isleyici dogrulamasi
//  - resolveApi: hedef surecte kernel32/kernelbase/ntdll uzerinden gercek adrese cozum
//  - moduleBase: hedef surecte modul tabani/boyutu (M::BaseFromName karsiligi)
//  - firmwareCheck: v4 — bayt tamponunda VMP firmware tarayici imzasini arar
//    (Unicorn'un COZULMUS RAM anlik goruntusunde kullanilir)
struct DiscoveryInput {
    const Debuggee* dbg = nullptr;
    int profileId = 331;
    const AlignedContext* live = nullptr;
    uint64_t teb = 0;
    uint64_t timeoutMs = 0;   // 0 = profil varsayilani (v3: 380+ icin 300 s, 3101 icin 600 s)
    bool fullRun = true;      // v7: asama 2 sbiedll sonrasina kadar tam kosulur (Stage2Full=0 kapatir)
    bool (*handlerCheck)(uint64_t pc, const void* user) = nullptr;
    uint64_t (*resolveApi)(const char* api, const void* user) = nullptr;
    uint64_t (*moduleBase)(const char* name, uint64_t* size, const void* user) = nullptr;
    bool (*firmwareCheck)(const unsigned char* bytes, unsigned len, int profileId,
                          const void* user) = nullptr;
    const void* user = nullptr;
};

class DiscoveryEngine {
public:
    std::string error;

    bool run(std::vector<uint64_t>& sites, const DiscoveryInput& in);
    ~DiscoveryEngine();

    // --- v4 asama 2 (394/3101) ciktilari: CPUID sonrasi firmware/sbiedll yolu ---
    // CPUID asamasi (leaves==7) zaten kesif basarisi icin yeterlidir; asama 2
    // ek bilgi toplar ve hata olsa bile kesfi bozmaz.
    uint64_t fwSyscallSite = 0;   // goruntu icinde 0x4C'lik raw 'syscall' komutu (varsa; ilki)
    std::vector<uint64_t> fwSyscallSites;   // v5: kesifte gorulen tum raw 0x4C syscall noktalari (<=4)
    // v7: 0x4C cagrisinin SABIT cagiricilari (dispatcher). Saha kaniti: VMP 3.9.4
    // her cagruda FARKLI bir "0F 05; C3" gadget'i secer (gadget kancasi piyango);
    // aktarimi yapan call/jmp komutu ise SABITTIR — kanca buna konur.
    struct FwDispatchSite { uint64_t addr; unsigned len; bool isJmp; };
    std::vector<FwDispatchSite> fwDispatchers;   // <=8, deduplu, komut baslangic adresleri
    std::vector<uint64_t> fwDispatchReturns;     // teshis: gadget aninda [RSP] donus adresleri
    bool fwSuccessSeen = false;                  // v7: emulasyonda basarili (STATUS_SUCCESS) 0x4C goruldu
    uint64_t fwApiSite = 0;      // 0x4C yolunda cagrilan API girisi (GetSystemFirmwareTable/NtQSI)
    int fwApiKind = 0;           // 1=GetSystemFirmwareTable 2=NtQuerySystemInformation
    uint64_t fwScanner = 0;      // cozulmus RAM'de bulunan firmware tarayici imzasi
    bool sbiedllSeen = false;    // GetModuleHandleA("sbiedll.dll") sorgusu emulasyonda goruldu
    uint64_t fwQueryCount = 0;   // emulasyonda modellenen 0x4C sorgusu sayisi
    std::string fwNote;          // asama 2 turkce not (log icin)

    // v6: canli ntdll stub'indan cikan NtQuerySystemInformation SSN'i
    // (kozvm.cpp'in SSN desen taramasi icin). 0 = cikarilamadi.
    unsigned qsiSsn() const { return ssnQsi; }

private:
    void* library = nullptr;   // unicorn.dll
    void* uc = nullptr;        // uc_engine*
    void* fOpen = nullptr, *fClose = nullptr, *fMemMap = nullptr, *fMemUnmap = nullptr;
    void* fMemRead = nullptr, *fMemWrite = nullptr, *fRegRead = nullptr, *fRegWrite = nullptr;
    void* fHookAdd = nullptr, *fEmuStart = nullptr, *fEmuStop = nullptr;

    DiscoveryInput in;
    uint64_t base = 0, size = 0, allocation = 0x600000000000ull;
    std::set<uint64_t> mapped;
    std::map<uint64_t, std::string> apis;
    std::vector<uint64_t> found;
    unsigned leaves = 0;
    uint64_t sectionHandle = 0, sectionBase = 0, sectionSize = 0;

    // v4 asama 2 durumu
    bool fwPhase = false;        // CPUID asamasi bitti; firmware/sbiedll yuruyusu suruyor
    bool fwScannerDone = false;  // cozulmus RAM taramasi bir kez yapildi
    unsigned ssnQsi = 0;         // canli ntdll stub'indan cikarilan NtQuerySystemInformation ssn'i
    unsigned genericApiFalls = 0;   // v6: bilinmeyen dis cagrilarin genel-modelle asilmma sayisi
    // v7 asama 2 tam-kosu durumu
    bool fwEnded = false;        // asama 2 bilincli sekilde sonlandi (veri yeterli / cikis / sinir)
    uint64_t fwStage2Start = 0;  // asama 2 baslangic zaman damgasi (ms)
    unsigned fwQueriesAtSuccess = 0;   // ilk basarili 0x4C anindaki toplam sorgu sayisi
    std::map<uint64_t, uint64_t> allocSizes;   // emule ayirmalarin boyutlari (HeapReAlloc kopyasi)

    bool load();
    void fail(const std::string& why);
    void softFail(const std::string& why);   // asama 2 hatasi: kesif basarisini bozmaz
    uint64_t reg(int id);
    void set(int id, uint64_t x);
    bool rawMemMap(uint64_t addr, uint64_t len);
    bool rawMemUnmap(uint64_t addr, uint64_t len);
    bool rawMemRead(uint64_t addr, void* out, size_t len);
    bool rawMemWrite(uint64_t addr, const void* data, size_t len);
    bool rawEmuStop();

    bool page(uint64_t address);
    bool read(uint64_t address, void* out, size_t length);
    bool write(uint64_t address, const void* data, size_t length);
    uint64_t qword(uint64_t at);
    std::string apiString(uint64_t at);
    std::wstring apiStringW(uint64_t at);

    static bool handleMissing(void* ucRaw, int type, uint64_t address, int length, int64_t value,
                              void* data);
    static void handleBlock(void* ucRaw, uint64_t address, uint32_t size, void* data);
    static int handleCpuid(void* ucRaw, void* data);
    static void handleSyscall(void* ucRaw, void* data);   // v4: UC_X86_INS_SYSCALL kancasi
    void modelApi(const std::string& name, uint64_t& result, uint64_t sp, uint64_t a, uint64_t b);
    uint64_t modelFirmwareQuery(uint64_t infoAddr, uint64_t infoLen, uint64_t returnLenPtr);
    bool scanUnicornRamForScanner();
    // v7: 0x4C gadget'ina aktarim yapan sabit cagiriciyi [RSP] donus adresinden coz
    void recordDispatcher(uint64_t gadget);
    // v7: asama 2 tam-kosu sonlandirma/kontrol (veri yeterli mi, sinir asildi mi)
    void endStage2(const char* why);
    void tickStage2();
};
