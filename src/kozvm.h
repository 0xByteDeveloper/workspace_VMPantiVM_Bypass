// KozVM Standalone - cekirdek durum makinasi (KozVM x64dbg eklentisinin tasi)
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include "debugger.h"
#include "config.h"
#include <vector>
#include <map>
#include <string>

enum class BpKind { Hardware, Memory };

struct Owned {
    uint64_t pc = 0;
    BpKind kind = BpKind::Memory;
};

class KozVM {
public:
    KozVM(Debuggee& dbg, Config& cfg) : dbg(dbg), cfg(cfg) {}

    static constexpr int ProfileIds[] = {331, 340, 350, 360, 380, 394, 3101};
    static const char* profileLabel(int id);

    int profileId() const { return cfg.profile; }
    bool fastDiscovery() const;
    bool scansFirmware() const;

    bool apply(AlignedContext& ctx);   // sistem kesme noktasinda VE giriste cagrilir
    bool onHit(AlignedContext& ctx);   // donanim BP ve guard istisnalarinda cagrilir
    void onDebuggeeExit();

    bool armed = false;
    bool bypassComplete = false;       // CPUID (ve 394/3101'de fw/sbiedll) asamasi bitti
    uint64_t interceptionStarted = 0;  // ilk devam sonrasi zaman damgasi
    uint64_t leaf1Hits = 0, vendorHits = 0, privilegeHits = 0;
    bool entryStage = false;           // giris donanim BP'si kuruldu, keşif bekleniyor
    bool firmwarePending = false;      // FirmwareRetry: imza henuz yok, CPUID asamalarinda tekrar dene

    // v4: NtContinue sonrasi DR yeniden uygulama (giris bekcisi)
    uint64_t entryGuardPage = 0;       // giris sayfasi PAGE_GUARD kaydi (DR'ler NtContinue ile silinir)
    bool onEntryGuardHit(AlignedContext& ctx, uint64_t hitPage, bool* needTfRearm);

    // v4: VMP 3.9.4+ SMBIOS/firmware sorgusu (NtQuerySystemInformation 0x4C) yakalama
    // Kesifte gorulen cagrı noktasi canli surecte HWBP yapilir; sorgu donunca
    // dönen tampondaki 8 VM dizgisi ayni uzunlukta nötr ASCII ile ustune yazilir.
    enum class FwSiteKind { None = 0, ApiFirmwareTable, ApiNtQsi, RawSyscall };
    uint64_t fwSite = 0;               // canli yakalama noktasi (kernelbase!GetSystemFirmwareTable, ntdll!NtQSI veya raw syscall)
    uint64_t fwSite2 = 0;              // v5: kesifte gorulen IKINCI raw 0x4C cagri noktasi
    uint64_t fwSite3 = 0;              // v6: UCUNCU raw 0x4C noktasi (sahada 3+ nokta vardi)
    uint64_t fwSite4 = 0;              // v6: DORDUNCU raw 0x4C noktasi
    // v7: 0x4C cagrisinin SABIT cagiricilari (dispatcher). Saha kaniti: VMP
    // 3.9.4 her cagruda FARKLI bir "0F 05; C3" gadget'i secer — gadget adresine
    // kancalamak piyangodur ve asil buyuk tamponlu cagriyi kacirir. Aktarimi
    // yapan call/jmp komutu ise VMP kodunda SABITTIR; kanca buna konur ve
    // cagri TAMAMEN emule edilir (gadget hic isletilmez).
    uint64_t fwDispatcher[4] = {};     // call/jmp komutunun adresi (0 = bos)
    uint8_t  fwDispatcherLen[4] = {};  // komut uzunlugu (atlamak icin)
    uint8_t  fwDispatcherIsJmp[4] = {};  // 1: jmp (kuyruk cagri — donus emule edilir)
    unsigned fwDispatcherHits = 0;      // kac 0x4C cagrisi dispatcher'da yakalandi
    FwSiteKind fwSiteKind = FwSiteKind::None;
    uint64_t fwInfoAddr = 0;           // donuste temizlenecek tampon/fw yapisi (cagri aninda kaydedilir)
    uint64_t fwInfoLen = 0;            // temizlenecek uzunluk (ApiFirmwareTable: istenen boyut)
    uint64_t fwSysLen = 0;             // v5: NtQSI SystemInformationLength (R8, cagri aninda)
    uint64_t fwRetLenPtr = 0;          // v5: NtQSI ReturnLength cikis isaretcisi (R9, cagri aninda)
    uint64_t fwReturnAddr = 0;         // tek-atimlik donus HWBP adresi ([RSP] cagri aninda)
    bool fwSanitizePending = false;
    // v6: raw syscall donusu TF ile yakalanir (DR slotu GEREKTIRMEZ): donus
    // noktasi = syscall komutundan sonraki komut (fwReturnAddr = site + 2).
    bool fwTfPending = false;
    DWORD fwTfTid = 0;
    unsigned fwSanitizeCount = 0;      // kac kez temizleme/tarama yapildi (istatistik)
    unsigned fwTraceCount = 0;         // v5: temizlikte silinen toplam VM izi (istatistik)

    // v5: ctx gerekli - donuste RAX (NTSTATUS / API donus boyutu) okunur.
    bool sanitizeFirmwareBuffer(AlignedContext& ctx);  // donen tampondaki VM dizgilerini temizle

    // v6: raw syscall 0x4C donusu TF adimi (main.cpp EXCEPTION_SINGLE_STEP'ten
    // cagrilir; kancali iplik main.cpp DR-BP yolunda fwTfTid'e yazilir).
    // Bu adim bizim degilsek false doner (hedefin kendi trap'i hedefe gecer).
    bool onTfReturn(AlignedContext& ctx, DWORD tid);
    unsigned fwSiteCount() const;       // kurulu/kurulacak 0x4C noktasi sayisi (istatistik-log)
    unsigned fwDispatcherCount() const;  // v7: kayitli sabit cagirici sayisi
    int dispatcherIndex(uint64_t pc) const;  // v7: pc kayitli dispatcher'lardan hangisi (-1 yok)

    // Istatistik ciktisi icin:
    unsigned siteCount() const { return static_cast<unsigned>(sites.size()); }
    unsigned ownedCount() const { return static_cast<unsigned>(owned.size()); }

private:
    Debuggee& dbg;
    Config& cfg;

    std::vector<Owned> owned;
    std::vector<uint64_t> sites;
    std::map<uint64_t, unsigned> hot;
    uint64_t discoveryEntry = 0;
    uint64_t firmwareScanner = 0, moduleQuery = 0;

    // v4: kesif asama 2 ciktilari (runDiscovery -> armDiscovered/armExtra)
    uint64_t disFwSite = 0;
    uint64_t disFwSite2 = 0;  // v5: ikinci raw 0x4C syscall noktasi (varsa)
    uint64_t disFwSite3 = 0;  // v6: ucuncu raw 0x4C noktasi
    uint64_t disFwSite4 = 0;  // v6: dorduncu raw 0x4C noktasi
    int disFwKind = 0;        // 1=GetSystemFirmwareTable 2=NtQSI 3=raw syscall
    uint64_t disFwScanner = 0;
    bool disSbiedll = false;
    unsigned fwQsiSsn = 0;    // v6: NtQSI SSN (desen taramasi icin)
    // v7: kesif asama 2'nin buldugu sabit cagiricilar (dispatcher)
    uint64_t disFwDispatcher[4] = {};
    uint8_t  disFwDispatcherLen[4] = {};
    uint8_t  disFwDispatcherIsJmp[4] = {};
    unsigned disFwDispatcherCount = 0;
    bool fwDispatchRescanned = false;   // v7: gadget vurusunda bir kezlik yeniden desen taramasi
    bool sanitizeActive() const;         // 0x4C kancasi kurulabilir/kuruldu mu

    bool cpuidOption() const { return cfg.cpuidOption; }
    bool firmwareOption() const { return cfg.firmwareOption; }
    bool moduleOption() const { return cfg.moduleOption; }
    bool sanitizeOption() const { return cfg.smbiosSanitize; }  // v4: 0x4C tampon temizligi

    bool disarm();
    bool addHardware(uint64_t pc);
    bool addGuard(uint64_t page);
    bool handler(uint64_t pc) const;          // <380: yerel CPUID isleyici dogrulamasi
    bool firmwareSignature(uint64_t pc) const;
    bool scan(std::vector<uint64_t>& result); // statik aday taramasi + fw/modul cozumleme
    bool armExtra();                          // 394/3101: firmware + sbiedll izlemesi
    void accelerate(uint64_t pc);
    bool returnZero(AlignedContext& ctx) const;
    bool siteIsFw(uint64_t pc) const;         // v6: pc 0x4C noktalarindan biri mi
    bool armFwSites();                       // v6: tum 0x4C noktalarini kancala (4'e kadar)
    bool armFwDispatchers();                 // v7: sabit cagiricilari kancala (once bunlar)
    unsigned scanDispatcherSites();           // v7: cozulmus bellekte dispatcher desen taramasi
    bool interceptAtDispatcher(AlignedContext& ctx, int idx);  // v7: cagri tamamen emule
    bool knownDispatcher(uint64_t pc) const; // v7: kayitli dispatcher mi
    unsigned scanSyscallSites();             // v6: cozulmus bellekte SSN desen taramasi
    unsigned localNtqsiSsn() const;          // v6: kendi ntdll stub'imizdan SSN

    // v3: sentetik giris durumu + giris-BP dusme asamasi icin kesif yardimcilari
    bool runDiscovery(AlignedContext& ctx, std::vector<uint64_t>& out);
    bool armDiscovered(const std::vector<uint64_t>& predicted);
    std::string lastDiscoveryError;

    // kesif motoru geri cagrilarina erisim
    friend bool kvmHandlerCheck(uint64_t pc, const void* user);
    friend uint64_t kvmResolveApi(const char* api, const void* user);
    friend uint64_t kvmModuleBase(const char* name, uint64_t* size, const void* user);
};
