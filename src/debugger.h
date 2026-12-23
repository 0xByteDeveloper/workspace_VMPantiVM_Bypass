// KozVM Standalone - Win32 hata ayiklama katmani
// x64dbg'in DbgMemRead / Script::Register / bphws / bpmrange yerine gecen,
// CreateProcess(DEBUG) + WaitForDebugEvent tabanli bagimsiz debugger.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include <windows.h>
#include <cstdint>
#include <map>
#include <vector>

// GetThreadContext/SetThreadContext x64'te 16 bayt hizalama ister.
struct alignas(16) AlignedContext {
    CONTEXT ctx;
};

class Debuggee {
public:
    HANDLE hProcess = nullptr;
    DWORD pid = 0;
    DWORD mainTid = 0;
    uint64_t imageBase = 0;   // ana modul tabani
    uint64_t imageSize = 0;   // SizeOfImage
    uint64_t entryPoint = 0;  // taban + AddressOfEntryPoint
    uint64_t pebAddress = 0;
    bool firstBreakSeen = false;

    void noteThread(DWORD tid, HANDLE handle);
    void forgetThread(DWORD tid);
    HANDLE threadHandle(DWORD tid, bool* owned) const;
    void closeAllThreadHandles();

    bool read(uint64_t addr, void* buf, size_t len) const;      // tam okuma
    bool write(uint64_t addr, const void* buf, size_t len) const;
    bool getContext(DWORD tid, AlignedContext& out) const;       // FULL + DEBUG_REGISTERS
    bool setContext(DWORD tid, const AlignedContext& ctx) const;
    uint64_t tebAddress(DWORD tid) const;

    // --- Donanim kesme noktalari (bphws karsiligi) ---
    // Sadece bize ait olmayan ve hedefin kullanmadigi (yabanci) bos slotlar kullanilir;
    // hedefin kendi DR0-3/DR7 bitlerine asla dokunulmaz.
    bool hardwareAdd(uint64_t addr);
    bool hardwareRemove(uint64_t addr);
    bool hardwareActive(uint64_t addr) const;
    unsigned hardwareCount() const { return hwCount; }
    unsigned hardwareFreeSlots() const;                      // yabanci+kendi kullanimi sonrasi kalan
    uint64_t hwSlotAddress(unsigned slot) const { return slot < 4 ? hwAddr[slot] : 0; }
    bool hardwareApplyThread(HANDLE hThread) const;          // yeni iplik olaylarinda
    bool hardwareApplyAll();                                  // tum bilinen ipliklere
    // v4: NtContinue sonrasi hangi asamada oldugumuzu loglar (sistem bp / giris noktasi)
    void hardwareVerifyOnce(const char* stage = "ana iplik") const;
    // Baglamdaki DR0-3/6/7'yi kayit defterimize gore guncelle: onHit/apply sonrasi
    // setContext ile bayat DR degerleri geri yazilmasin. Yabanci slotlar korunur.
    bool syncContextDrs(AlignedContext& ac) const;

    // --- Bellek kesme noktalari / guard sayfalari (bpmrange,x karsiligi) ---
    bool guardAdd(uint64_t page);
    bool guardRemove(uint64_t page);
    bool guardRearm(uint64_t page);      // guard istisnasindan sonra tekrar kur
    bool guardRefresh();                // hedef VirtualProtect yaptiysa geri koy
    bool guardOwned(uint64_t page) const {
        return guards.count(page & ~uint64_t(4095)) != 0;
    }
    // v4: PAGE_GUARD zaten Windows tarafindan dusmusse sadece kaydi sil
    // (sanal sayfa korumasi geri yazilmaz; NtContinue DR sifirlamasindan etkilenmez).
    void guardUntrack(uint64_t page) { guards.erase(page & ~uint64_t(4095)); }
    unsigned guardCount() const { return static_cast<unsigned>(guards.size()); }

    // --- Ayiklayici gizleme ---
    bool hideDebugger() const;           // PEB.BeingDebugged=0, NtGlobalFlag=0 (4 bayt)

    void terminate() const;

private:
    std::map<DWORD, HANDLE> threads;
    uint64_t hwAddr[4] = {};
    bool hwUsed[4] = {};      // slot bizim tarafimizdan kullaniliyor
    bool hwZero[4] = {};      // slot bizimdi, bir sonraki yazimda sifirlanmali
    unsigned hwCount = 0;
    std::map<uint64_t, DWORD> guards;    // sayfa -> temel koruma (PAGE_GUARD'suz)
    bool hwApply(HANDLE hThread) const;  // ctx hazirla + yaz
    unsigned hwForeignMask(const CONTEXT& ctx) const; // hedefin kullandigi slotlar
    static unsigned slotMaskBits(unsigned slot);      // L/LE/RW/LEN bitleri
};
