// KozVM Standalone - Win32 hata ayiklama katmani
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "debugger.h"
#include "util.h"
#include <tlhelp32.h>

void Debuggee::noteThread(DWORD tid, HANDLE handle) {
    auto it = threads.find(tid);
    if (it != threads.end()) {
        if (handle && it->second == nullptr) it->second = handle;
        return;
    }
    threads[tid] = handle;
}

void Debuggee::forgetThread(DWORD tid) {
    auto it = threads.find(tid);
    if (it == threads.end()) return;
    if (it->second) CloseHandle(it->second);
    threads.erase(it);
}

HANDLE Debuggee::threadHandle(DWORD tid, bool* owned) const {
    auto it = threads.find(tid);
    if (it != threads.end() && it->second) {
        *owned = false;
        return it->second;
    }
    *owned = true;
    return OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                      FALSE, tid);
}

void Debuggee::closeAllThreadHandles() {
    for (auto& t : threads)
        if (t.second) CloseHandle(t.second);
    threads.clear();
}

bool Debuggee::read(uint64_t addr, void* buf, size_t len) const {
    if (!hProcess) return false;
    SIZE_T done = 0;
    return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(addr), buf, len, &done) &&
           done == len;
}

bool Debuggee::write(uint64_t addr, const void* buf, size_t len) const {
    if (!hProcess) return false;
    SIZE_T done = 0;
    return WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(addr), buf, len, &done) &&
           done == len;
}

bool Debuggee::getContext(DWORD tid, AlignedContext& out) const {
    bool owned = false;
    HANDLE h = threadHandle(tid, &owned);
    if (!h) return false;
    out.ctx = {};
    out.ctx.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
    const BOOL ok = GetThreadContext(h, &out.ctx);
    if (owned) CloseHandle(h);
    return ok != FALSE;
}

bool Debuggee::setContext(DWORD tid, const AlignedContext& ctx) const {
    bool owned = false;
    HANDLE h = threadHandle(tid, &owned);
    if (!h) return false;
    // v4 guvenlik daralmasi: geri yazmayi kontrol+kayit+DR bayraklariyla sinirla.
    // Sistem kesme noktasinda CONTEXT_FULL (FP/XMM dahil) geri yazmak yerine
    // yalniz degistirebildigimiz alanlar yazilir.
    CONTEXT narrowed = ctx.ctx;
    narrowed.ContextFlags = ctx.ctx.ContextFlags &
        (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS);
    const BOOL ok = SetThreadContext(h, &narrowed);
    if (owned) CloseHandle(h);
    return ok != FALSE;
}

uint64_t Debuggee::tebAddress(DWORD tid) const {
    bool owned = false;
    HANDLE h = threadHandle(tid, &owned);
    if (!h) return 0;
    typedef LONG(WINAPI * NtQIT)(HANDLE, int, PVOID, ULONG, PULONG);
    static NtQIT ntQuery = []() -> NtQIT {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        // Iki adimli gecis (FARPROC -> void* -> NtQIT): -Wcast-function-type-mismatch
        // dogrudan fonksiyon-tipi donusumlerini isaretler; void* gecisi temizdir.
        void* raw = nt ? reinterpret_cast<void*>(
                             reinterpret_cast<void(*)(void)>(GetProcAddress(nt, "NtQueryInformationThread")))
                       : nullptr;
        return reinterpret_cast<NtQIT>(raw);
    }();
    if (!ntQuery) return 0;
    struct TBI { LONG ExitStatus; PVOID TebBaseAddress; uint64_t Cid[2]; uint64_t AffinityMask;
                 LONG Priority; LONG BasePriority; } info{};
    LONG st = ntQuery(h, 0 /*ThreadBasicInformation*/, &info, sizeof(info), nullptr);
    const uint64_t teb = st == 0 ? reinterpret_cast<uint64_t>(info.TebBaseAddress) : 0;
    if (owned) CloseHandle(h);
    return teb;
}

// Hedefin kendisinin kullandigi slotlar: sifir olmayan DRx veya acik L/RW bitleri.
unsigned Debuggee::hwForeignMask(const CONTEXT& ctx) const {
    unsigned mask = 0;
    const uint64_t drs[4] = {ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3};
    for (unsigned i = 0; i < 4; ++i) {
        if (hwUsed[i] || hwZero[i]) continue;   // bizim degerimiz: yabanci degil
        const bool occupied = drs[i] != 0 || ((ctx.Dr7 >> (i * 2)) & 3u) != 0 ||
                               ((ctx.Dr7 >> (16 + i * 4)) & 0xFull) != 0;
        if (occupied) mask |= 1u << i;
    }
    return mask;
}

// Bir slota ait DR7 bitleri: Li(0+2i), LE(8+i), RW/LEN(16+4i..+3).
unsigned Debuggee::slotMaskBits(unsigned slot) {
    return (1u << (slot * 2)) | (1u << (8 + slot)) | (0xFu << (16 + slot * 4));
}

// Sadece kendi slotlarimizi kurariz; hedefin slotlarina (yabanci) dokunmayiz.
// Biraz once bosalttigimiz slotlari bir kez sifirlariz (bayat degeri temizlemek icin).
bool Debuggee::hwApply(HANDLE hThread) const {
    if (!hThread) return false;
    AlignedContext ac{};
    ac.ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(hThread, &ac.ctx)) return false;
    const uint64_t drs[4] = {ac.ctx.Dr0, ac.ctx.Dr1, ac.ctx.Dr2, ac.ctx.Dr3};
    for (unsigned i = 0; i < 4; ++i) {
        if (hwUsed[i]) {
            (&ac.ctx.Dr0)[i] = hwAddr[i];
            ac.ctx.Dr7 |= (1ull << (i * 2));                  // Li (yerel etkin)
            ac.ctx.Dr7 |= (1ull << (8 + i));                  // LE (zararsiz)
            ac.ctx.Dr7 &= ~(0xFull << (16 + i * 4));          // RW=00 (calistirma), LEN=00 (1 bayt)
        } else if (hwZero[i]) {
            // Bayat bizim degerimizi temizle; hedef ayni slota kendi degerini
            // koymussa (bayat deger bizimki degilse) dokunma.
            if (drs[i] == 0 || drs[i] == hwAddr[i]) {
                (&ac.ctx.Dr0)[i] = 0;
                ac.ctx.Dr7 &= ~uint64_t(slotMaskBits(i));
            }
        }
        // yabanci slotlar: oldugu gibi birakilir
    }
    ac.ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    return SetThreadContext(hThread, &ac.ctx) != FALSE;
}

bool Debuggee::hardwareApplyThread(HANDLE hThread) const { return hwApply(hThread); }

// v3 teshis / v4 genisletme: DR yazma isleminin gercekten uygulandigini geri
// okuyarak dogrula. stage etiketi asamayi loglar: sistem bp yazimi ile NtContinue
// SONRASI giris noktasinda yeniden uygulama ayri ayri ayirt edilebilsin.
void Debuggee::hardwareVerifyOnce(const char* stage) const {
    if (!mainTid || hwCount == 0) return;
    AlignedContext ac{};
    if (!getContext(mainTid, ac)) {
        logf("DR dogrulama (%s): ana iplik baglami okunamadi.", stage);
        return;
    }
    bool anySet = false;
    for (unsigned i = 0; i < 4; ++i) {
        if (hwUsed[i] && (&ac.ctx.Dr0)[i] == hwAddr[i]) anySet = true;
    }
    bool dr7Enabled = (ac.ctx.Dr7 & 0xFF) != 0;
    logf("DR dogrulama (%s): DR0=%s DR1=%s DR2=%s DR3=%s DR6=%s DR7=%s",
         stage, hex64(ac.ctx.Dr0).c_str(), hex64(ac.ctx.Dr1).c_str(),
         hex64(ac.ctx.Dr2).c_str(), hex64(ac.ctx.Dr3).c_str(),
         hex64(ac.ctx.Dr6).c_str(), hex64(ac.ctx.Dr7).c_str());
    if (!anySet || !dr7Enabled)
        logf("UYARI: DR yazimi geri okumada gorunmuyor; donanim kesme noktalari "
             "hedefe uygulanmamis olabilir!");
}

bool Debuggee::hardwareAdd(uint64_t addr) {
    for (unsigned i = 0; i < 4; ++i)
        if (hwUsed[i] && hwAddr[i] == addr) return true; // zaten kurulu
    // Hedefin kendi DR kullanimini tespit et: ana iptik baglamindan yabanci maskesi.
    unsigned foreign = 0;
    AlignedContext probe{};
    if (mainTid && getContext(mainTid, probe)) foreign = hwForeignMask(probe.ctx);
    // (v4: bos else blogundaki olu 'foreign |= 0' kodu kaldirildi.)
    int slot = -1;
    for (unsigned i = 0; i < 4; ++i)
        if (!hwUsed[i] && !(foreign & (1u << i))) { slot = static_cast<int>(i); break; }
    if (slot < 0) {
        logf("Donanim kesme noktasi kurulamadi: bos slot yok (hedefin DR kullanimi goz onunde).");
        return false;
    }
    hwAddr[slot] = addr;
    hwUsed[slot] = true;
    hwZero[slot] = false;
    ++hwCount;
    return hardwareApplyAll();
}

bool Debuggee::hardwareRemove(uint64_t addr) {
    for (unsigned i = 0; i < 4; ++i) {
        if (hwUsed[i] && hwAddr[i] == addr) {
            hwUsed[i] = false;
            hwZero[i] = true;          // sonraki baglam yaziminda sifirla
            // hwAddr[i] saklanir: bayat degerin bizim oldugunu dogrulamak icin
            --hwCount;
            return hardwareApplyAll();
        }
    }
    return true; // kurulu degildi
}

bool Debuggee::hardwareActive(uint64_t addr) const {
    for (unsigned i = 0; i < 4; ++i)
        if (hwUsed[i] && hwAddr[i] == addr) return true;
    return false;
}

unsigned Debuggee::hardwareFreeSlots() const {
    unsigned foreign = 0;
    AlignedContext probe{};
    if (mainTid && getContext(mainTid, probe)) foreign = hwForeignMask(probe.ctx);
    unsigned free = 0;
    for (unsigned i = 0; i < 4; ++i)
        if (!hwUsed[i] && !(foreign & (1u << i))) ++free;
    return free;
}

bool Debuggee::hardwareApplyAll() {
    // Olaylardan bilinen iplikler + Toolhelp ile tum iplikler.
    std::vector<HANDLE> handles;
    std::vector<HANDLE> opened;
    for (const auto& t : threads)
        if (t.second) handles.push_back(t.second);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid) continue;
                // v4: handle'i nullptr kalmis iplikler eski kodda atlanip DR'lerden
                // mahrum kaliyordu; boyle iplikler icin taze handle ac ve uygula.
                auto it = threads.find(te.th32ThreadID);
                const bool known = (it != threads.end() && it->second != nullptr);
                if (!known) {
                    HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE,
                                           te.th32ThreadID);
                    if (h) { opened.push_back(h); handles.push_back(h); }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }
    bool ok = !handles.empty();
    for (HANDLE h : handles)
        if (!hwApply(h)) ok = false;
    for (HANDLE h : opened) CloseHandle(h);
    return ok;
}

bool Debuggee::guardAdd(uint64_t page) {
    page &= ~uint64_t(4095);
    if (guards.count(page)) return true;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx(hProcess, reinterpret_cast<void*>(page), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT)
        return false;
    DWORD base = mbi.Protect & ~PAGE_GUARD;
    DWORD old = 0;
    if (!VirtualProtectEx(hProcess, reinterpret_cast<void*>(page), 4096,
                           base | PAGE_GUARD, &old))
        return false;
    guards[page] = base;
    return true;
}

bool Debuggee::guardRemove(uint64_t page) {
    page &= ~uint64_t(4095);
    auto it = guards.find(page);
    if (it == guards.end()) return true;
    // Koruma bayat olabilir: hedef sayfayi degistirdiyse guncel degeri kullan.
    DWORD prot = it->second;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(hProcess, reinterpret_cast<void*>(page), &mbi, sizeof(mbi)) &&
        mbi.State == MEM_COMMIT)
        prot = mbi.Protect & ~PAGE_GUARD;
    DWORD old = 0;
    VirtualProtectEx(hProcess, reinterpret_cast<void*>(page), 4096, prot, &old);
    guards.erase(it);
    return true;
}

bool Debuggee::guardRearm(uint64_t page) {
    page &= ~uint64_t(4095);
    auto it = guards.find(page);
    if (it == guards.end()) return true;          // bizim degil, bir sey yapma
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx(hProcess, reinterpret_cast<void*>(page), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT) {
        guards.erase(it);
        return false;
    }
    DWORD base = mbi.Protect & ~PAGE_GUARD;
    if (!(mbi.Protect & PAGE_GUARD)) {
        DWORD old = 0;
        if (!VirtualProtectEx(hProcess, reinterpret_cast<void*>(page), 4096,
                               base | PAGE_GUARD, &old)) {
            guards.erase(it);
            return false;
        }
    }
    it->second = base;
    return true;
}

bool Debuggee::guardRefresh() {
    bool ok = true;
    for (auto it = guards.begin(); it != guards.end();) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProcess, reinterpret_cast<void*>(it->first), &mbi, sizeof(mbi)) ||
            mbi.State != MEM_COMMIT) {
            it = guards.erase(it);
            continue;
        }
        if (!(mbi.Protect & PAGE_GUARD)) {
            DWORD old = 0;
            DWORD base = mbi.Protect & ~PAGE_GUARD;
            if (!VirtualProtectEx(hProcess, reinterpret_cast<void*>(it->first), 4096,
                                   base | PAGE_GUARD, &old))
                ok = false;
            else
                it->second = base;
        }
        ++it;
    }
    return ok;
}

bool Debuggee::hideDebugger() const {
    if (!pebAddress) return false;
    // x64 PEB: +0x02 BeingDebugged (1 bayt), +0xBC NtGlobalFlag (4 bayt ULONG)
    unsigned char being = 0;
    if (!write(pebAddress + 0x2, &being, 1)) return false;
    uint32_t flag = 0;
    if (!write(pebAddress + 0xBC, &flag, sizeof(flag))) return false;
    return true;
}

bool Debuggee::syncContextDrs(AlignedContext& ac) const {
    // Kayit defterimize gore DR'leri guncelle; yabanci slotlar ve hedefin
    // DR7 bitleri oldugu gibi korunur. Bayat degerler setContext ile geri yazilamaz.
    for (unsigned i = 0; i < 4; ++i) {
        if (hwUsed[i]) {
            (&ac.ctx.Dr0)[i] = hwAddr[i];
            ac.ctx.Dr7 |= (1ull << (i * 2)); // Li
            ac.ctx.Dr7 |= (1ull << (8 + i)); // LE
            ac.ctx.Dr7 &= ~(0xFull << (16 + i * 4)); // RW=00, LEN=00
        } else if (hwZero[i]) {
            if ((&ac.ctx.Dr0)[i] == 0 || (&ac.ctx.Dr0)[i] == hwAddr[i]) {
                // sadece bizim bayat degerimizse temizle; hedef kendi degeri koymussa dokunma
                (&ac.ctx.Dr0)[i] = 0;
                ac.ctx.Dr7 &= ~uint64_t(slotMaskBits(i));
            }
        }
    }
    // DR6: kendi slotlarimizin B bayragini VE TF adimlarimizdan kalabilecek BS
    // (bit 14) bayragini temizle; hedefin diger DR6 bitleri oldugu gibi kalir.
    uint64_t ours = 0x4000ull; // BS biti: bizim tek-adim (TF) ilerlemelerimizden kalabilir
    for (unsigned i = 0; i < 4; ++i)
        if (hwUsed[i] || hwZero[i]) ours |= (1u << i);
    ac.ctx.Dr6 &= ~ours;
    return true;
}

void Debuggee::terminate() const {
    if (hProcess) TerminateProcess(hProcess, 1);
}
