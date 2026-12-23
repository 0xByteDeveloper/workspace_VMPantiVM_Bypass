// KozVM Standalone - bagimsiz konsol surumu
// x64dbg eklentisi DEGIL: hedef exe'yi DEBUG modunda baslatir, VMProtect 3.3.1-3.10.1
// (x64) anti-VM kontrollerini KozVM ile ayni sekilde baypas eder.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "kozvm.h"
#include "debugger.h"
#include "config.h"
#include "remote.h"
#include "util.h"
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <cstdio>
#include <cstring>
#include <iostream>

static Debuggee* g_dbg = nullptr;
static volatile LONG g_ctrlC = 0;

BOOL WINAPI ctrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        InterlockedExchange(&g_ctrlC, 1);
        return TRUE;
    }
    return FALSE;
}

static std::string trim(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.erase(s.begin());
    return s;
}

static std::string stripQuotes(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\'')))
        s = trim(s.substr(1, s.size() - 2));
    return s;
}

static std::wstring toWide(const std::string& utf8) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, nullptr, 0);
    std::wstring out(static_cast<size_t>(n), 0);
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, &out[0], n);
    out.resize(out.size() - 1);
    return out;
}

// Hedef DOSYAYI yerel olarak kontrol et (x64 PE mi).
static bool validateFile(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        printf("Dosya bulunamadi veya okunamadi: %ls\n\n", path.c_str());
        return false;
    }
    unsigned char head[0x400] = {};
    DWORD got = 0;
    BOOL ok = ReadFile(f, head, sizeof(head), &got, nullptr);
    CloseHandle(f);
    if (!ok || got < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) {
        printf("Dosya okunamadi.\n\n");
        return false;
    }
    IMAGE_DOS_HEADER dos{};
    memcpy(&dos, head, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        printf("Gecerli bir PE degil (MZ imzasi yok).\n\n");
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (dos.e_lfanew <= 0 || static_cast<DWORD>(dos.e_lfanew) + sizeof(nt) > got) {
        printf("PE basligi okunamadi.\n\n");
        return false;
    }
    memcpy(&nt, head + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        printf("Gecerli bir PE degil.\n\n");
        return false;
    }
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        printf("Hedef x64 degil. Bu surum yalniz x64 destekler (orijinal KozVM gibi).\n\n");
        return false;
    }
    if (nt.OptionalHeader.AddressOfEntryPoint == 0) {
        printf("Hedefin giris noktasi yok (DLL gibi gorunuyor).\n\n");
        return false;
    }
    return true;
}

// v5: EXIT_PROCESS aninda cikan ipligin ham yiginini tarar; modul+ofset olarak
// loglar. VMP 'sanal makine' sonlandirmasi (0xDEADC0DE) bir hata kutusu gostermesine
// ragmen sureci 20+ sn acik tutabildiginden, karari veren cagri zinciri ancak bu
// dökumle gorulebilir (hangi modul + hangi ofset ExitProcess'i tetikledi).
static void dumpExitStack(const Debuggee& dbg, DWORD tid, DWORD exitCode) {
    AlignedContext ac{};
    if (!dbg.getContext(tid, ac)) {
        logf("Cikis aninda iplik baglami alinamadi; yigin dökümü yok.");
        return;
    }
    const std::vector<RemoteModule> mods = remoteModules(dbg);
    auto nameFor = [&](uint64_t a) -> std::string {
        for (const auto& m : mods)
            if (a >= m.base && a - m.base < m.size) {
                std::string nm(m.name.begin(), m.name.end());
                return nm + "+" + hex64(a - m.base);
            }
        if (a >= dbg.imageBase && a - dbg.imageBase < dbg.imageSize)
            return std::string("hedef+") + hex64(a - dbg.imageBase);
        return std::string();
    };
    std::string frames;
    const std::string ripName = nameFor(ac.ctx.Rip);
    if (!ripName.empty()) frames += "\n    [RIP] " + ripName;
    uint64_t rsp = ac.ctx.Rsp;
    for (unsigned i = 0; i < 48 && rsp; ++i, rsp += 8) {
        uint64_t v = 0;
        if (!dbg.read(rsp, &v, 8)) break;
        if (v < 0x10000) continue;
        const std::string where = nameFor(v);
        if (!where.empty()) frames += "\n    [+] " + where;
    }
    logf("Cikis aninda (kod %lu / %s) cagri zinciri:%s", exitCode,
         hex64(exitCode).c_str(), frames.empty() ? " (harflenebilir cerceve yok)" : frames.c_str());
    if (exitCode == 0xDEADC0DE)
        logf("Not: 0xDEADC0DE VMProtect'in 'sanal makine algilandi' sonlandirma "
             "kodudur; yukaridaki 'hedef+...' satirlari karari veren VMP kod "
             "bolgesini gosterir.");
}

static void printStats(const KozVM& koz, const Debuggee& dbg, DWORD exitCode, uint64_t start) {
    const uint64_t total = GetTickCount64() - start;
    printf("\n----------------------------------------------------------------\n");
    printf("Hedef surec sonlandi (cikis kodu %lu / 0x%08lX).\n",
           static_cast<unsigned long>(exitCode), static_cast<unsigned long>(exitCode));
    printf("Toplam calisma suresi : %llu ms\n", static_cast<unsigned long long>(total));
    printf("CPUID leaf 1 (hipervizor biti) : %llu kez islendi\n",
           static_cast<unsigned long long>(koz.leaf1Hits));
    printf("CPUID vendor yapragi (Microsoft Hv) : %llu kez islendi\n",
           static_cast<unsigned long long>(koz.vendorHits));
    printf("CPUID yetki yapragi (CreatePartitions) : %llu kez islendi\n",
           static_cast<unsigned long long>(koz.privilegeHits));
    printf("SMBIOS/firmware temizligi (0x4C)      : %u kez yapildi\n",
           koz.fwSanitizeCount);
    printf("0x4C sabit cagirici yakalamasi       : %u kez\n",
           koz.fwDispatcherHits);
    printf("Temizlikte silinen VM izi sayisi     : %u\n", koz.fwTraceCount);
    (void)dbg;
    printf("Ayrinti icin KozVM-Standalone.log dosyasina bakin.\n");
    printf("----------------------------------------------------------------\n");
}

static const char* eventName(DWORD code) {
    switch (code) {
        case EXCEPTION_DEBUG_EVENT: return "EXCEPTION";
        case CREATE_THREAD_DEBUG_EVENT: return "CREATE_THREAD";
        case CREATE_PROCESS_DEBUG_EVENT: return "CREATE_PROCESS";
        case EXIT_THREAD_DEBUG_EVENT: return "EXIT_THREAD";
        case EXIT_PROCESS_DEBUG_EVENT: return "EXIT_PROCESS";
        case LOAD_DLL_DEBUG_EVENT: return "LOAD_DLL";
        case UNLOAD_DLL_DEBUG_EVENT: return "UNLOAD_DLL";
        case OUTPUT_DEBUG_STRING_EVENT: return "OUTPUT_DEBUG_STRING";
        case RIP_EVENT: return "RIP";
        default: return "?";
    }
}

static const char* exceptionName(DWORD code) {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION: return "ACCESS_VIOLATION";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "ARRAY_BOUNDS";
        case EXCEPTION_BREAKPOINT: return "BREAKPOINT";
        case EXCEPTION_DATATYPE_MISALIGNMENT: return "MISALIGNMENT";
        case EXCEPTION_FLT_DENORMAL_OPERAND: return "FLT_DENORMAL";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO: return "FLT_DIV0";
        case EXCEPTION_FLT_INEXACT_RESULT: return "FLT_INEXACT";
        case EXCEPTION_FLT_INVALID_OPERATION: return "FLT_INVALID";
        case EXCEPTION_FLT_OVERFLOW: return "FLT_OVERFLOW";
        case EXCEPTION_FLT_STACK_CHECK: return "FLT_STACK_CHECK";
        case EXCEPTION_FLT_UNDERFLOW: return "FLT_UNDERFLOW";
        case EXCEPTION_ILLEGAL_INSTRUCTION: return "ILLEGAL_INSTRUCTION";
        case EXCEPTION_IN_PAGE_ERROR: return "IN_PAGE_ERROR";
        case EXCEPTION_INT_DIVIDE_BY_ZERO: return "INT_DIV0";
        case EXCEPTION_INVALID_DISPOSITION: return "INVALID_DISPOSITION";
        case EXCEPTION_NONCONTINUABLE_EXCEPTION: return "NONCONTINUABLE";
        case EXCEPTION_PRIV_INSTRUCTION: return "PRIV_INSTRUCTION";
        case EXCEPTION_SINGLE_STEP: return "SINGLE_STEP";
        case EXCEPTION_STACK_OVERFLOW: return "STACK_OVERFLOW";
        case STATUS_GUARD_PAGE_VIOLATION: return "GUARD_PAGE";
        case STATUS_DLL_NOT_FOUND: return "DLL_NOT_FOUND";
        case 0xE06D7363: return "CPP_EXCEPTION";
        default: return "Diger";
    }
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    SetConsoleTitleW(L"KozVM Standalone - VMProtect anti-VM baypas");

    printf("================================================================\n");
    printf("  KozVM Standalone (x64dbg eklentisiz surum) v7\n");
    printf("  VMProtect anti-anti-VM - 3.3.1 / 3.4.0 / 3.5.0 / 3.6.0 / 3.8.0\n");
    printf("  / 3.9.4 / 3.10.1 - yalniz x64\n");
    printf("  v7: 0x4C SABIT CAGIRICI (dispatcher) kancasi — gadget piyangosu\n");
    printf("  yok; kesif asama 2 sbiedll sonrasina kadar tam kosulur; 0x4C cagrisi\n");
    printf("  canli emule edilir (NTSTATUS + veri temizligi); SSN dogrulamasi;\n");
    printf("  cozulmus bellekte dispatcher desen taramasi\n");
    printf("  Ivan Kozlovsky'in KozVM eklentisinden turetilmistir (GPLv2)\n");
    printf("  Sadece kendi yaziliminizda veya izinli arastirmada kullanin!\n");
    printf("================================================================\n\n");

    Config cfg;
    cfg.load();
    g_verboseLog = cfg.verboseLog ? 1 : 0;

    // 1) Dosya konumu
    std::string line;
    std::wstring targetPath;
    while (true) {
        printf("Korumali dosya konumu\n");
        printf("  (orn. \"C:\\Users\\Admib\\Desktop\\ImguimDemo.vmp.exe\")\n> ");
        if (!std::getline(std::cin, line)) return 0;
        line = stripQuotes(line);
        if (line.empty()) continue;
        targetPath = toWide(line);
        if (validateFile(targetPath)) break;
    }

    // 2) VMProtect profili
    printf("\nVMProtect surumu profili:\n");
    for (int id : KozVM::ProfileIds) printf("  [%4d] %s\n", id, KozVM::profileLabel(id));
    while (true) {
        printf("Seciminiz (Enter = son kullanilan: %d): ", cfg.profile);
        if (!std::getline(std::cin, line)) return 0;
        line = trim(line);
        if (line.empty()) break;
        int id = atoi(line.c_str());
        bool ok = false;
        for (int cand : KozVM::ProfileIds)
            if (cand == id) ok = true;
        if (ok) {
            cfg.profile = id;
            break;
        }
        printf("Gecersiz profil. 331 / 340 / 350 / 360 / 380 / 394 / 3101 girin.\n");
    }
    cfg.save();
    printf("\nProfil secildi: %d (%s)\n", cfg.profile, KozVM::profileLabel(cfg.profile));
    printf("Secenekler (INI'den): CPUID=%d Firmware=%d Sandboxie=%d SmbiosSanitize=%d | "
           "gizleme=%d ayrilma=%d FirmwareRetry=%d VerboseLog=%d KesifTimeout=%dms "
           "Dispatcher=%d Stage2Full=%d\n",
           cfg.cpuidOption ? 1 : 0, cfg.firmwareOption ? 1 : 0, cfg.moduleOption ? 1 : 0,
           cfg.smbiosSanitize ? 1 : 0,
           cfg.hideDebugger ? 1 : 0, cfg.detachAfterBypass ? 1 : 0,
           cfg.firmwareRetry ? 1 : 0, cfg.verboseLog ? 1 : 0, cfg.discoveryTimeoutMs,
           cfg.dispatcherHook ? 1 : 0, cfg.stage2FullRun ? 1 : 0);
    printf("Ayar dosyasi: %ls\n\n", cfg.path().c_str());
    logf("Oturum basladi: profil=%d hedef=%ls", cfg.profile, targetPath.c_str());

    // Hedefi DEBUG modunda baslat
    std::wstring dir = targetPath;
    const std::size_t cut = dir.find_last_of(L"\\/");
    dir = cut == std::wstring::npos ? std::wstring(L".") : dir.substr(0, cut);
    std::wstring cmd = L"\"" + targetPath + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(STARTUPINFOW);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(targetPath.c_str(), &cmd[0], nullptr, nullptr, FALSE,
                        DEBUG_ONLY_THIS_PROCESS, nullptr, dir.c_str(), &si, &pi)) {
        printf("Hedef baslatilamadi (hata %lu).\n", GetLastError());
        return 1;
    }

    Debuggee dbg;
    dbg.hProcess = pi.hProcess;
    dbg.pid = pi.dwProcessId;
    g_dbg = &dbg;
    SetConsoleCtrlHandler(ctrlHandler, TRUE);

    KozVM koz(dbg, cfg);
    const uint64_t startedAt = GetTickCount64();
    printf("Hedef surec baslatildi (PID %lu). Hedef kapanana kadar bu pencere acik kalacak.\n\n",
           static_cast<unsigned long>(pi.dwProcessId));

    bool detached = false;
    bool finished = false;
    bool systemBreakSeen = false;
    DWORD exitCode = 0;
    AlignedContext ac{};
    // v4: TF ile 1 komut ilerleyip yeniden kurulacak PAGE_GUARD sayfalari
    // (tid -> sayfa). GUARD tek atimliktir; RIP ilerlemeden geri kurulursa
    // sonsuz STATUS_GUARD_PAGE_VIOLATION dongusu olusur.
    std::map<DWORD, uint64_t> pendingGuardRearm;

    while (!finished) {
        if (g_ctrlC) {
            if (!detached) {
                printf("\n[Cozum] Kullanici durdurdu; hedef kapatiliyor.\n");
                logf("Kullanici durdurdu; hedef kapatiliyor.");
                dbg.terminate();
            } else {
                printf("\n[Cozum] Cikiliyor (hedef kendi basina calismaya devam ediyor).\n");
                logf("Cikiliyor (hedef calismaya devam ediyor).");
            }
            break;
        }
        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, 1000)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SEM_TIMEOUT && err != 0)
                logf("WaitForDebugEvent basarisiz (hata %lu).", err);
            continue;
        }
        vlogf("OLAY %s pid=%lu tid=%lu", eventName(ev.dwDebugEventCode),
              static_cast<unsigned long>(ev.dwProcessId), static_cast<unsigned long>(ev.dwThreadId));
        DWORD cont = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                dbg.noteThread(ev.dwThreadId, ev.u.CreateProcessInfo.hThread);
                dbg.mainTid = ev.dwThreadId;
                dbg.hProcess = ev.u.CreateProcessInfo.hProcess;
                dbg.imageBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
                CloseHandle(ev.u.CreateProcessInfo.hFile);
                // Giris noktasi ve goruntu boyutu (eslenmis PE'den)
                IMAGE_DOS_HEADER dos{};
                IMAGE_NT_HEADERS64 nt{};
                if (dbg.read(dbg.imageBase, &dos, sizeof(dos)) && dos.e_magic == IMAGE_DOS_SIGNATURE &&
                    dbg.read(dbg.imageBase + dos.e_lfanew, &nt, sizeof(nt)) &&
                    nt.Signature == IMAGE_NT_SIGNATURE) {
                    dbg.imageSize = nt.OptionalHeader.SizeOfImage;
                    dbg.entryPoint = dbg.imageBase + nt.OptionalHeader.AddressOfEntryPoint;
                }
                const uint64_t teb = dbg.tebAddress(dbg.mainTid);
                uint64_t peb = 0;
                if (teb) dbg.read(teb + 0x60, &peb, 8);
                dbg.pebAddress = peb;
                if (dbg.entryPoint)
                    logf("Hedef yuklendi: taban %s, giris %s, PEB %s.", hex64(dbg.imageBase).c_str(),
                         hex64(dbg.entryPoint).c_str(), hex64(dbg.pebAddress).c_str());
                else
                    logf("PE basliklari okunamadi; giris noktasi cozumlenemedi.");
                // NOT: PEB'e burada dokunulmaz! Gizleme YALNIZCA ilk sistem
                // kesme noktasindan sonra uygulanir; loader'in BeingDebugged
                // kontrolunu bozmamak icin (yoksa sistem bp hic gelmez).
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT: {
                dbg.noteThread(ev.dwThreadId, ev.u.CreateThread.hThread);
                dbg.hardwareApplyThread(ev.u.CreateThread.hThread);
                dbg.guardRefresh();
                vlogf("  yeni iplik tid=%lu, DR durumu uygulandi.",
                      static_cast<unsigned long>(ev.dwThreadId));
                break;
            }
            case EXIT_THREAD_DEBUG_EVENT:
                dbg.forgetThread(ev.dwThreadId);
                pendingGuardRearm.erase(ev.dwThreadId);   // v4: asili TF bekcisi kaldi
                if (koz.fwTfTid == ev.dwThreadId) {         // v6: asili 0x4C TF donusu
                    koz.fwTfPending = false;
                    koz.fwTfTid = 0;
                    koz.fwSanitizePending = false;
                }
                break;
            case LOAD_DLL_DEBUG_EVENT:
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                dbg.guardRefresh();
                break;
            case UNLOAD_DLL_DEBUG_EVENT:
                break;
            case EXIT_PROCESS_DEBUG_EVENT: {
                exitCode = ev.u.ExitProcess.dwExitCode;
                dumpExitStack(dbg, ev.dwThreadId, exitCode);   // v5: kim sonlandirdi?
                finished = true;
                vlogf("  cikis kodu %lu (0x%08lX)", static_cast<unsigned long>(exitCode),
                      static_cast<unsigned long>(exitCode));
                break;
            }
            case OUTPUT_DEBUG_STRING_EVENT: {
                const auto& ds = ev.u.DebugString;
                if (ds.lpDebugStringData && ds.nDebugStringLength > 0 && ds.nDebugStringLength < 8192) {
                    // v4: fUnicode UTF-16 mesajlari dogru oku (eski kod tek karakter basiyordu)
                    if (ds.fUnicode) {
                        std::vector<wchar_t> wbuf(ds.nDebugStringLength + 1, 0);
                        if (dbg.read(reinterpret_cast<uint64_t>(ds.lpDebugStringData), wbuf.data(),
                                     ds.nDebugStringLength * sizeof(wchar_t)))
                            printf("[Hedef] %ls\n", wbuf.data());
                    } else {
                        std::vector<char> buf(ds.nDebugStringLength + 1, 0);
                        if (dbg.read(reinterpret_cast<uint64_t>(ds.lpDebugStringData), buf.data(),
                                     ds.nDebugStringLength))
                            printf("[Hedef] %s\n", buf.data());
                    }
                }
                break;
            }
            case RIP_EVENT:
                logf("RIP olayi (hata %lu) - devam ediliyor.", ev.u.RipInfo.dwError);
                break;
            case EXCEPTION_DEBUG_EVENT: {
                const EXCEPTION_RECORD& rec = ev.u.Exception.ExceptionRecord;
                const bool firstChance = ev.u.Exception.dwFirstChance != 0;
                const uint64_t excAddr = reinterpret_cast<uint64_t>(rec.ExceptionAddress);
                vlogf("  ISTISNA %s kod=%08lX addr=%s firstChance=%d", exceptionName(rec.ExceptionCode),
                      static_cast<unsigned long>(rec.ExceptionCode), hex64(excAddr).c_str(),
                      firstChance ? 1 : 0);
                if (rec.ExceptionCode == EXCEPTION_BREAKPOINT) {
                    if (!dbg.firstBreakSeen) {
                        dbg.firstBreakSeen = true;
                        systemBreakSeen = true;
                        // Ilk sistem kesme noktasi: loader DbgBreakPoint'i artik calistirdi.
                        // SIRA ONEMLI: once gizleme, sonra profil kurulumu.
                        if (cfg.hideDebugger && dbg.hideDebugger())
                            logf("Sistem kesme noktasinda debugger gizlemesi uygulandi: "
                                 "PEB.BeingDebugged=0, NtGlobalFlag=0.");
                        else if (cfg.hideDebugger)
                            logf("UYARI: PEB gizlemesi yazilamadi; gizleme atlandi.");
                        if (!cfg.autoStart) {
                            logf("Sistem kesme noktasi; otomatik kurulum kapali (AutoArm=0).");
                        } else if (dbg.getContext(ev.dwThreadId, ac)) {
                            logf("Sistem kesme noktasina ulasildi; profil kuruluyor "
                                 "(kesif bir sure surebilir).");
                            if (!koz.apply(ac)) {
                                printf("[KozVM] Profil kurulumu basarisiz; ayrintilar logta.\n");
                            }
                            dbg.syncContextDrs(ac);
                            dbg.setContext(ev.dwThreadId, ac);
                        } else {
                            logf("Iplik baglami alinamadi; kurulum yapilamadi.");
                        }
                    } else {
                        vlogf("  hedefin kendi int3'u hedefe gecirildi.");
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if (rec.ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
                    // Guard istisnasinda erisilen adres ExceptionInformation[1]'de,
                    // ExceptionAddress ise yorum olarak ya erisilen adres ya da RIP'tir.
                    // Uc adaydan hangisi bizim guard sayfamizsa onu isle.
                    uint64_t hitPage = 0;
                    bool ours = false;
                    if (rec.NumberParameters >= 2 && rec.ExceptionInformation[1]) {
                        const uint64_t p = rec.ExceptionInformation[1] & ~uint64_t(4095);
                        if (dbg.guardOwned(p)) { hitPage = p; ours = true; }
                    }
                    if (!ours) {
                        const uint64_t p = reinterpret_cast<uint64_t>(rec.ExceptionAddress) & ~uint64_t(4095);
                        if (dbg.guardOwned(p)) { hitPage = p; ours = true; }
                    }
                    if (!ours && dbg.getContext(ev.dwThreadId, ac)) {
                        const uint64_t p = ac.ctx.Rip & ~uint64_t(4095);
                        if (dbg.guardOwned(p)) { hitPage = p; ours = true; }
                    }
                    if (!ours) {
                        vlogf("  guard sayfasi hedefe ait; hedefe gecirildi.");
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                        break;
                    }
                    if (dbg.getContext(ev.dwThreadId, ac)) {
                        vlogf("  KozVM guard sayfasi %s (RIP=%s)", hex64(hitPage).c_str(),
                              hex64(ac.ctx.Rip).c_str());
                        // v4: ONCE giris bekcisi mi? (NtContinue sonrasi DR yenileme)
                        bool needTfRearm = false;
                        if (koz.onEntryGuardHit(ac, hitPage, &needTfRearm)) {
                            if (needTfRearm) {
                                // EP'ye ulasilmadi: ayni komuta donulmeden once 1 komut
                                // TF ile ilerle; sonraki SINGLE_STEP'te guard yeniden kurulur.
                                ac.ctx.EFlags |= 0x100u;              // TF
                                pendingGuardRearm[ev.dwThreadId] = hitPage;
                            }
                        } else {
                            const uint64_t preRip = ac.ctx.Rip;
                            koz.onHit(ac);   // sicak sayfa takibi + CPUID emulasyonu
                            if (dbg.guardOwned(hitPage)) {
                                if (ac.ctx.Rip == preRip) {
                                    // Ayni komuta geri donulecek: TF olmadan guardRearm
                                    // SPINLOCK yapar!
                                    ac.ctx.EFlags |= 0x100u;              // TF
                                    pendingGuardRearm[ev.dwThreadId] = hitPage;
                                } else {
                                    dbg.guardRearm(hitPage);
                                }
                            }
                        }
                        dbg.syncContextDrs(ac);
                        dbg.setContext(ev.dwThreadId, ac);
                    } else {
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if (rec.ExceptionCode == EXCEPTION_SINGLE_STEP) {
                    if (!dbg.getContext(ev.dwThreadId, ac)) {
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                        break;
                    }
                    bool handled = false;
                    // v4: TF adimi — bekcisin 1 komut sonra yeniden kurulacagi sayfa?
                    auto rearmIt = pendingGuardRearm.find(ev.dwThreadId);
                    if (rearmIt != pendingGuardRearm.end()) {
                        const uint64_t page = rearmIt->second;
                        pendingGuardRearm.erase(rearmIt);
                        ac.ctx.EFlags &= ~0x100u;                  // TF kapat
                        if (dbg.guardOwned(page)) dbg.guardRearm(page);
                        handled = true;
                        vlogf("  TF adimi tamamlandi; guard sayfasi %s yeniden kuruldu.",
                              hex64(page).c_str());
                    }
                    // v6: raw syscall 0x4C donusu — TF adimi (DR slotu harcamadan
                    // donus yakalama). Bizim adimimiz degilse hedefe gecer.
                    if (!handled && koz.fwTfPending) {
                        if (koz.onTfReturn(ac, ev.dwThreadId)) {
                            dbg.syncContextDrs(ac);
                            dbg.setContext(ev.dwThreadId, ac);
                            handled = true;
                        }
                    }
                    const uint32_t dr6 = static_cast<uint32_t>(ac.ctx.Dr6);
                    if (!handled && (dr6 & 0xF) != 0) { // donanim kesme noktasi (B0-B3)
                        vlogf("  donanim kesme noktasi RIP=%s DR7=%s", hex64(ac.ctx.Rip).c_str(),
                              hex64(ac.ctx.Dr7).c_str());
                        const uint64_t preRip = ac.ctx.Rip;
                        const bool ok = koz.onHit(ac);
                        // v6: 0x4C raw-syscall cagrisi TF bekliyorsa ipligi isaretle.
                        if (koz.fwTfPending && !koz.fwTfTid)
                            koz.fwTfTid = ev.dwThreadId;
                        dbg.syncContextDrs(ac);
                        // RIP ilerlemediyse ve adreste hala donanim BP varsa RF=1
                        // yak, yoksa ayni komut sonsuz SINGLE_STEP dongusune girer.
                        if (ac.ctx.Rip == preRip && dbg.hardwareActive(preRip))
                            ac.ctx.EFlags |= 0x10000u;                  // RF (Resume Flag)
                        dbg.setContext(ev.dwThreadId, ac);
                        handled = true;
                        if (!ok) {
                            printf("\n[KozVM] Bir hata olustu; hedef duraklatildi. Devam etmek "
                                   "icin Enter (cikmak icin Ctrl+C)...\n");
                            std::string dummy;
                            std::getline(std::cin, dummy);
                        }
                    } else if (handled) {
                        dbg.syncContextDrs(ac);
                        dbg.setContext(ev.dwThreadId, ac);
                    } else {
                        vlogf("  hedefin kendi trap/int1'i hedefe gecirildi.");
                        cont = DBG_EXCEPTION_NOT_HANDLED; // hedefin kendi trap/int1'i
                    }
                } else {
                    vlogf("  bilinmeyen istisna hedefe gecirildi.");
                    cont = DBG_EXCEPTION_NOT_HANDLED; // diger istisnalar hedefe gecsin (C++/SEH vb.)
                }
                break;
            }
            default:
                break;
        }
        if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont))
            logf("ContinueDebugEvent basarisiz (hata %lu, olay=%s, tid=%lu).",
                 GetLastError(), eventName(ev.dwDebugEventCode),
                 static_cast<unsigned long>(ev.dwThreadId));
        if (finished) break;
        // Ilk devam sonrasi CPUID asama sayaci (CB_RESUMEDEBUG karsiligi)
        if (koz.armed && koz.fastDiscovery() && !koz.interceptionStarted)
            koz.interceptionStarted = GetTickCount64();
        // Baypas tamamlandiysa ve izlenecek kalmadiysa ayris
        if (!detached && koz.bypassComplete && koz.ownedCount() == 0 && cfg.detachAfterBypass) {
            if (DebugActiveProcessStop(dbg.pid)) {
                detached = true;
                logf("Baypas tamamlandi; debugger hedeften ayrisin (anti-debug onlemi).");
                printf("Hedef artik kendi basina calisiyor. Hedef kapaninca istatistikler "
                       "yazilacak.\n");
                break;
            }
        }
    }

    if (detached) {
        // Hedefin kapanmasini bekle (suresiz; Ctrl+C ile pencereden cikabilirsiniz)
        HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, dbg.pid);
        if (h) {
            while (WaitForSingleObject(h, 1000) == WAIT_TIMEOUT) {
                if (g_ctrlC) {
                    printf("\nCikiliyor (hedef calismaya devam ediyor).\n");
                    CloseHandle(h);
                    return 0;
                }
            }
            DWORD code = 0;
            GetExitCodeProcess(h, &code);
            exitCode = code;
            CloseHandle(h);
        }
    }

    if (!systemBreakSeen && !finished)
        logf("UYARI: sistem kesme noktasi hic gelmedi (loader DbgBreakPoint calistirmadi).");
    printStats(koz, dbg, exitCode, startedAt);   // v3: sayaclar sifirlanmadan once
    koz.onDebuggeeExit();
    dbg.closeAllThreadHandles();
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    printf("Cikmak icin Enter'a basin...\n");
    std::string dummy;
    std::getline(std::cin, dummy);
    return 0;
}
