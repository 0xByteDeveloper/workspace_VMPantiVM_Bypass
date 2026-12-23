// test_rawtarget3.cpp — CRT'SIZ, VMP 3.9.4 "gadget piyangosu" zinciri taklidi:
//   raw entry -> CPUID 3 yaprak -> LocalAlloc(FWINFO + VMware dizgileri) ->
//   ntdll PE export tablosundan NtQSI SSN'ini dogrudan oku ->
//   8 ayri "syscall; ret" gadget'i (her biri FARKLI adreste, test_raw2'deki
//   TEK inline syscall'un aksine) ->
//   sabit cagirici qsiDispatch() her cagride BASKA bir gadget'i secer
//   (mov r10,0x4C; rdx/8/9; mov eax,ssn; call *rbx) — v6 saha kanitinin
//   birebir modeli: gadget adresi cagri basina degisir, CAGIRICI sabittir ->
//   GetModuleHandleA("sbiedll.dll") -> WriteFile ile sonuc -> ExitProcess.
//
// LAB KABUL (Wine): KozVM v7 logunda "0x4C SABIT CAGIRICI kancalandi" ve her
// cagri icin "SABIT CAGIRICIDA yakalandi" satirlari; hedef 0x80000004/crash
// OLMADAN kapanir. GERCek Windows kabul: "SONUC: VMware SILINDI" + cikis 0.
//
// Derleme (Zig): python3 -m ziglang c++ -target x86_64-windows-gnu -nostdlib \
//   -Wl,-e:rawEntry -lkernel32 -O2 test_rawtarget3.cpp -o test_raw3.exe
#include <windows.h>
#include <stdint.h>

extern "C" {

// --- 8 gadget: her biri ayri adreste "syscall; ret" (govdeleri farkli uzunlukta
// --- ki derleyici ayni-kod katlamasi yapmasin). VMP .I C bolmesindeki coklu
// --- 0F 05; C3 gadget'larinin modeli.
asm(
".text\n"
".globl g_gadget0\n g_gadget0: syscall\n ret\n"
".globl g_gadget1\n g_gadget1: nop\n syscall\n ret\n"
".globl g_gadget2\n g_gadget2: nop\n nop\n syscall\n ret\n"
".globl g_gadget3\n g_gadget3: nop\n nop\n nop\n syscall\n ret\n"
".globl g_gadget4\n g_gadget4: nop\n nop\n nop\n nop\n syscall\n ret\n"
".globl g_gadget5\n g_gadget5: nop\n nop\n nop\n nop\n nop\n syscall\n ret\n"
".globl g_gadget6\n g_gadget6: nop\n nop\n nop\n nop\n nop\n nop\n syscall\n ret\n"
".globl g_gadget7\n g_gadget7: nop\n nop\n nop\n nop\n nop\n nop\n nop\n syscall\n ret\n"
);
void g_gadget0();
void g_gadget1();
void g_gadget2();
void g_gadget3();
void g_gadget4();
void g_gadget5();
void g_gadget6();
void g_gadget7();

static void* g_gadgets[8] = {reinterpret_cast<void*>(g_gadget0),
                             reinterpret_cast<void*>(g_gadget1),
                             reinterpret_cast<void*>(g_gadget2),
                             reinterpret_cast<void*>(g_gadget3),
                             reinterpret_cast<void*>(g_gadget4),
                             reinterpret_cast<void*>(g_gadget5),
                             reinterpret_cast<void*>(g_gadget6),
                             reinterpret_cast<void*>(g_gadget7)};
static unsigned g_ssn = 0;                 // ntdll walk'tan doldurulur
static unsigned char* g_fw = 0;            // FWINFO tamponu
static unsigned long g_rl = 0;              // ReturnLength

static void cpuidx(int regs[4], int leaf) {
    __asm__ volatile("cpuid"
                     : "=a"(regs[0]), "=b"(regs[1]), "=c"(regs[2]), "=d"(regs[3])
                     : "a"(leaf), "c"(0));
}

// PE export tablosundan isimle fonksiyon adresi (API kullanmadan)
static const unsigned char* findExport(HMODULE mod, const char* name) {
    const unsigned char* base = reinterpret_cast<const unsigned char*>(mod);
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS64* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress) return 0;
    const IMAGE_EXPORT_DIRECTORY* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        base + dir.VirtualAddress);
    const uint32_t* names = reinterpret_cast<const uint32_t*>(base + ed->AddressOfNames);
    const uint16_t* ords = reinterpret_cast<const uint16_t*>(base + ed->AddressOfNameOrdinals);
    const uint32_t* funcs = reinterpret_cast<const uint32_t*>(base + ed->AddressOfFunctions);
    for (uint32_t i = 0; i < ed->NumberOfNames; ++i) {
        const char* n = reinterpret_cast<const char*>(base + names[i]);
        for (uint32_t j = 0; ; ++j) {
            if (n[j] != name[j]) break;
            if (!n[j]) return base + funcs[ords[i]];
        }
    }
    return 0;
}

static void printStr(const char* s, uint32_t len) {
    DWORD w = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &w, 0);
}

// SABIT CAGIRICI (dispatcher): 'call *%rbx' komutu BU fonksiyon icinde sabit
// adrestedir; her cagride baska bir gadget cagrilsa DAHİ bu noktadan gecer.
// v7 bu noktayi yakalar; v6'nin gadget-adresi kancasi (piyango) gecmisti.
__attribute__((noinline)) static unsigned long qsiDispatch(unsigned char* fw,
                                                           unsigned long cap,
                                                           void* gadget) {
    unsigned long st;
    __asm__ volatile(
        "movq %1, %%rbx\n"           // gadget (cagricta secildi — piyango)
        "movq %2, %%rdx\n"            // SystemInformation (FWINFO)
        "movq %3, %%r8\n"             // SystemInformationLength
        "movq %4, %%r9\n"             // ReturnLength isaretcisi
        "movq $0x4C, %%r10\n"         // SystemFirmwareTableInformation
        "movl %5, %%eax\n"            // NtQSI SSN
        "call *%%rbx\n"               // DISPATCHER: sabit cagri komutu
        : "=a"(st)
        : "r"(gadget), "r"(fw), "r"((uint64_t)(0x10ull + cap)),
          "r"(&g_rl), "r"(g_ssn)
        : "rbx", "rdx", "r8", "r9", "r10", "rcx", "r11", "memory");
    return st;
}

void rawEntry() {
    // 1) CPUID zinciri (VMP 3.9.4 sirasi)
    int regs[4];
    cpuidx(regs, 1);
    cpuidx(regs, 0x40000000);
    cpuidx(regs, 0x40000003);
    printStr("[hedef] cpuid zinciri tamam\n", 28);

    // 2) FWINFO tamponu (LocalAlloc: emulatorde modellenir) + VMware izleri
    g_fw = static_cast<unsigned char*>(LocalAlloc(LMEM_ZEROINIT, 0x2000));
    if (!g_fw) ExitProcess(2);
    uint32_t hdr[4] = {0x52534D42 /* 'RSMB' MSVC BE */, 1 /* Get */, 0, 0x1000};
    for (int i = 0; i < 16; ++i) g_fw[i] = reinterpret_cast<unsigned char*>(hdr)[i];
    const char* a = "VMware, Inc.";
    const char* b = "VMware Virtual Platform";
    for (int i = 0; a[i]; ++i) g_fw[16 + i] = static_cast<unsigned char>(a[i]);
    for (int i = 0; b[i]; ++i) g_fw[48 + i] = static_cast<unsigned char>(b[i]);

    // 3) SSN'i ntdll stub'indan cikar (gercek VMP gibi API cagrısi YOK)
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const unsigned char* stub = findExport(nt, "NtQuerySystemInformation");
    if (stub) {
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
            g_ssn = *reinterpret_cast<const unsigned int*>(stub + 4);
        else if (stub[0] == 0xB8)
            g_ssn = *reinterpret_cast<const unsigned int*>(stub + 1);
    }

    // 4) PIYANGO: cagri 1 kucuk kapasiteyle (C0000023 probe modeli), ardindan
    //    sbiedll, sonra 3 yeniden-sorgu — HER CAGRIDA BASKA GADGET.
    unsigned long st[4];
    st[0] = qsiDispatch(g_fw, 0, g_gadgets[1]);        // probe (kapasite 0)
    GetModuleHandleA("sbiedll.dll");                   // v7: kesif burada DURMAZ
    st[1] = qsiDispatch(g_fw, 0x1000, g_gadgets[3]);
    st[2] = qsiDispatch(g_fw, 0x1000, g_gadgets[5]);
    st[3] = qsiDispatch(g_fw, 0x1000, g_gadgets[7]);
    printStr("[hedef] 4 cagri tamam (gadget 1/3/5/7)\n", 38);

    // 5) Sonuc: temizlik gerceklesitse VM izi kalmaz.
    bool still = false;
    for (int i = 16; i < 16 + 60; ++i)
        if (g_fw[i] == 'V' && g_fw[i + 1] == 'M' && g_fw[i + 2] == 'w') { still = true; break; }
    if (still) printStr("[hedef] SONUC: VMware HALEN VAR\n", 31);
    else printStr("[hedef] SONUC: VMware SILINDI\n", 29);
    ExitProcess(still ? 1 : 0);
}

} // extern "C"
