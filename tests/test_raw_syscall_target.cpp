// test_rawtarget2.cpp — CRT'SIZ, VMP 3.9.4 zincir taklidi (keşif asama-1 temiz):
//   raw entry -> CPUID 3 yaprak -> LocalAlloc -> VMware dizgileri ->
//   ntdll PE export tablosundan NtQSI stub'ini DOGRUDAN oku (API yok) ->
//   raw syscall (mov r10,0x4C; rdx/8/9; mov eax,<ssn>; syscall) ->
//   GetModuleHandleA("sbiedll.dll") [emulasyon "temiz bitti" ile kapanir] ->
//   WriteFile ile sonuc (yalniz canli kosuda) -> ExitProcess
// Derleme: -nostdlib -Wl,-e:rawEntry -lkernel32
#include <windows.h>
#include <stdint.h>

extern "C" {

static void cpuidx(int regs[4], int leaf) {
    __asm__ volatile("cpuid"
                     : "=a"(regs[0]), "=b"(regs[1]), "=c"(regs[2]), "=d"(regs[3])
                     : "a"(leaf), "c"(0));
}

// PE export tablosundan isimle fonksiyon adresi (hedef icinde, API kullanmadan)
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

void rawEntry() {
    // 1) CPUID zinciri (VMP 3.9.4 sirasi)
    int regs[4];
    cpuidx(regs, 1);
    cpuidx(regs, 0x40000000);
    cpuidx(regs, 0x40000003);
    printStr("[hedef] cpuid zinciri tamam\n", 27);

    // 2) FWINFO tamponu (LocalAlloc: emulatorde modelleni)
    unsigned char* buf = static_cast<unsigned char*>(
        LocalAlloc(LMEM_ZEROINIT, 0x2000));
    if (!buf) ExitProcess(2);
    uint32_t hdr[4] = {0x52534D42 /* 'RSMB' MSVC BE */, 1 /* Get */, 0, 0x1000};
    for (int i = 0; i < 16; ++i) buf[i] = reinterpret_cast<unsigned char*>(hdr)[i];
    const char* a = "VMware, Inc.";
    const char* b = "VMware Virtual Platform";
    for (int i = 0; a[i]; ++i) buf[16 + i] = static_cast<unsigned char>(a[i]);
    for (int i = 0; b[i]; ++i) buf[48 + i] = static_cast<unsigned char>(b[i]);

    // 3) ntdll stub'ini dogrudan oku (GetProcAddress yok — export walk)
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const unsigned char* stub = findExport(nt, "NtQuerySystemInformation");
    unsigned int ssn = 0;
    if (stub) {
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
            ssn = *reinterpret_cast<const unsigned int*>(stub + 4);
        else if (stub[0] == 0xB8)
            ssn = *reinterpret_cast<const unsigned int*>(stub + 1);
    }
    // 4) raw syscall (VMP duzeni: R10=sinif, RDX=tampon, R8=uzunluk, R9=*RL, EAX=ssn)
    unsigned long rl = 0;
    long st = -1;
    void* info = buf;
    unsigned long len = 0x1000;
    unsigned long* prl = &rl;
    __asm__ volatile(
        "movq %1, %%r10\n"
        "movq %2, %%rdx\n"
        "movq %3, %%r8\n"
        "movq %4, %%r9\n"
        "movl %5, %%eax\n"
        "syscall\n"
        : "=a"(st)
        : "r"((uint64_t)0x4C), "r"(info), "r"((uint64_t)len), "r"(prl), "r"(ssn)
        : "r10", "rdx", "r8", "r9", "rcx", "r11", "memory");
    printStr("[hedef] raw 0x4C cagrildi\n", 24);

    // 5) VMP zincirinin son adimi
    GetModuleHandleA("sbiedll.dll");

    // 6) sonuc (yalniz canli)
    bool still = false;
    for (int i = 16; i < 16 + 60; ++i)
        if (buf[i] == 'V' && buf[i + 1] == 'M' && buf[i + 2] == 'w') { still = true; break; }
    if (still) printStr("[hedef] SONUC: VMware HALEN VAR\n", 31);
    else printStr("[hedef] SONUC: VMware SILINDI\n", 29);
    ExitProcess(still ? 1 : 0);
}

} // extern "C"
