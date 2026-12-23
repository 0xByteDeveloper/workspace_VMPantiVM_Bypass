// test_dispatcher_pattern.cpp — v7 dispatcher desen yardimcilarinin birim testi.
// Saf fonksiyonlar (pattern.h + lde.cpp) Linux g++ ile derlenir; Win32 bagimliligi yok.
#include "../src/pattern.h"
#include <cstdio>
#include <cstring>
#include <vector>
#include <cstdint>

static int failures = 0;
static void check(bool ok, const char* what) {
    printf("[%s] %s\n", ok ? "OK " : "FAIL", what);
    if (!ok) ++failures;
}

// Donus adresi 'ret' ile biten pencere kur: window'un son bayti ret-1'dir.
struct Win {
    std::vector<uint8_t> b;
    void tail(const uint8_t* t, size_t n) { b.insert(b.end(), t, t + n); }
    void pad(size_t n) { b.insert(b.end(), n, 0x90); }
};

static void testBackwardE8Verified() {
    const uint64_t base = 0x140001000;
    Win w;
    w.pad(9);
    const uint64_t ret = base + 9 + 5;                 // cagri komutu 5 bayt
    const uint64_t gadget = 0x140002000;               // hedef
    const int32_t rel = static_cast<int32_t>(gadget - ret);
    uint8_t e8[5] = {0xE8, 0, 0, 0, 0};
    memcpy(e8 + 1, &rel, 4);
    w.tail(e8, 5);
    KvmDisp d{};
    const bool ok = kvmBackwardCall(w.b.data(), w.b.size(), base, gadget, &d);
    check(ok, "E8 geriye cozum: bulundu");
    check(ok && d.addr == ret - 5 && d.len == 5 && !d.isJmp && d.verified,
          "E8 geriye cozum: adres/uzunluk/call/dogrulandi");
    // yanlis gadget ile: dogrulanamaz -> bulunmamali
    check(!kvmBackwardCall(w.b.data(), w.b.size(), base, gadget + 8, &d),
          "E8 geriye cozum: yanlis hedef reddedildi");
    // gadget=0 (dogrulama yok): bulunur ama verified=0
    check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && !d.verified,
          "E8 geriye cozum: dogrulama istenmezse unverified kabul");
}

static void testBackwardIndirect() {
    const uint64_t base = 0x140003000;
    {   // FF D3 = call rbx
        Win w;
        w.pad(14);
        const uint8_t t[] = {0xFF, 0xD3};
        w.tail(t, 2);
        KvmDisp d{};
        check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && d.len == 2 &&
                  d.addr == base + w.b.size() - 2 && !d.isJmp,
              "FF D3 (call rbx) geriye cozum");
    }
    {   // 41 FF D3 = call r11 (REX'li; kisa bolunme DEGIL, uzun aday kazanmali)
        Win w;
        w.pad(13);
        const uint8_t t[] = {0x41, 0xFF, 0xD3};
        w.tail(t, 3);
        KvmDisp d{};
        check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && d.len == 3,
              "41 FF D3 (call r11) 3 bayt olarak cozuldu");
    }
    {   // FF 15 disp32 = call [rip+disp]
        Win w;
        w.pad(10);
        const uint8_t t[] = {0xFF, 0x15, 0x10, 0x00, 0x00, 0x00};
        w.tail(t, 6);
        KvmDisp d{};
        check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && d.len == 6 && !d.isJmp,
              "FF 15 disp32 (call [rip+..]) cozum");
    }
    {   // FF 25 disp32 = jmp [rip+disp] (kuyruk cagri)
        Win w;
        w.pad(10);
        const uint8_t t[] = {0xFF, 0x25, 0x10, 0x00, 0x00, 0x00};
        w.tail(t, 6);
        KvmDisp d{};
        check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && d.len == 6 && d.isJmp,
              "FF 25 disp32 (jmp [rip+..]) cozum");
    }
}

static void testBackwardPhantom() {
    // LAB KANITI (Wine, v7 ilk kosu): 'mov eax,r14d' (44 89 F0) son bayti F0;
    // geriye cozum 'F0 FF D3' = "lock call rbx" SANALI uretti, gercek cagri
    // 2 bayt 'FF D3' idi. Legacy prefix'li adaylar reddedilmeli.
    const uint64_t base = 0x140005000;
    Win w;
    w.pad(12);
    const uint8_t t[] = {0x44, 0x89, 0xF0, 0xFF, 0xD3};   // mov eax,r14d + call rbx
    w.tail(t, 5);
    KvmDisp d{};
    check(kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d) && d.len == 2 &&
              d.addr == base + w.b.size() - 2,
          "F0 hayaleti reddedildi; gercek FF D3 (2 bayt) bulundu");
}

static void testBackwardNegative() {
    const uint64_t base = 0x140004000;
    {   // sonunda ret (C3): dispatcher olamaz
        Win w;
        w.pad(15);
        const uint8_t t[] = {0xC3};
        w.tail(t, 1);
        KvmDisp d{};
        check(!kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d), "sonunda C3: dispatcher yok");
    }
    {   // sonunda siradan mov (48 89 C1): dispatcher olamaz
        Win w;
        w.pad(13);
        const uint8_t t[] = {0x48, 0x89, 0xC1};
        w.tail(t, 3);
        KvmDisp d{};
        check(!kvmBackwardCall(w.b.data(), w.b.size(), base, 0, &d), "sonunda mov: dispatcher yok");
    }
    {   // pencere cok kucuk
        uint8_t one[] = {0x90};
        check(!kvmBackwardCall(one, 1, 0, 0, nullptr), "1 baytlik pencere reddedilir");
    }
}

static void testStaticDispatcher() {
    const unsigned ssn = 0x36;
    {   // klasik: mov r10d,0x4C ... mov eax,ssn ... call rbx
        std::vector<uint8_t> b;
        const uint8_t setup[] = {0x41, 0xBA, 0x4C, 0x00, 0x00, 0x00};
        const uint8_t ssload[] = {0xB8, 0x36, 0x00, 0x00, 0x00};
        const uint8_t mid[] = {0x48, 0x89, 0x5C, 0x24, 0x08};
        const uint8_t call[] = {0xFF, 0xD3};
        b.insert(b.end(), setup, setup + 6);
        b.insert(b.end(), mid, mid + 5);
        b.insert(b.end(), ssload, ssload + 5);
        b.insert(b.end(), call, call + 2);
        size_t off = 0;
        unsigned len = 0;
        bool isJmp = true;
        check(kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, &off, &len, &isJmp) &&
                  off == 16 && len == 2 && !isJmp,
              "statik desen: mov r10d,0x4C + mov eax,ssn + FF D3");
    }
    {   // B9 (mov ecx,0x4C) varyanti + E8 cagri
        std::vector<uint8_t> b;
        const uint8_t setup[] = {0xB9, 0x4C, 0x00, 0x00, 0x00};
        const uint8_t ssload[] = {0xB8, 0x36, 0x00, 0x00, 0x00};
        const uint8_t call[] = {0xE8, 0x10, 0x00, 0x00, 0x00};
        b.insert(b.end(), ssload, ssload + 5);
        b.insert(b.end(), setup, setup + 5);
        b.insert(b.end(), call, call + 5);
        size_t off = 0;
        unsigned len = 0;
        bool isJmp = false;
        check(kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, &off, &len, &isJmp) &&
                  off == 10 && len == 5 && !isJmp,
              "statik desen: ters sirada mov eax,ssn + mov ecx,0x4C + E8");
    }
    {   // 49 C7 C2 (mov r10,0x4C) varyanti + E9 kuyruk jmp
        std::vector<uint8_t> b;
        const uint8_t setup[] = {0x49, 0xC7, 0xC2, 0x4C, 0x00, 0x00, 0x00};
        const uint8_t ssload[] = {0xB8, 0x36, 0x00, 0x00, 0x00};
        const uint8_t call[] = {0xE9, 0x10, 0x00, 0x00, 0x00};
        b.insert(b.end(), setup, setup + 7);
        b.insert(b.end(), ssload, ssload + 5);
        b.insert(b.end(), call, call + 5);
        size_t off = 0;
        unsigned len = 0;
        bool isJmp = false;
        check(kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, &off, &len, &isJmp) &&
                  off == 12 && len == 5 && isJmp,
              "statik desen: mov r10,0x4C + mov eax,ssn + E9 (jmp)");
    }
    {   // yanlis SSN: bulunmamali
        std::vector<uint8_t> b;
        const uint8_t setup[] = {0x41, 0xBA, 0x4C, 0x00, 0x00, 0x00};
        const uint8_t ssload[] = {0xB8, 0x99, 0x00, 0x00, 0x00};
        const uint8_t call[] = {0xFF, 0xD3};
        b.insert(b.end(), setup, setup + 6);
        b.insert(b.end(), ssload, ssload + 5);
        b.insert(b.end(), call, call + 2);
        check(!kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, nullptr, nullptr, nullptr),
              "statik desen: yanlis SSN reddedilir");
    }
    {   // 0x4C kurulumu yoksa: bulunmamali
        std::vector<uint8_t> b;
        const uint8_t ssload[] = {0xB8, 0x36, 0x00, 0x00, 0x00};
        const uint8_t call[] = {0xFF, 0xD3};
        b.insert(b.end(), ssload, ssload + 5);
        b.insert(b.end(), call, call + 2);
        check(!kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, nullptr, nullptr, nullptr),
              "statik desen: 0x4C kurulumu olmadan reddedilir");
    }
    {   // kADEME 2 (SSN'siz gevsek desen): yalniz 0x4C kurulumu + cagri
        std::vector<uint8_t> b;
        const uint8_t setup[] = {0x41, 0xBA, 0x4C, 0x00, 0x00, 0x00};
        const uint8_t mid[] = {0x8B, 0x05, 0x10, 0x00, 0x00, 0x00};   // mov eax,[rip+..] (runtime SSN)
        const uint8_t call[] = {0xFF, 0xD3};
        b.insert(b.end(), setup, setup + 6);
        b.insert(b.end(), mid, mid + 6);
        b.insert(b.end(), call, call + 2);
        size_t off = 0;
        unsigned len = 0;
        bool isJmp = false;
        check(kvmStaticDispatcher(b.data(), b.size(), ssn, false, 0, &off, &len, &isJmp) &&
                  off == 12 && len == 2 && !isJmp,
              "statik desen kADEME 2: SSN'siz mov r10d,0x4C + FF D3");
        // ayni buffer kADEME 1 ile (B8 <ssn> araniyor) bulunMAMALI
        check(!kvmStaticDispatcher(b.data(), b.size(), ssn, true, 0, nullptr, nullptr, nullptr),
              "statik desen kADEME 1: B8-SSN yoksa reddedilir");
    }
}

int main() {
    testBackwardE8Verified();
    testBackwardIndirect();
    testBackwardPhantom();
    testBackwardNegative();
    testStaticDispatcher();
    if (failures) {
        printf("\n%d KONTROL DUSTU\n", failures);
        return 1;
    }
    printf("\nTUM DISPATCHER DESEN TESTLERI GECTI\n");
    return 0;
}
