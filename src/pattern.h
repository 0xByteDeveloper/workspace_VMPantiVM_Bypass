// KozVM Standalone - v7 dispatcher (sabit cagirici) desen yardimcilari
// Platformdan bagimsiz SAF fonksiyonlar: hem canli taramada (kozvm.cpp),
// hem Unicorn kesfinde (discovery.cpp), hem birim testlerde (tests/) kullanilir.
//
// ARKA PLAN (saha kaniti, v5/v6 koşulari): VMProtect 3.9.4 0x4C
// (NtQuerySystemInformation/SystemFirmwareTableInformation) cagrilarda her
// cagruda FARKLI bir "0F 05; C3" (syscall; ret) gadget'i secer — gadget
// ADRESINE koyulan donanim kancasi piyangodur, asil buyuk tamponlu cagriyi
// kacirir. Oysa gadget'a gecisi yapan CALL/JMP komutu VMP kodunda SABIT
// bir adrestedir (saha kaniti: gadget aninda [RSP] = VMP kodu icinde
// donus adresi). v7 bu sabit cagiriciyi (dispatcher) yakalar.
#pragma once
#include "lde.h"
#include <cstdint>
#include <cstddef>
#include <cstring>

// Cozulmus bir dispatcher (cagri komutu) kaydi.
struct KvmDisp {
    uint64_t addr;      // komutun BASLANGIC adresi (gorsel ici, canli adres)
    unsigned len;       // komut uzunlugu (atlamak icin)
    bool isJmp;         // true: jmp (kuyruk cagri), false: call
    bool verified;      // E8/E9 dogrudan hedefi gadget ile dogrulandi
};

// Bir gadget'a aktarim yapan cagri komutunu donus adresinden GERIYE dogru coz.
//  window   : [ret-Len ... ret) baytlari; window[0] sanal adresi addrBase.
//             (yani window'un SON bayti, donus adresinden bir onceki bayt)
//  gadget   : dogrudan E8 hedefi dogrulamasi icin gadget adresi (0 = atla).
//             Giriste [RSP]'de okunan donus adresi, cagri komutunun hemen
//             SONRASIDIR; komut window'un sonunda bitmek zorundadir.
// Oncelik: en uzun adaydan (7) kisa adaya; E8/E9 yalnizca hedef dogrulamasi
// ile kabul edilir (yanlis hedefli dogrudan cagri dispatcher DEGILDIR).
inline bool kvmBackwardCall(const std::uint8_t* window, size_t windowLen, uint64_t addrBase,
                            uint64_t gadget, KvmDisp* out) {
    if (!window || windowLen < 2) return false;
    const unsigned maxL = windowLen < 7 ? static_cast<unsigned>(windowLen) : 7;
    for (unsigned L = maxL; L >= 2; --L) {
        const std::uint8_t* p = window + (windowLen - L);   // aday baslangic
        // v7.1: REX DIŞI (legacy) prefix'li cagri adaylarini REDDET — derleyiciler
        // call/jmp oncesine LOCK/F2/F3/66 vb. koymaz; bunlar komsu komutun SON
        // baytinin call sanilmasi (yanlis hizalama sanalidir). LAB KANITI:
        // 'mov eax,r14d' (44 89 F0) son bayti F0, geriye cozum 'F0 FF D3' =
        // "lock call rbx" sanali uretti; gercek cagri 2 bayt 'FF D3' idi.
        // REX prefix'i (41 FF D3 = call r11 gibi) MEŞRU kabul edilir.
        {
            size_t q = 0;
            bool legacy = false;
            while (q < L) {
                const std::uint8_t b = p[q];
                if ((b & 0xF0) == 0x40) { ++q; continue; }   // REX
                if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                    b == 0x2E || b == 0x36 || b == 0x26 || b == 0x3E || b == 0x64 ||
                    b == 0x65)
                    legacy = true;                            // LOCK/negation/repeat/seg
                break;
            }
            if (legacy) continue;
        }
        const LdeInstruction d = lde64_decode(p, L);
        if (!d.len || d.len != L || d.len > 15 || d.isRet) continue;
        bool isCall = false, isJmp = false, verified = false;
        if (d.opcode == 0xE8 || d.opcode == 0xE9) {
            if (L < 5) continue;               // opcode + rel32 en az 5 bayt
            isCall = d.opcode == 0xE8;
            isJmp = !isCall;
            if (gadget) {
                std::int32_t rel = 0;
                memcpy(&rel, p + L - 4, 4);    // rel32 komutun SON 4 baytidir
                const uint64_t target = addrBase + windowLen +
                                        static_cast<uint64_t>(static_cast<int64_t>(rel));
                if (target != gadget) continue;
                verified = true;
            }
        } else if (d.opcode == 0xFF) {
            // FF /2 = call, FF /4 = jmp. ModRM baytini REX'ten sonra bul.
            size_t q = 0;
            while (q + 1 < L && (p[q] & 0xF0) == 0x40) ++q;   // REX'leri atla
            if (q + 1 >= L || p[q] != 0xFF) continue;
            const unsigned reg = (p[q + 1] >> 3) & 7u;
            if (reg == 2) isCall = true;
            else if (reg == 4) isJmp = true;
            else continue;
        } else {
            continue;
        }
        if (out) {
            out->addr = addrBase + windowLen - L;
            out->len = L;
            out->isJmp = isJmp;
            out->verified = verified;
        }
        return true;
    }
    return false;
}

// Statik dispatcher deseni: cozulmus VMP kodunda 0x4C kontrol rutininin
// cagirma duzenini ara. Iki kademe:
//   KADEME 1 (ssnRequired=true, guclu sinyal):
//     (a) B8 <ssn32>            mov eax, SSN   (SSN derleme aninda gomulu stub'larda)
//     (b) 41 BA 4C 00 00 00     mov r10d, 0x4C  }  uc kurulum biciminden biri,
//         49 C7 C2 4C 00 00 00  mov r10, 0x4C   }  ssn yuklemesinin +-96 baytinda
//         B9 4C 00 00 00        mov ecx, 0x4C   }
//     (c) ssn yuklemesinden sonraki 160 baytta bir call/jmp
//   KADEME 2 (ssnRequired=false, gevsek sinyal): SSN calisma aninda
//   cekildiyse (v6 saha taramasi B8-SSN deseni HIC bulamadi — VMP SSN'i
//   degiskenden yukluyor olabilir) yalniz 0x4C kurulumu + ardindan call/jmp
//   aranir. Yanlis pozitifler vurus aninda R10=0x4C/RAX=SSN dogrulamasiyla
//   etkisizdir (yalnizca gecis maliyeti odemis olur).
// from: taramanin baslangic konumu (imlecli kullanim icin); donuste callOff
// buffer ici cagri komutu konumudur. Bulunamazsa false.
inline bool kvmStaticDispatcher(const std::uint8_t* buf, size_t len, unsigned ssn,
                               bool ssnRequired, size_t from, size_t* callOff,
                               unsigned* callLen, bool* isJmpOut) {
    if (!buf || len < 8) return false;
    if (ssnRequired && !ssn) return false;
    const std::uint8_t ssnb[4] = {
        static_cast<std::uint8_t>(ssn & 0xFF),
        static_cast<std::uint8_t>((ssn >> 8) & 0xFF),
        static_cast<std::uint8_t>((ssn >> 16) & 0xFF),
        static_cast<std::uint8_t>((ssn >> 24) & 0xFF)};
    for (size_t i = from; i + 5 <= len; ++i) {
        size_t anchorEnd = 0;
        if (ssnRequired) {
            // (a) SSN yuklemesi
            if (buf[i] != 0xB8 || memcmp(buf + i + 1, ssnb, 4) != 0) continue;
            // (b) 0x4C kurulum deseni: ssn yuklemesinin cevresinde mi?
            const size_t lo = i > 96 ? i - 96 : 0;
            const size_t hi = len < i + 96 ? len : i + 96;
            bool fourC = false;
            size_t atEnd = 0;
            for (size_t j = lo; !fourC && j < hi; ++j) {
                if (j + 6 <= hi && buf[j] == 0x41 && buf[j + 1] == 0xBA && buf[j + 2] == 0x4C &&
                    !buf[j + 3] && !buf[j + 4] && !buf[j + 5]) {
                    fourC = true;
                    atEnd = j + 6;                                  // mov r10d, 0x4C
                } else if (j + 7 <= hi && buf[j] == 0x49 && buf[j + 1] == 0xC7 &&
                           buf[j + 2] == 0xC2 && buf[j + 3] == 0x4C && !buf[j + 4] &&
                           !buf[j + 5] && !buf[j + 6]) {
                    fourC = true;
                    atEnd = j + 7;                                  // mov r10, 0x4C
                } else if (j + 5 <= hi && buf[j] == 0xB9 && buf[j + 1] == 0x4C &&
                           !buf[j + 2] && !buf[j + 3] && !buf[j + 4]) {
                    fourC = true;
                    atEnd = j + 5;                                  // mov ecx, 0x4C
                }
            }
            if (!fourC) continue;
            anchorEnd = i + 5 > atEnd ? i + 5 : atEnd;   // iki yuklemeden sonra gelen
        } else {
            // KADEME 2: dogrudan 0x4C kurulum deseni (SSN bagimsiz)
            if (i + 6 <= len && buf[i] == 0x41 && buf[i + 1] == 0xBA && buf[i + 2] == 0x4C &&
                !buf[i + 3] && !buf[i + 4] && !buf[i + 5]) {
                anchorEnd = i + 6;                                  // mov r10d, 0x4C
            } else if (i + 7 <= len && buf[i] == 0x49 && buf[i + 1] == 0xC7 &&
                       buf[i + 2] == 0xC2 && buf[i + 3] == 0x4C && !buf[i + 4] &&
                       !buf[i + 5] && !buf[i + 6]) {
                anchorEnd = i + 7;                                  // mov r10, 0x4C
            } else if (buf[i] == 0xB9 && buf[i + 1] == 0x4C && !buf[i + 2] &&
                       !buf[i + 3] && !buf[i + 4]) {
                anchorEnd = i + 5;                                  // mov ecx, 0x4C
            } else {
                continue;
            }
        }
        // (c) yuklemelerden SONRAKI ilk call/jmp komutu
        const size_t stop = len < anchorEnd + 176 ? len : anchorEnd + 176;
        size_t k = anchorEnd;
        while (k < stop) {
            const LdeInstruction d = lde64_decode(buf + k, stop - k);
            if (!d.len) { ++k; continue; }
            bool isCall = false, isJmp = false;
            if (d.opcode == 0xE8) isCall = true;
            else if (d.opcode == 0xE9) isJmp = true;
            else if (d.opcode == 0xFF && k + 1 < stop) {
                // modrm baytini prefix'lerden sonra bul
                size_t q = k;
                while (q < stop && (buf[q] == 0x66 || buf[q] == 0x67 || buf[q] == 0xF0 ||
                                    buf[q] == 0xF2 || buf[q] == 0xF3 || buf[q] == 0x2E ||
                                    buf[q] == 0x36 || buf[q] == 0x26 || buf[q] == 0x3E ||
                                    buf[q] == 0x64 || buf[q] == 0x65 || (buf[q] & 0xF0) == 0x40))
                    ++q;
                if (q + 1 < stop && buf[q] == 0xFF) {
                    const unsigned reg = (buf[q + 1] >> 3) & 7u;
                    if (reg == 2) isCall = true;
                    else if (reg == 4) isJmp = true;
                }
            }
            if ((isCall || isJmp) && !d.isRet) {
                if (callOff) *callOff = k;
                if (callLen) *callLen = d.len;
                if (isJmpOut) *isJmpOut = isJmp;
                return true;
            }
            k += d.len;
        }
    }
    return false;
}
