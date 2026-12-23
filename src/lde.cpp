// KozVM Standalone - x86-64 komut uzunlugu cozumleyici (LDE)
// Klasik x86-64 kodlama yapisina (legacy prefix, REX, 1/2/3 bayt opcode,
// ModRM/SIB/disp/imm, VEX) dayali tablolendirme; cozulemeyen komut => len=0.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "lde.h"

namespace {

enum OpFlag : std::uint8_t {
    F_NONE = 0,
    F_M    = 1,   // ModRM icerir
    F_I8   = 2,   // 1 bayt anlik deger
    F_IOSZ = 4,   // 66'ya gore 4/2 bayt
    F_IOSZW= 8,   // REX.W ? 8 : (66 ? 2 : 4)  (B8+ mov r, imm)
    F_I16  = 16,  // sabit 2 bayt
    F_I32F = 32,  // sabit 4 bayt (jcc rel32, call rel32, push imm32)
    F_COND = 64,  // F6/F7: ModRM.reg<=1 ise imm (test)
    F_MOFFS= 128, // moffs (adres boyutuna gore 8/4)
    F_BAD  = 255  // cozulemez
};

inline bool bad(std::uint8_t f) { return f == F_BAD; }

// 1 baytlik opcode uzayi (0x00-0xFF); 0F/C4/C5/REX/prefix'ler ayri ele alinir.
std::uint8_t op1(std::uint8_t op) {
    static const std::uint8_t T[256] = {
        /*00*/ 1,1,1,1,2,4,255,255,
        /*08*/ 1,1,1,1,2,4,255,0,
        /*10*/ 1,1,1,1,2,4,255,255,
        /*18*/ 1,1,1,1,2,4,255,1,
        /*20*/ 1,1,1,1,2,4,0,255,
        /*28*/ 1,1,1,1,2,4,0,255,
        /*30*/ 1,1,1,1,2,4,0,255,
        /*38*/ 1,1,1,1,2,4,0,255,
        /*40*/ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, // REX
        /*50*/ 0,0,0,0,0,0,0,0,
        /*58*/ 0,0,0,0,0,0,0,0,
        /*60*/ 255,255,255,1,0,0,0,0,
        /*68*/ 4,1|4,2,1|2,0,0,0,0,
        /*70*/ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // jcc rel8
        /*80*/ 1|2,1|4,1|2,1|2,1,1,1,1,
        /*88*/ 1,1,1,1,1,1,1,1,
        /*90*/ 0,0,0,0,0,0,0,0,
        /*98*/ 0,0,255,0,0,0,0,0,
        /*A0*/ 128,128,128,128,0,0,0,0,
        /*A8*/ 2,4,0,0,0,0,0,0,
        /*B0*/ 2,2,2,2,2,2,2,2,
        /*B8*/ 8,8,8,8,8,8,8,8,
        /*C0*/ 1|2,1|2,16,0,0,0,1|2,1|4,
        /*C8*/ 0 /*ozel enter*/,0,16,0,0,2,255,0,
        /*D0*/ 1,1,1,1,
        /*D4*/ 255,255,255,0,
        /*D8*/ 1,1,1,1,1,1,1,1,
        /*E0*/ 2,2,2,2,2,2,2,2,
        /*E8*/ 32,32,255,2,
        /*EC*/ 0,0,0,0,
        /*F0*/ 0,0,0,0,0,0,1|2|64,1|4|64,
        /*F8*/ 0,0,0,0,0,0,1,1
    };
    return T[op];
}

// 0F sonrasi ikinci bayt icin tablo.
std::uint8_t op2(std::uint8_t op) {
    static const std::uint8_t T[256] = {
        /*00*/ 1,1,1,1,255,0,0,0,
        /*08*/ 0,0,255,0,255,1,0,1|2,
        /*10*/ 1,1,1,1,1,1,1,1,
        /*18*/ 1,1,1,1,1,1,1,1,
        /*20*/ 1,1,1,1,255,255,255,255,
        /*28*/ 1,1,1,1,1,1,1,1,
        /*30*/ 0,0,0,0,0,0,255,0,
        /*38*/ 0 /*0F38*/,255,0 /*0F3A*/,255,255,255,255,255,
        /*40*/ 1,1,1,1,1,1,1,1,
        /*48*/ 1,1,1,1,1,1,1,1,
        /*50*/ 1,1,1,1,1,1,1,1,
        /*58*/ 1,1,1,1,1,1,1,1,
        /*60*/ 1,1,1,1,1,1,1,1,
        /*68*/ 1,1,1,1,1,1,1,1,
        /*70*/ 1|2,1|2,1|2,1|2,1,1,1,0,
        /*78*/ 1,1,255,255,1,1,1,1,
        /*80*/ 32,32,32,32,32,32,32,32,
        /*88*/ 32,32,32,32,32,32,32,32,
        /*90*/ 1,1,1,1,1,1,1,1,
        /*98*/ 1,1,1,1,1,1,1,1,
        /*A0*/ 0,0,0 /*CPUID*/,1,1|2,1,1,1,
        /*A8*/ 0,0,0,1,1|2,1,1,1,
        /*B0*/ 1,1,1,1,1,1,1,1,
        /*B8*/ 1,0,1|2,1,1,1,1,1,
        /*C0*/ 1,1,1|2,1,1|2,1|2,1|2,1,
        /*C8*/ 0,0,0,0,0,0,0,0,
        /*D0*/ 1,1,1,1,1,1,1,1,
        /*D8*/ 1,1,1,1,1,1,1,1,
        /*E0*/ 1,1,1,1,1,1,1,1,
        /*E8*/ 1,1,1,1,1,1,1,1,
        /*F0*/ 1,1,1,1,1,1,1,1,
        /*F8*/ 1,1,1,1,1,1,1,0
    };
    return T[op];
}

// ModRM (+SIB+disp) kac bayt tuketir? avail: modrm konumundan kalan bayt.
std::size_t modrm_bytes(const std::uint8_t* code, std::size_t avail) {
    if (avail < 1) return 0;
    const std::uint8_t m = code[0];
    const std::uint8_t mod = static_cast<std::uint8_t>(m >> 6), rm = static_cast<std::uint8_t>(m & 7u);
    if (mod == 3) return 1;
    std::size_t len = 1;
    if (rm == 4) { // SIB
        if (avail < 2) return 0;
        const std::uint8_t sib = code[1];
        len = 2;
        if (mod == 0 && (sib & 7u) == 5) len += 4;
        else if (mod == 1) len += 1;
        else if (mod == 2) len += 4;
    } else {
        if (mod == 0 && rm == 5) len += 4; // RIP-goreli
        else if (mod == 1) len += 1;
        else if (mod == 2) len += 4;
    }
    if (len > avail) return 0;
    return len;
}

} // namespace

LdeInstruction lde64_decode(const std::uint8_t* code, std::size_t avail) {
    LdeInstruction out{};
    if (!code || avail == 0) { out.len = 0; return out; }

    std::size_t p = 0;
    bool has66 = false, has67 = false, hasF3 = false, hasF2 = false, rexW = false;
    while (p < avail) {
        const std::uint8_t b = code[p];
        if (b == 0x66) { has66 = true; ++p; continue; }
        if (b == 0x67) { has67 = true; ++p; continue; }
        if (b == 0xF0) { ++p; continue; } // LOCK
        if (b == 0xF2) { hasF2 = true; ++p; continue; }
        if (b == 0xF3) { hasF3 = true; ++p; continue; }
        if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65) { ++p; continue; }
        if ((b & 0xF0) == 0x40) { rexW = (b & 8) != 0; ++p; continue; } // son REX gecerli
        break;
    }
    if (p >= avail) { out.len = 0; return out; }

    std::uint8_t op = code[p];
    std::uint8_t flags = 0;
    bool twoByte = false; // 0F uzayi (VEX dahil)

    if (op == 0x0F) {
        if (p + 1 >= avail) { out.len = 0; return out; }
        const std::uint8_t b2 = code[p + 1];
        twoByte = true;
        if (b2 == 0x38 || b2 == 0x3A) {
            if (p + 2 >= avail) { out.len = 0; return out; }
            out.opcode = code[p + 2];
            flags = (b2 == 0x3A) ? static_cast<std::uint8_t>(F_M | F_I8) : static_cast<std::uint8_t>(F_M);
            op = b2;
            p += 3; // 0F + 38/3A + opcode
        } else {
            out.opcode = b2;
            op = b2;
            flags = op2(b2);
            if (bad(flags)) { out.len = 0; return out; }
            p += 2; // 0F + ikinci bayt
        }
    } else if (op == 0xC5) { // VEX2: C5 P0 opcode
        if (p + 2 >= avail) { out.len = 0; return out; }
        twoByte = true;
        out.opcode = code[p + 2];
        flags = op2(out.opcode); // VEX2 her zaman 0F uzayi
        if (bad(flags) || (flags & (F_I32F | F_MOFFS))) { out.len = 0; return out; } // jcc/push/moffs VEX'te tanimsiz
        op = 0;
        p += 3; // C5 + P0 + opcode
    } else if (op == 0xC4) { // VEX3: C4 P1 P2 opcode
        if (p + 3 >= avail) { out.len = 0; return out; }
        twoByte = true;
        const std::uint8_t mmmm = code[p + 1] & 0x1F;
        rexW = (code[p + 2] & 0x80) != 0; // VEX.W
        out.opcode = code[p + 3];
        op = 0;
        if (mmmm == 0x01) flags = op2(out.opcode);
        else if (mmmm == 0x02) flags = F_M;
        else if (mmmm == 0x03) flags = static_cast<std::uint8_t>(F_M | F_I8);
        else { out.len = 0; return out; }
        if (bad(flags) || (flags & (F_I32F | F_MOFFS))) { out.len = 0; return out; }
        p += 4; // C4 + P1 + P2 + opcode
    } else {
        out.opcode = op;
        flags = op1(op);
        if (bad(flags)) { out.len = 0; return out; }
        ++p;
    }

    // handler() yuruyusu icin siniflandirma (VEX: op=0, hicbir bayrak set edilmez).
    if (!twoByte) {
        if (op == 0xC2 || op == 0xC3 || op == 0xCA || op == 0xCB) {
            out.isRet = !hasF3; // F3 C3 = "rep ret", x64dbg metni 'ret' ile baslamaz
            if (hasF3) out.isBranch = true; // ama x64dbg dal olarak isaretler -> handler durur
        }
        if (op == 0xE9 || op == 0xEB) {
            out.isBranch = true;
            out.isDirectJmp = true;
        } else if ((op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3) || op == 0xE8) {
            out.isBranch = true; // jcc rel8 / loop / call
        } else if (op == 0xFF && p < avail) { // FF /2 call, /4 jmp, /5 jmpf
            const std::uint8_t reg = (code[p] >> 3) & 7u;
            if (reg == 2 || reg == 4 || reg == 5) out.isBranch = true;
        }
    } else if (op >= 0x80 && op <= 0x8F) {
        out.isBranch = true; // 0F 8x jcc rel32
    }

    out.hasRexW = rexW;
    out.has66 = has66;

    if (op == 0xC8 && !twoByte) { // enter imm16, imm8 (yalniz 1-bayt uzay)
        if (p + 3 > avail) { out.len = 0; return out; }
        out.len = static_cast<unsigned>(p + 3);
        return out;
    }

    if (flags & F_M) {
        if (p >= avail) { out.len = 0; return out; }
        if (twoByte && op >= 0x20 && op <= 0x23) {
            ++p; // MOV CR/DR: yalnizca mod=11 formu (modrm 1 bayt)
        } else {
            const bool condImm = (flags & F_COND) && ((code[p] >> 3) & 7u) <= 1;
            const std::size_t m = modrm_bytes(code + p, avail - p);
            if (m == 0) { out.len = 0; return out; }
            p += m;
            if ((flags & F_COND) && !condImm) flags &= static_cast<std::uint8_t>(~(F_I8 | F_IOSZ));
        }
    }

    // 66/F2 0F 78 (EXTRQ/INSERTQ) iki imm8 tasir; duz 0F 78 (VMREAD) tasimaz.
    if (twoByte && op == 0x78 && (has66 || hasF2)) p += 2;

    if (flags & F_MOFFS)        p += has67 ? 4 : 8;
    else if (flags & F_I8)      p += 1;
    else if (flags & F_I16)     p += 2;
    else if (flags & F_I32F)    p += 4;
    else if (flags & F_IOSZ)    p += rexW ? 4 : (has66 ? 2 : 4); // REX.W: imm32 isaret-uzatilir
    else if (flags & F_IOSZW)   p += rexW ? 8 : (has66 ? 2 : 4);

    if (p > avail) { out.len = 0; return out; }
    out.len = static_cast<unsigned>(p);
    return out;
}
