// KozVM Standalone - x86-64 komut uzunlugu cozumleyici (LDE)
// x64dbg'in DbgDisasmFastAt'sinin yerine gecen, kullanim amacina yeterli uzunluk kod cozucu.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#pragma once
#include <cstdint>
#include <cstddef>

struct LdeInstruction {
    unsigned len;        // toplam komut uzunlugu; cozulemezse 0
    std::uint8_t opcode; // esas opcode bayti (prefix sonrasi; 0F ikinci bayt)
    bool isRet;          // ret/retf (C2/C3/CA/CB) ve F3(rep) prefix'i yoksa
    bool isBranch;       // jmp/jcc/call/loop (E9/EB dahil)
    bool isDirectJmp;    // dogrudan jmp (E9 veya EB)
    bool hasRexW;        // REX.W bayragi
    bool has66;          // operand boyutu prefix'i
};

// Bir x86-64 komutunu cozer. avail: okunabilir bayt sayisi.
LdeInstruction lde64_decode(const std::uint8_t* code, std::size_t avail);
