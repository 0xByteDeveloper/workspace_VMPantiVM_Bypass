#!/usr/bin/env python3
# v4 vs v5 — 0x4C uzunluk cozumleme karsilastirmasi (kullanicinin saha degerleriyle).
# v4: cap=[+0x08] (TableID!), filled=[+0x0C] (kapasite), real = filled<=cap ? filled : cap
# v5: NTSTATUS kontrol + *ReturnLength oncelikli, kapasite/sysLen ust siniri, parcali okuma.

def v4_len(fwinfo_bytes):
    cap = int.from_bytes(fwinfo_bytes[0x08:0x0C], "little")
    filled = int.from_bytes(fwinfo_bytes[0x0C:0x10], "little")
    real = filled if (filled and filled <= cap) else (cap if cap else 0)
    return real

def v5_len(fwinfo_bytes, retlen_value, status, syslen):
    if status != 0:
        return ("SKIP", f"NTSTATUS={status:#x} veri yok")
    from_rl = retlen_value - 0x10 if (retlen_value and retlen_value > 0x10 and retlen_value < 0x200000) else 0
    capacity = int.from_bytes(fwinfo_bytes[0x0C:0x10], "little")
    limit = capacity if (capacity and capacity <= 0x100000) else 0
    by_sys = (syslen - 0x10) if (syslen > 0x10 and syslen < 0x100010) else 0
    if by_sys and (not limit or by_sys < limit):
        limit = by_sys
    length = from_rl if from_rl else limit
    if from_rl and limit and limit < length:
        length = limit
    return length or 0

# Sahadan (23:17:37.601): "tampon (31288FF408, 131072 bayt) okunamadi"
# FWINFO 31288FF3F8: +0x08 = TableID (ACPI FOURCC, orn. 'FACP'), +0x0C = 0x20000
FACP = 0x50434146
fwinfo = bytearray(0x10)
fwinfo[0x00:0x04] = b"ACPI"[::-1]      # provider little-endian FOURCC duzeni
fwinfo[0x04:0x08] = (1).to_bytes(4, "little")   # Action = Get
fwinfo[0x08:0x0C] = FACP.to_bytes(4, "little")   # TableID = 'FACP'
fwinfo[0x0C:0x10] = (0x20000).to_bytes(4, "little")  # kapasite

CASES = [
    # (isim, retlen, status, syslen, gercek_yazilan_veri)
    ("Saha vakasi (ACPI FACP, basarili sorgu)", 0x94, 0x0, 0x20010, 0x84),
    ("RSMB tam dolum (TableID=0, basarili)", 0x1CE4, 0x0, 0x20010, 0x1CD4),
    ("BUFFER_TOO_SMALL (yeniden deneme bekle)", 0x94, 0xC0000023, 0x20010, 0),
    ("ReturnLength okunamadi (kapasiteye dus, parcali okuma kurtarir)", 0, 0x0, 0x20010, 0x20000),
]

ok = True
print(f"{'Vaka':55s} | v4 sonuc        | v5 sonuc")
print("-" * 110)
for name, rl, status, syslen, written in CASES:
    fw = bytearray(fwinfo)
    fw[0x08:0x0C] = (FACP if "RSMB" not in name else 0).to_bytes(4, "little")
    v4 = v4_len(fw)
    v5 = v5_len(fw, rl, status, syslen)
    # stack benzetimi: yalnizca 'written' bayt commit edilmis; v4'un tek-parca okumasi
    # written < v4 ise basarisiz sayilir; v5 parcali okur (0x800 parca, hepsi written
    # icindeyse tam okunur).
    v4_reads_ok = written >= v4 and v4 > 0
    v5_reads_ok = isinstance(v5, int) and v5 > 0 and written >= v5
    if isinstance(v5, tuple):
        v5_str, okflag = v5[1], (v5[0] == "SKIP" and status != 0)
        v5_ok = okflag
    else:
        v5_str, v5_ok = f"len={v5:#x}", v5_reads_ok
    v4_str = f"len={v4:#x} {'OK' if v4_reads_ok else 'OKUMA PATLAR'}"
    if "RSMB" in name:
        v4_str = f"len=0 (sessiz atlandi)"
    print(f"{name:55s} | {v4_str:16s} | {v5_str}")
    # dogrulamalar
    if "Saha" in name:
        assert v4 == 0x20000, "v4 saha uzunlugu logdaki 131072 ile usmeli"
        assert v5 == 0x84, f"v5 FACP gercek boyutu 0x84 olmali, oldu {v5:#x}"
    if "RSMB" in name:
        assert v5 == 0x1CD4, "v5 RSMB *RL tabanli olmali"
    if "BUFFER_TOO" in name:
        assert v5[0] == "SKIP", "v5 basarisiz sorguyu atlamali"

print()
print("SONUC: v4 saha vakasinda tam olarak logdaki 131072 bayti okumaya calisiyordu")
print("       (stack'in yazilmamis kuyrugu -> ReadProcessMemory hatasi -> 0 temizlik).")
print("       v5 ayni vakada 0x84 bayt okur (0x800'lik parcalarla) ve temizler.")
print("TUM UZUNLUK SIMULASYON DOGRULAMALARI GECTI" if ok else "")
