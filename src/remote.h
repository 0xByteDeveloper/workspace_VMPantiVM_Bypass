// KozVM Standalone - hedef surecte uzak cozumleme (modul listesi, export tablolari)
// x64dbg'in M::BaseFromName / DbgValFromString("kernelbase.GetModuleHandleA")
// karsiliklari. Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky)
#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

class Debuggee; // ileri bildirim

struct RemoteModule {
    std::wstring name;   // kucuk harfli, .dll uzantili
    uint64_t base = 0;
    uint64_t size = 0;   // SizeOfImage
};

// Hedefin modul listesi: once PEB Ldr yuruyusu, olmazsa Toolhelp anlik goruntusu.
std::vector<RemoteModule> remoteModules(const Debuggee& dbg);

// Adresten (modul adi + export adi) hedef surecteki gercek uygulamaya coz.
// Kernel32'den baslayarak sirayla denenir; forwarder'lar (kernelbase.LocalAlloc gibi) izlenir.
uint64_t remoteExport(const Debuggee& dbg, const std::vector<std::wstring>& moduleNames,
                      const char* apiName);

// Dogrudan tek modul uzerinden export cozumu (forwarder izlenir), orn. kernelbase.GetModuleHandleA.
uint64_t remoteModuleExport(const Debuggee& dbg, const wchar_t* moduleName, const char* apiName);

// v6: ADRESTEN geri cozumleme — verilen adres hedefin hangi modulunun hangi
// export'ina dusuyor? Emulasyon "bilinmeyen dis calistirma" durumunda cagri
// noktasini gercek API adina cevirip modellemek icin (sahada 394 kosusunda
// emulasyon tam bu yuzden yariyda kalmisti). Adres bir modul araligindaysa ve
// export tablosunda en yakin kucuk RVA'li islev bulunursa true doner.
bool remoteExportByAddress(const Debuggee& dbg, uint64_t address,
                           char* modOut, size_t modCap, char* apiOut, size_t apiCap);
