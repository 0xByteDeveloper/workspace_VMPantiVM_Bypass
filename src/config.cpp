// KozVM Standalone - ayar dosyasi (INI)
// Orijinal KozVM.dp64.ini bicimiyle uyumlu [Settings]/[Options] bolumleri.
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "config.h"
#include <windows.h>
#include <vector>
#include <cstdio>

static std::wstring exeDirectory() {
    std::vector<wchar_t> buf(32768);
    DWORD n = GetModuleFileNameW(nullptr, buf.data(), 32768);
    std::wstring file(buf.data(), n);
    const std::size_t cut = file.find_last_of(L"\\/");
    return cut == std::wstring::npos ? std::wstring(L".") : file.substr(0, cut + 1);
}

std::wstring Config::path() const {
    return exeDirectory() + L"KozVM-Standalone.ini";
}

void Config::load() {
    const std::wstring ini = path();
    profile = GetPrivateProfileIntW(L"Settings", L"Profile", profile, ini.c_str());
    autoStart = GetPrivateProfileIntW(L"Settings", L"AutoArm", autoStart ? 1 : 0, ini.c_str()) != 0;
    hideDebugger = GetPrivateProfileIntW(L"Settings", L"HideDebugger", hideDebugger ? 1 : 0, ini.c_str()) != 0;
    detachAfterBypass = GetPrivateProfileIntW(L"Settings", L"DetachAfterBypass", detachAfterBypass ? 1 : 0, ini.c_str()) != 0;
    firmwareRetry = GetPrivateProfileIntW(L"Settings", L"FirmwareRetry", firmwareRetry ? 1 : 0, ini.c_str()) != 0;
    verboseLog = GetPrivateProfileIntW(L"Settings", L"VerboseLog", verboseLog ? 1 : 0, ini.c_str()) != 0;
    dispatcherHook = GetPrivateProfileIntW(L"Settings", L"Dispatcher", dispatcherHook ? 1 : 0, ini.c_str()) != 0;
    stage2FullRun = GetPrivateProfileIntW(L"Settings", L"Stage2Full", stage2FullRun ? 1 : 0, ini.c_str()) != 0;
    discoveryTimeoutMs = static_cast<int>(GetPrivateProfileIntW(L"Settings", L"DiscoveryTimeoutMs",
                                                                discoveryTimeoutMs <= 0 ? 0 :
                                                                static_cast<UINT>(discoveryTimeoutMs),
                                                                ini.c_str()));
    cpuidOption = GetPrivateProfileIntW(L"Options", L"CPUID", cpuidOption ? 1 : 0, ini.c_str()) != 0;
    firmwareOption = GetPrivateProfileIntW(L"Options", L"Firmware", firmwareOption ? 1 : 0, ini.c_str()) != 0;
    moduleOption = GetPrivateProfileIntW(L"Options", L"Sandboxie", moduleOption ? 1 : 0, ini.c_str()) != 0;
    smbiosSanitize = GetPrivateProfileIntW(L"Options", L"SmbiosSanitize", smbiosSanitize ? 1 : 0, ini.c_str()) != 0;
}

void Config::save() const {
    const std::wstring ini = path();
    wchar_t id[16];
    swprintf(id, 15, L"%d", profile);
    WritePrivateProfileStringW(L"Settings", L"Profile", id, ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"AutoArm", autoStart ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"HideDebugger", hideDebugger ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"DetachAfterBypass", detachAfterBypass ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"FirmwareRetry", firmwareRetry ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"VerboseLog", verboseLog ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"Dispatcher", dispatcherHook ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Settings", L"Stage2Full", stage2FullRun ? L"1" : L"0", ini.c_str());
    wchar_t tmo[16];
    swprintf(tmo, 15, L"%d", discoveryTimeoutMs);
    WritePrivateProfileStringW(L"Settings", L"DiscoveryTimeoutMs", tmo, ini.c_str());
    WritePrivateProfileStringW(L"Options", L"CPUID", cpuidOption ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Options", L"Firmware", firmwareOption ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Options", L"Sandboxie", moduleOption ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Options", L"SmbiosSanitize", smbiosSanitize ? L"1" : L"0", ini.c_str());
}
