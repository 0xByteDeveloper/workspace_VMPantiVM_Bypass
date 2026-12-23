// KozVM Standalone - ortak yardimcilar (log, hex)
// Tur uretmek: KozVM (GPLv2, Ivan Kozlovsky) - https://github.com/ivanpotatoes/KozVM
#include "util.h"
#include <windows.h>
#include <cstdio>
#include <cstdarg>
#include <vector>

int g_verboseLog = 0;

static void logFilePath(wchar_t* out, size_t cap) {
    std::vector<wchar_t> buf(32768);
    DWORD n = GetModuleFileNameW(nullptr, buf.data(), 32768);
    std::wstring file(buf.data(), n);
    const std::size_t cut = file.find_last_of(L"\\/");
    std::wstring dir = cut == std::wstring::npos ? std::wstring(L".") : file.substr(0, cut + 1);
    std::wstring full = dir + L"KozVM-Standalone.log";
    wcsncpy(out, full.c_str(), cap - 1);
    out[cap - 1] = 0;
}

static void logWrite(const char* text, bool mirrorConsole) {
    if (mirrorConsole) {
        printf("[KozVM] %s\n", text);
        fflush(stdout);
    }
    wchar_t path[32768];
    logFilePath(path, 32768);
    FILE* f = _wfopen(path, L"a");
    if (!f) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);
    fprintf(f, "%02u:%02u:%02u.%03u %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, text);
    fclose(f);
}

static void logFormat(const char* fmt, va_list ap, bool mirrorConsole) {
    char text[2048];
    vsnprintf(text, sizeof(text) - 1, fmt, ap);
    text[sizeof(text) - 1] = 0;
    logWrite(text, mirrorConsole);
}

void logf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    logFormat(fmt, ap, true);
    va_end(ap);
}

void vlogf(const char* fmt, ...) {
    if (!g_verboseLog) return;
    va_list ap;
    va_start(ap, fmt);
    logFormat(fmt, ap, false);
    va_end(ap);
}

std::string hex64(uint64_t x) {
    char b[32];
    snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(x));
    return std::string(b);
}
