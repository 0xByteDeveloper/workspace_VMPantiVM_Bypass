Unicorn Engine 2.1.4 (Windows x64), degistirilmemis calisma zamani.

Kaynak: https://github.com/unicorn-engine/unicorn/tree/2.1.4
(SHA-256 dogrulanmis pip tekerlegi: unicorn-2.1.4-cp37-abi3-win_amd64.whl,
 orijinal KozVM deposunun tools/fetch_unicorn.py betigidnden ayni sabitlenmis surum.)

Kullanim: yalnizca izole anlik goruntu kesfi icin dinamik yuklenir;
unicorn.dll bulunamazsa KozVM Standalone otomatik olarak statik taramali
guard sayfali yedek kesfe duser. Arama sirasi:
  1) aracin yanindaki unicorn.dll
  2) runtime\unicorn.dll  (bu pakette)
  3) KozVM\unicorn.dll
  4) runtime\x64\unicorn.dll
  5) sistem arama yolu

Windows 10/11'de ek kurulum gerekmez. Eski Windows'ta VC++ x64 calisma zamani
(VCRUNTIME140.dll + Universal CRT) gerekir.

COPYING ve COPYING.LGPL2 dosyalari bu calisma zamani ile birlikte tutulmalidir.
