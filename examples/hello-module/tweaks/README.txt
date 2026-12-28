Place opt-in module tweaks here as matching pairs:
  <Name>.dylib  (FAT arm64 + arm64e, signed --pagesize 16384)
  <Name>.plist  (with Filter.Bundles / Filter.Executables / Mode)

XnuSULoader.dylib only loads tweaks from enabled modules and is only inserted
into processes that both grant XNUSU_PROF_TWEAK_INJECT and match an active filter.
