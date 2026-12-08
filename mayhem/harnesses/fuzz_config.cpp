// softhsm2.conf parsing (SimpleConfigLoader / Configuration) and the option handling at
// C_Initialize (backend, slots.mechanisms, slots.removable, ...). The input is the config file; a
// pristine token directory is named first so the rest of initialisation has a token to load.
#include "common.h"
#include <filesystem>

namespace fs = std::filesystem;
static std::string g_dir, g_tokendir;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  init_token(&g_tokendir);
  C_Finalize(NULL);
  g_dir = make_tmpdir();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string conf = g_dir + "/softhsm2.conf";
  FILE *f = fopen(conf.c_str(), "wb");
  if (!f) abort();
  fprintf(f, "directories.tokendir = %s\n", g_tokendir.c_str());
  fwrite(data, 1, size, f);
  fclose(f);
  setenv("SOFTHSM2_CONF", conf.c_str(), 1);
  if (C_Initialize(NULL) == CKR_OK) {
    CK_SLOT_ID s[8];
    CK_ULONG n = 8;
    if (C_GetSlotList(CK_FALSE, s, &n) == CKR_OK && n > 0) {
      CK_MECHANISM_TYPE mechs[256];
      CK_ULONG mn = 256;
      if (C_GetMechanismList(s[0], mechs, &mn) == CKR_OK)
        for (CK_ULONG i = 0; i < mn && i < 256; i++) {
          CK_MECHANISM_INFO mi;
          C_GetMechanismInfo(s[0], mechs[i], &mi);
        }
      CK_SESSION_HANDLE h;
      if (C_OpenSession(s[0], CKF_SERIAL_SESSION, NULL, NULL, &h) == CKR_OK) C_CloseSession(h);
    }
    C_Finalize(NULL);
  }
  return 0;
}
