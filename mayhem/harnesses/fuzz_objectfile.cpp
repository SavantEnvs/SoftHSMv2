// Token object files read from disk by the file object-store backend (ObjectFile/OSToken/File).
// A pristine initialised token is made once; per input it is copied to a fresh directory, the
// input is written as an extra <uuid>.object (or, by flag, over token.object), and the library is
// initialised over it, then every visible object is enumerated and its attributes read.
#include "common.h"
#include <dirent.h>
#include <filesystem>

namespace fs = std::filesystem;
static std::string g_template;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  std::string td;
  CK_SLOT_ID slot = init_token(&td);
  // A public data object so the template token holds a real object file too.
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  CK_OBJECT_CLASS c = CKO_DATA;
  CK_BYTE v[] = "value";
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &c, sizeof c}, {CKA_TOKEN, &T, 1}, {CKA_PRIVATE, &F, 1}, {CKA_VALUE, v, 5}};
  CK_OBJECT_HANDLE o;
  if (C_CreateObject(h, t, 4, &o) != CKR_OK) abort();
  C_Finalize(NULL);
  g_template = td;
  return 0;
}

static const CK_ATTRIBUTE_TYPE READ[] = {CKA_CLASS, CKA_KEY_TYPE, CKA_LABEL, CKA_ID, CKA_VALUE, CKA_TOKEN,
                                         CKA_PRIVATE, CKA_MODULUS, CKA_EC_PARAMS, CKA_EC_POINT,
                                         CKA_WRAP_TEMPLATE, CKA_ALLOWED_MECHANISMS, CKA_START_DATE,
                                         CKA_VALUE_LEN, CKA_CHECK_VALUE, CKA_SUBJECT};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  std::string d = make_tmpdir();
  std::string td = d + "/tokens";
  fs::copy(g_template, td, fs::copy_options::recursive);
  std::string tokdir;
  for (auto &e : fs::directory_iterator(td)) if (e.is_directory()) tokdir = e.path().string();
  if (tokdir.empty()) abort();
  std::string target = (data[0] & 1) ? tokdir + "/token.object"
                                     : tokdir + "/00000000-0000-0000-0000-00000000fuzz.object";
  FILE *f = fopen(target.c_str(), "wb");
  if (!f) abort();
  fwrite(data + 1, 1, size - 1, f);
  fclose(f);
  write_conf(d, td);
  if (C_Initialize(NULL) == CKR_OK) {
    CK_SLOT_ID s[8];
    CK_ULONG n = 8;
    if (C_GetSlotList(CK_TRUE, s, &n) == CKR_OK && n > 0) {
      CK_TOKEN_INFO ti;
      C_GetTokenInfo(s[0], &ti);
      CK_SESSION_HANDLE h;
      if (C_OpenSession(s[0], CKF_SERIAL_SESSION, NULL, NULL, &h) == CKR_OK) {
        if (data[0] & 2) C_Login(h, CKU_USER, (CK_UTF8CHAR_PTR)USER_PIN, 4);
        if (C_FindObjectsInit(h, NULL, 0) == CKR_OK) {
          CK_OBJECT_HANDLE objs[32];
          CK_ULONG cnt = 0;
          C_FindObjects(h, objs, 32, &cnt);
          C_FindObjectsFinal(h);
          for (CK_ULONG i = 0; i < cnt; i++) {
            for (CK_ATTRIBUTE_TYPE a : READ) {
              CK_ATTRIBUTE q = {a, NULL, 0};
              if (C_GetAttributeValue(h, objs[i], &q, 1) == CKR_OK && q.ulValueLen < (1u << 20)) {
                std::vector<uint8_t> buf(q.ulValueLen + 1);
                q.pValue = buf.data();
                C_GetAttributeValue(h, objs[i], &q, 1);
              }
            }
          }
        }
      }
    }
    C_Finalize(NULL);
  }
  fs::remove_all(d);
  return 0;
}
