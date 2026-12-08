// C_EncryptInit/C_Encrypt(Update/Final) and C_DecryptInit/C_Decrypt(Update/Final) with a
// fuzz-chosen mechanism, structured parameters (GCM, CTR, OAEP, IVs), key, data and output sizes.
#include "params.h"

static CK_SLOT_ID slot;
static const CK_MECHANISM_TYPE MECHS[] = {
    CKM_AES_ECB, CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CTR, CKM_AES_GCM, CKM_DES3_ECB, CKM_DES3_CBC,
    CKM_DES3_CBC_PAD, CKM_DES_ECB, CKM_DES_CBC, CKM_RSA_PKCS, CKM_RSA_X_509, CKM_RSA_PKCS_OAEP,
    CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_PAD, CKM_AES_CMAC};

extern "C" int LLVMFuzzerInitialize(int *, char ***) { slot = init_with_keys(); return 0; }

static void run(CK_SESSION_HANDLE h, bool enc, uint8_t flags, CK_MECHANISM &m, CK_OBJECT_HANDLE k,
                const std::vector<uint8_t> &d, const std::vector<std::vector<uint8_t>> &parts) {
  static CK_BYTE out[70000];
  CK_RV rv = enc ? C_EncryptInit(h, &m, k) : C_DecryptInit(h, &m, k);
  if (rv != CKR_OK) return;
  CK_BYTE *o = (flags & 0x40) ? NULL : out;
  if (flags & 1) {
    for (auto &c : parts) {
      CK_ULONG ol = (flags & 2) ? (CK_ULONG)(c.size() + (flags >> 3)) : sizeof out;
      rv = enc ? C_EncryptUpdate(h, (CK_BYTE_PTR)c.data(), c.size(), o, &ol)
               : C_DecryptUpdate(h, (CK_BYTE_PTR)c.data(), c.size(), o, &ol);
      if (rv != CKR_OK) return;
    }
    CK_ULONG ol = (flags & 2) ? (CK_ULONG)(flags >> 3) : sizeof out;
    if (enc) C_EncryptFinal(h, o, &ol); else C_DecryptFinal(h, o, &ol);
  } else {
    CK_ULONG ol = (flags & 2) ? (CK_ULONG)(d.size() + (flags >> 3)) - 16 : sizeof out;
    if (ol > sizeof out) ol = sizeof out;
    if (enc) C_Encrypt(h, (CK_BYTE_PTR)d.data(), d.size(), o, &ol);
    else C_Decrypt(h, (CK_BYTE_PTR)d.data(), d.size(), o, &ol);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 65536) return -1;  // output buffer bound; larger inputs add nothing
  Reader r(data, size);
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  uint8_t flags = r.u8();
  CK_MECHANISM m;
  m.mechanism = MECHS[r.u8() % (sizeof MECHS / sizeof MECHS[0])];
  Params p;
  build_params(r, m, p);
  CK_OBJECT_HANDLE k = pick_key(r);
  std::vector<uint8_t> d = r.rest();
  std::vector<std::vector<uint8_t>> parts = chunks(r, d);
  run(h, flags & 0x80, flags, m, k, d, parts);
  if (flags & 0x20) run(h, !(flags & 0x80), flags, m, k, d, parts);
  C_CloseSession(h);
  return 0;
}
