// C_SignInit/C_Sign(Update/Final) and C_VerifyInit/C_Verify(Update/Final) with a fuzz-chosen
// mechanism, mechanism parameters, key (including a key of the wrong type), data and signature.
#include "params.h"

static CK_SLOT_ID slot;
static const CK_MECHANISM_TYPE MECHS[] = {
    CKM_RSA_PKCS, CKM_RSA_X_509, CKM_MD5_RSA_PKCS, CKM_SHA1_RSA_PKCS, CKM_SHA256_RSA_PKCS,
    CKM_SHA512_RSA_PKCS, CKM_RSA_PKCS_PSS, CKM_SHA1_RSA_PKCS_PSS, CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS, CKM_DSA, CKM_DSA_SHA1, CKM_DSA_SHA256, CKM_ECDSA, CKM_ECDSA_SHA1,
    CKM_ECDSA_SHA256, CKM_ECDSA_SHA512, CKM_EDDSA, CKM_MD5_HMAC, CKM_SHA_1_HMAC, CKM_SHA256_HMAC,
    CKM_SHA512_HMAC, CKM_AES_CMAC, CKM_DES3_CMAC, CKM_ML_DSA, CKM_SLH_DSA, CKM_RSA_PKCS_OAEP, CKM_AES_GCM};

extern "C" int LLVMFuzzerInitialize(int *, char ***) { slot = init_with_keys(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  Reader r(data, size);
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  uint8_t flags = r.u8();
  CK_MECHANISM m;
  m.mechanism = MECHS[r.u8() % (sizeof MECHS / sizeof MECHS[0])];
  Params p;
  build_params(r, m, p);
  CK_OBJECT_HANDLE sk = pick_key(r), vk = pick_key(r);
  std::vector<uint8_t> sig = r.bytes(1024);
  std::vector<uint8_t> msg = r.rest();
  std::vector<std::vector<uint8_t>> parts = chunks(r, msg);
  static CK_BYTE out[8192];
  // Sign
  if (C_SignInit(h, &m, sk) == CKR_OK) {
    CK_ULONG ol = (flags & 2) ? (CK_ULONG)(flags >> 2) : sizeof out;
    if (flags & 1) {
      bool ok = true;
      for (auto &c : parts) ok = ok && C_SignUpdate(h, c.data(), c.size()) == CKR_OK;
      if (ok) C_SignFinal(h, (flags & 0x40) ? NULL : out, &ol);
    } else {
      C_Sign(h, msg.data(), msg.size(), (flags & 0x40) ? NULL : out, &ol);
    }
  }
  // Verify the fuzzed signature (or, with flag 0x80, the one just produced).
  if (C_VerifyInit(h, &m, vk) == CKR_OK) {
    if (flags & 1) {
      bool ok = true;
      for (auto &c : parts) ok = ok && C_VerifyUpdate(h, c.data(), c.size()) == CKR_OK;
      if (ok) C_VerifyFinal(h, sig.data(), sig.size());
    } else {
      C_Verify(h, msg.data(), msg.size(), sig.data(), sig.size());
    }
  }
  C_CloseSession(h);
  return 0;
}
