// C_UnwrapKey with fuzzed wrapped-key bytes and a fuzzed target template.
// For CBC-PAD / AES-KEY-WRAP(-PAD) / RSA the fuzz bytes are first wrapped (C_Encrypt) with the
// matching wrapping key, so the library's key decoders (PKCS#8 private-key import, raw secret
// import, CKA_VALUE_LEN handling) see the fuzz bytes themselves; a flag also passes them unwrapped.
#include "common.h"

static CK_SLOT_ID slot;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { slot = init_with_keys(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  Reader r(data, size);
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  uint8_t sel = r.u8();
  bool raw = sel & 0x80;
  CK_BYTE iv[16] = {0};
  CK_RSA_PKCS_OAEP_PARAMS oaep = {CKM_SHA_1, CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED, NULL, 0};
  CK_MECHANISM m = {CKM_AES_CBC_PAD, iv, 16};
  CK_OBJECT_HANDLE wrapkey = g_keys[K_AES128], encKey = g_keys[K_AES128];
  switch (sel % 7) {
    case 0: break;
    case 1: m = {CKM_AES_KEY_WRAP, NULL, 0}; break;
    case 2: m = {CKM_AES_KEY_WRAP_PAD, NULL, 0}; break;
    case 3: m = {CKM_RSA_PKCS, NULL, 0}; wrapkey = g_keys[K_RSA_PRIV]; encKey = g_keys[K_RSA_PUB]; break;
    case 4: m = {CKM_RSA_PKCS_OAEP, &oaep, sizeof oaep}; wrapkey = g_keys[K_RSA_PRIV]; encKey = g_keys[K_RSA_PUB]; break;
    case 5: m = {CKM_DES3_CBC_PAD, iv, 8}; wrapkey = encKey = g_keys[K_DES3]; break;
    case 6: m = {CKM_AES_ECB, NULL, 0}; break;
  }
  Template t;
  CK_OBJECT_CLASS cls;
  CK_KEY_TYPE kt;
  static const CK_KEY_TYPE kts[] = {CKK_RSA, CKK_DSA, CKK_DH, CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY,
                                    CKK_AES, CKK_GENERIC_SECRET, CKK_DES3, CKK_ML_KEM, CKK_ML_DSA, CKK_SLH_DSA};
  uint8_t k = r.u8();
  kt = kts[k % (sizeof kts / sizeof kts[0])];
  cls = (kt == CKK_AES || kt == CKK_GENERIC_SECRET || kt == CKK_DES3) ? CKO_SECRET_KEY : CKO_PRIVATE_KEY;
  if (k & 0x80) {
    decode_template(r, t, 8);
  }
  t.attrs.insert(t.attrs.begin(), {{CKA_CLASS, &cls, sizeof cls}, {CKA_KEY_TYPE, &kt, sizeof kt}});
  force_session(t.attrs);
  std::vector<uint8_t> payload = r.rest();
  std::vector<uint8_t> wrapped(payload.size() + 4096);
  CK_ULONG wl = wrapped.size();
  bool ok = false;
  if (!raw && C_EncryptInit(h, &m, encKey) == CKR_OK) {
    ok = C_Encrypt(h, payload.data(), payload.size(), wrapped.data(), &wl) == CKR_OK;
  }
  if (!ok) { wrapped = payload; wl = payload.size(); }
  CK_OBJECT_HANDLE u;
  if (C_UnwrapKey(h, &m, wrapkey, wrapped.data(), wl, tpl_ptr(t), t.attrs.size(), &u) == CKR_OK) {
    CK_BYTE buf[4096];
    CK_ATTRIBUTE g[] = {{CKA_VALUE, buf, sizeof buf}, {CKA_CHECK_VALUE, buf, sizeof buf}};
    C_GetAttributeValue(h, u, g, 1);
    C_GetAttributeValue(h, u, g + 1, 1);
  }
  C_CloseSession(h);
  return 0;
}
