// C_DeriveKey (ECDH, X25519, DH, *_ENCRYPT_DATA, CONCATENATE/XOR) and C_EncapsulateKey /
// C_DecapsulateKey (ML-KEM) with fuzzed mechanism parameters, peer public values, ciphertexts and
// derived-key templates (class, key type, CKA_VALUE_LEN, ...).
#include "params.h"

static CK_SLOT_ID slot;
static const CK_MECHANISM_TYPE MECHS[] = {
    CKM_ECDH1_DERIVE, CKM_DH_PKCS_DERIVE, CKM_AES_ECB_ENCRYPT_DATA, CKM_AES_CBC_ENCRYPT_DATA,
    CKM_DES_ECB_ENCRYPT_DATA, CKM_DES_CBC_ENCRYPT_DATA, CKM_DES3_ECB_ENCRYPT_DATA,
    CKM_DES3_CBC_ENCRYPT_DATA, CKM_CONCATENATE_BASE_AND_KEY, CKM_CONCATENATE_BASE_AND_DATA,
    CKM_CONCATENATE_DATA_AND_BASE, CKM_XOR_BASE_AND_DATA, CKM_ML_KEM, CKM_ML_KEM};

extern "C" int LLVMFuzzerInitialize(int *, char ***) { slot = init_with_keys(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  Reader r(data, size);
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  uint8_t sel = r.u8();
  size_t mi = sel % (sizeof MECHS / sizeof MECHS[0]);
  CK_MECHANISM m;
  m.mechanism = MECHS[mi];
  Params p;
  CK_OBJECT_HANDLE base = pick_key(r);
  Template t;
  decode_template(r, t, 10);
  force_session(t.attrs);
  CK_OBJECT_HANDLE out = CK_INVALID_HANDLE;
  if (m.mechanism == CKM_ML_KEM) {
    if (sel & 0x80) r.u8();
    std::vector<uint8_t> ct = r.rest();
    if (mi == 12) {
      std::vector<uint8_t> buf(ct.size() + 2048);
      CK_ULONG l = (sel & 0x40) ? ct.size() : buf.size();
      C_EncapsulateKey(h, &m, base, tpl_ptr(t), t.attrs.size(), (sel & 0x20) ? NULL : buf.data(), &l, &out);
    } else {
      C_DecapsulateKey(h, &m, base, tpl_ptr(t), t.attrs.size(), ct.data(), ct.size(), &out);
    }
  } else {
    if (m.mechanism == CKM_DH_PKCS_DERIVE) {
      p.raw = r.bytes(300);
      m.pParameter = p.raw.empty() ? NULL : p.raw.data();
      m.ulParameterLen = p.raw.size();
    } else {
      build_params(r, m, p);
    }
    C_DeriveKey(h, &m, base, tpl_ptr(t), t.attrs.size(), &out);
  }
  if (out != CK_INVALID_HANDLE) {
    CK_BYTE buf[1024];
    CK_ATTRIBUTE g[] = {{CKA_VALUE, buf, sizeof buf}};
    C_GetAttributeValue(h, out, g, 1);
  }
  C_CloseSession(h);
  return 0;
}
