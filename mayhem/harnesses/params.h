// Fuzzed mechanism selection + parameter construction shared by the crypto-operation harnesses.
#pragma once
#include "common.h"

// Storage for whatever parameter structure a mechanism was given; must outlive the CK_MECHANISM.
struct Params {
  std::vector<uint8_t> raw, a, b;
  CK_RSA_PKCS_PSS_PARAMS pss;
  CK_RSA_PKCS_OAEP_PARAMS oaep;
  CK_GCM_PARAMS gcm;
  CK_AES_CTR_PARAMS ctr;
  CK_ECDH1_DERIVE_PARAMS ecdh;
  CK_KEY_DERIVATION_STRING_DATA kds;
  CK_AES_CBC_ENCRYPT_DATA_PARAMS aescbc;
  CK_DES_CBC_ENCRYPT_DATA_PARAMS descbc;
  CK_OBJECT_HANDLE keyh;
  CK_EDDSA_PARAMS eddsa;
  CK_SIGN_ADDITIONAL_CONTEXT ctx;
};

static const CK_MECHANISM_TYPE HASHES[] = {CKM_SHA_1, CKM_SHA224, CKM_SHA256, CKM_SHA384, CKM_SHA512, CKM_MD5, 0x1234};
static const CK_ULONG MGFS[] = {CKG_MGF1_SHA1, CKG_MGF1_SHA224, CKG_MGF1_SHA256, CKG_MGF1_SHA384, CKG_MGF1_SHA512, 0};

static inline CK_ULONG small_or_any(Reader &r, CK_ULONG small) {
  uint8_t s = r.u8();
  return (s & 0x80) ? (CK_ULONG)r.u32() : (CK_ULONG)(s % small);
}

// A length that may disagree with the natural size of v, but never with its storage: v grows (zero
// filled) to cover it, so the library never reads past what the application handed over. Lengths
// beyond 64 KiB go with a NULL-able empty buffer only when v is empty.
static inline CK_ULONG backed(std::vector<uint8_t> &v, CK_ULONG len) {
  if (len > 65536) len = 65536 + (len & 0xff);
  if (v.size() < len) v.resize(len);
  return len;
}

// Size of the parameter structure mech is read as when that structure carries pointers (data,
// IV, AAD, context ...), else 0. SoftHSM selects the structure by ulParameterLen == sizeof(...).
static inline size_t ptr_struct_size(CK_MECHANISM_TYPE mech) {
  switch (mech) {
    case CKM_RSA_PKCS_OAEP: return sizeof(CK_RSA_PKCS_OAEP_PARAMS);
    case CKM_AES_GCM: return sizeof(CK_GCM_PARAMS);
    case CKM_ECDH1_DERIVE: return sizeof(CK_ECDH1_DERIVE_PARAMS);
    case CKM_AES_ECB_ENCRYPT_DATA: case CKM_DES_ECB_ENCRYPT_DATA: case CKM_DES3_ECB_ENCRYPT_DATA:
    case CKM_CONCATENATE_BASE_AND_DATA: case CKM_CONCATENATE_DATA_AND_BASE: case CKM_XOR_BASE_AND_DATA:
      return sizeof(CK_KEY_DERIVATION_STRING_DATA);
    case CKM_AES_CBC_ENCRYPT_DATA: return sizeof(CK_AES_CBC_ENCRYPT_DATA_PARAMS);
    case CKM_DES_CBC_ENCRYPT_DATA: case CKM_DES3_CBC_ENCRYPT_DATA: return sizeof(CK_DES_CBC_ENCRYPT_DATA_PARAMS);
    case CKM_EDDSA: return sizeof(CK_EDDSA_PARAMS);
    case CKM_ML_DSA: case CKM_SLH_DSA: return sizeof(CK_SIGN_ADDITIONAL_CONTEXT);
    case CKM_RSA_AES_KEY_WRAP: return sizeof(CK_RSA_AES_KEY_WRAP_PARAMS);
    default: return 0;
  }
}

// Raw parameter bytes are never exactly the size of a pointer-bearing structure the mechanism
// expects: the library would dereference fuzz bytes as pData/pIv/pAAD and trust fuzz lengths,
// which no application can hand over. Such a length becomes one byte longer (backed), so the
// library sees a wrong-sized parameter instead; the structure itself is built with real buffers
// by the struct modes below.
static inline void avoid_ptr_struct(CK_MECHANISM &m, std::vector<uint8_t> &v) {
  size_t s = ptr_struct_size(m.mechanism);
  if (s == 0 || m.ulParameterLen != s) return;
  m.ulParameterLen = backed(v, s + 1);
  m.pParameter = v.data();
}

// Fills m.pParameter for mech: NULL, raw bytes, or the structure the mechanism expects built from
// fuzz fields (including lengths that disagree with the buffers).
static inline void build_params(Reader &r, CK_MECHANISM &m, Params &p) {
  m.pParameter = NULL;
  m.ulParameterLen = 0;
  uint8_t mode = r.u8() % 4;
  if (mode == 0) return;
  if (mode == 1) {
    p.raw = r.bytes(64);
    m.pParameter = p.raw.empty() ? NULL : p.raw.data();
    m.ulParameterLen = p.raw.size();
    avoid_ptr_struct(m, p.raw);
    return;
  }
  bool lie = mode == 3;
  switch (m.mechanism) {
    case CKM_RSA_PKCS_PSS: case CKM_SHA1_RSA_PKCS_PSS: case CKM_SHA256_RSA_PKCS_PSS:
    case CKM_SHA384_RSA_PKCS_PSS: case CKM_SHA512_RSA_PKCS_PSS:
      p.pss.hashAlg = HASHES[r.u8() % 7];
      p.pss.mgf = MGFS[r.u8() % 6];
      p.pss.sLen = small_or_any(r, 70);
      m.pParameter = &p.pss; m.ulParameterLen = sizeof p.pss; break;
    case CKM_RSA_PKCS_OAEP:
      p.a = r.bytes(32);
      p.oaep.hashAlg = HASHES[r.u8() % 7];
      p.oaep.mgf = MGFS[r.u8() % 6];
      p.oaep.source = r.b() ? CKZ_DATA_SPECIFIED : r.u8();
      p.oaep.ulSourceDataLen = lie ? backed(p.a, small_or_any(r, 64)) : p.a.size();
      p.oaep.pSourceData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.oaep; m.ulParameterLen = sizeof p.oaep; break;
    case CKM_AES_GCM:
      p.a = r.bytes(32); p.b = r.bytes(64);
      p.gcm.pIv = p.a.empty() ? NULL : p.a.data();
      p.gcm.ulIvLen = lie ? backed(p.a, small_or_any(r, 40)) : p.a.size();
      p.gcm.pIv = p.a.empty() ? NULL : p.a.data();
      p.gcm.ulIvBits = p.gcm.ulIvLen * 8;
      p.gcm.pAAD = p.b.empty() ? NULL : p.b.data();
      p.gcm.ulAADLen = lie ? backed(p.b, small_or_any(r, 80)) : p.b.size();
      p.gcm.pAAD = p.b.empty() ? NULL : p.b.data();
      p.gcm.ulTagBits = small_or_any(r, 130);
      m.pParameter = &p.gcm; m.ulParameterLen = sizeof p.gcm; break;
    case CKM_AES_CTR:
      p.ctr.ulCounterBits = small_or_any(r, 130);
      for (int i = 0; i < 16; i++) p.ctr.cb[i] = r.u8();
      m.pParameter = &p.ctr; m.ulParameterLen = sizeof p.ctr; break;
    case CKM_ECDH1_DERIVE:
      p.a = r.bytes(160); p.b = r.bytes(32);
      p.ecdh.kdf = r.u8() % 10;
      p.ecdh.pSharedData = p.b.empty() ? NULL : p.b.data();
      p.ecdh.ulSharedDataLen = lie ? backed(p.b, small_or_any(r, 40)) : p.b.size();
      p.ecdh.pSharedData = p.b.empty() ? NULL : p.b.data();
      p.ecdh.pPublicData = p.a.empty() ? NULL : p.a.data();
      p.ecdh.ulPublicDataLen = lie ? backed(p.a, small_or_any(r, 200)) : p.a.size();
      p.ecdh.pPublicData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.ecdh; m.ulParameterLen = sizeof p.ecdh; break;
    case CKM_AES_ECB_ENCRYPT_DATA: case CKM_DES_ECB_ENCRYPT_DATA: case CKM_DES3_ECB_ENCRYPT_DATA:
      p.a = r.bytes(96);
      p.kds.pData = p.a.empty() ? NULL : p.a.data();
      p.kds.ulLen = lie ? backed(p.a, small_or_any(r, 100)) : p.a.size();
      p.kds.pData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.kds; m.ulParameterLen = sizeof p.kds; break;
    case CKM_AES_CBC_ENCRYPT_DATA:
      for (int i = 0; i < 16; i++) p.aescbc.iv[i] = r.u8();
      p.a = r.bytes(96);
      p.aescbc.pData = p.a.empty() ? NULL : p.a.data();
      p.aescbc.length = lie ? backed(p.a, small_or_any(r, 100)) : p.a.size();
      p.aescbc.pData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.aescbc; m.ulParameterLen = sizeof p.aescbc; break;
    case CKM_DES_CBC_ENCRYPT_DATA: case CKM_DES3_CBC_ENCRYPT_DATA:
      for (int i = 0; i < 8; i++) p.descbc.iv[i] = r.u8();
      p.a = r.bytes(96);
      p.descbc.pData = p.a.empty() ? NULL : p.a.data();
      p.descbc.length = lie ? backed(p.a, small_or_any(r, 100)) : p.a.size();
      p.descbc.pData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.descbc; m.ulParameterLen = sizeof p.descbc; break;
    case CKM_CONCATENATE_BASE_AND_KEY:
      p.keyh = pick_key(r);
      m.pParameter = &p.keyh; m.ulParameterLen = sizeof p.keyh; break;
    case CKM_CONCATENATE_BASE_AND_DATA: case CKM_CONCATENATE_DATA_AND_BASE: case CKM_XOR_BASE_AND_DATA:
      p.a = r.bytes(64);
      p.kds.pData = p.a.empty() ? NULL : p.a.data();
      p.kds.ulLen = lie ? backed(p.a, small_or_any(r, 70)) : p.a.size();
      p.kds.pData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.kds; m.ulParameterLen = sizeof p.kds; break;
    case CKM_EDDSA:
      p.a = r.bytes(300);
      p.eddsa.phFlag = r.u8() & 1;
      p.eddsa.pContextData = p.a.empty() ? NULL : p.a.data();
      p.eddsa.ulContextDataLen = lie ? backed(p.a, small_or_any(r, 300)) : p.a.size();
      p.eddsa.pContextData = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.eddsa; m.ulParameterLen = sizeof p.eddsa; break;
    case CKM_ML_DSA: case CKM_SLH_DSA:
      p.a = r.bytes(300);
      p.ctx.hedgeVariant = r.u8() % 4;
      p.ctx.pContext = p.a.empty() ? NULL : p.a.data();
      p.ctx.ulContextLen = lie ? backed(p.a, small_or_any(r, 300)) : p.a.size();
      p.ctx.pContext = p.a.empty() ? NULL : p.a.data();
      m.pParameter = &p.ctx; m.ulParameterLen = sizeof p.ctx; break;
    default:
      // IV-style mechanisms (CBC, CBC_PAD, ...) and anything else: raw bytes of a natural size.
      p.raw = r.bytes(32);
      m.pParameter = p.raw.empty() ? NULL : p.raw.data();
      m.ulParameterLen = lie ? backed(p.raw, small_or_any(r, 40)) : p.raw.size();
      m.pParameter = p.raw.empty() ? NULL : p.raw.data();
      avoid_ptr_struct(m, p.raw);
      break;
  }
}

// Splits the remaining payload into 1..4 chunks for multi-part operations.
static inline std::vector<std::vector<uint8_t>> chunks(Reader &r, const std::vector<uint8_t> &d) {
  std::vector<std::vector<uint8_t>> out;
  size_t n = 1 + r.u8() % 4, pos = 0;
  for (size_t i = 0; i < n; i++) {
    size_t l = (i + 1 == n) ? d.size() - pos : (d.size() - pos) * (r.u8() % 101) / 100;
    out.emplace_back(d.begin() + pos, d.begin() + pos + l);
    pos += l;
  }
  return out;
}
