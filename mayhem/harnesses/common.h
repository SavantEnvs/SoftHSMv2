// Shared helpers for the SoftHSMv2 PKCS#11 fuzz harnesses.
//
// Every harness drives the library only through its exported PKCS#11 API (cryptoki.h), the same
// interface any application uses. State kept across inputs, on purpose:
//   * one initialised token in a private mkdtemp() directory (SOFTHSM2_CONF points at it);
//   * a fixed set of PUBLIC (CKA_PRIVATE=false) TOKEN keys generated once at start-up. The API
//     harnesses only USE them (no destroy / set-attribute on them), so they are read-only.
// Everything an input creates is a SESSION object in a session opened for that input and closed
// at its end (C_CloseSession destroys session objects), so each input starts from the same state.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string>
#include <vector>
#include "cryptoki.h"

#ifndef CKM_ML_KEM_KEY_PAIR_GEN
#define CKM_ML_KEM_KEY_PAIR_GEN 0xfUL
#endif

// Consumes fuzz bytes; returns zeros once exhausted.
struct Reader {
  const uint8_t *p;
  size_t n;
  Reader(const uint8_t *d, size_t s) : p(d), n(s) {}
  uint8_t u8() { if (!n) return 0; n--; return *p++; }
  uint16_t u16() { return (uint16_t)(u8() | (u8() << 8)); }
  uint32_t u32() { return (uint32_t)u16() | ((uint32_t)u16() << 16); }
  bool b() { return u8() & 1; }
  // A byte string of fuzz-chosen length (bounded by max and the remaining input).
  std::vector<uint8_t> bytes(size_t max) {
    size_t l = u16() % (max + 1);
    if (l > n) l = n;
    std::vector<uint8_t> v(p, p + l);
    p += l; n -= l;
    return v;
  }
  std::vector<uint8_t> rest() { std::vector<uint8_t> v(p, p + n); p += n; n = 0; return v; }
};

static const char *tmpbase() {
  const char *t = getenv("TMPDIR");
  return (t && *t) ? t : "/tmp";
}

// Writes a softhsm2.conf that uses tokendir and sets SOFTHSM2_CONF to it.
static inline std::string write_conf(const std::string &dir, const std::string &tokendir,
                                     const std::string &extra = "") {
  std::string conf = dir + "/softhsm2.conf";
  FILE *f = fopen(conf.c_str(), "w");
  if (!f) abort();
  fprintf(f, "directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n%s",
          tokendir.c_str(), extra.c_str());
  fclose(f);
  setenv("SOFTHSM2_CONF", conf.c_str(), 1);
  return conf;
}

static inline std::string make_tmpdir() {
  std::string t = std::string(tmpbase()) + "/softhsm-fuzz-XXXXXX";
  std::vector<char> b(t.begin(), t.end());
  b.push_back(0);
  if (!mkdtemp(b.data())) abort();
  return std::string(b.data());
}

static const CK_UTF8CHAR SO_PIN[] = "12345678";
static const CK_UTF8CHAR USER_PIN[] = "1234";

// Initialises a library instance with one initialised token in a fresh directory; returns its slot.
static inline CK_SLOT_ID init_token(std::string *tokendir_out = nullptr) {
  std::string d = make_tmpdir();
  std::string td = d + "/tokens";
  if (mkdir(td.c_str(), 0700) != 0) abort();
  write_conf(d, td);
  if (C_Initialize(NULL) != CKR_OK) abort();
  CK_UTF8CHAR label[32];
  memset(label, ' ', sizeof label);
  memcpy(label, "fuzz", 4);
  if (C_InitToken(0, (CK_UTF8CHAR_PTR)SO_PIN, 8, label) != CKR_OK) abort();
  CK_SLOT_ID s[8];
  CK_ULONG n = 8;
  if (C_GetSlotList(CK_TRUE, s, &n) != CKR_OK || n < 1) abort();
  CK_SLOT_ID slot = s[0];
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  if (C_Login(h, CKU_SO, (CK_UTF8CHAR_PTR)SO_PIN, 8) != CKR_OK) abort();
  if (C_InitPIN(h, (CK_UTF8CHAR_PTR)USER_PIN, 4) != CKR_OK) abort();
  C_Logout(h);
  C_CloseSession(h);
  if (tokendir_out) *tokendir_out = td;
  return slot;
}

// The fixed key set the API harnesses pick from (index chosen by the input).
enum KeyIdx {
  K_AES128, K_AES256, K_DES3, K_GENERIC, K_RSA_PRIV, K_RSA_PUB, K_EC_PRIV, K_EC_PUB,
  K_ED_PRIV, K_ED_PUB, K_X25519_PRIV, K_X25519_PUB, K_DSA_PRIV, K_DSA_PUB, K_DH_PRIV, K_DH_PUB,
  K_MLKEM_PRIV, K_MLKEM_PUB, K_MLDSA_PRIV, K_MLDSA_PUB, K_COUNT
};
static CK_OBJECT_HANDLE g_keys[K_COUNT];

static CK_BBOOL T = CK_TRUE, F = CK_FALSE;

static void gen_secret(CK_SESSION_HANDLE h, KeyIdx i, CK_MECHANISM_TYPE mech, CK_ULONG len) {
  CK_MECHANISM m = {mech, NULL, 0};
  CK_ATTRIBUTE t[] = {
      {CKA_TOKEN, &T, 1}, {CKA_PRIVATE, &F, 1}, {CKA_SENSITIVE, &F, 1}, {CKA_EXTRACTABLE, &T, 1},
      {CKA_ENCRYPT, &T, 1}, {CKA_DECRYPT, &T, 1}, {CKA_SIGN, &T, 1}, {CKA_VERIFY, &T, 1},
      {CKA_WRAP, &T, 1}, {CKA_UNWRAP, &T, 1}, {CKA_DERIVE, &T, 1}, {CKA_VALUE_LEN, &len, sizeof len}};
  CK_ULONG cnt = sizeof t / sizeof t[0];
  if (mech == CKM_DES3_KEY_GEN) cnt--;
  if (C_GenerateKey(h, &m, t, cnt, &g_keys[i]) != CKR_OK) g_keys[i] = CK_INVALID_HANDLE;
}

static void gen_pair(CK_SESSION_HANDLE h, KeyIdx priv, KeyIdx pub, CK_MECHANISM_TYPE mech,
                     CK_ATTRIBUTE *extra, CK_ULONG nextra) {
  CK_MECHANISM m = {mech, NULL, 0};
  std::vector<CK_ATTRIBUTE> pt = {{CKA_TOKEN, &T, 1}, {CKA_PRIVATE, &F, 1}, {CKA_ENCRYPT, &T, 1},
                                  {CKA_VERIFY, &T, 1}, {CKA_WRAP, &T, 1}};
  std::vector<CK_ATTRIBUTE> st = {{CKA_TOKEN, &T, 1}, {CKA_PRIVATE, &F, 1}, {CKA_SENSITIVE, &F, 1},
                                  {CKA_EXTRACTABLE, &T, 1}, {CKA_DECRYPT, &T, 1}, {CKA_SIGN, &T, 1},
                                  {CKA_UNWRAP, &T, 1}, {CKA_DERIVE, &T, 1}};
  for (CK_ULONG i = 0; i < nextra; i++) pt.push_back(extra[i]);
  if (mech == CKM_DH_PKCS_KEY_PAIR_GEN || mech == CKM_DSA_KEY_PAIR_GEN) pt.erase(pt.begin() + 2, pt.begin() + 5);
  if (C_GenerateKeyPair(h, &m, pt.data(), pt.size(), st.data(), st.size(), &g_keys[pub], &g_keys[priv]) != CKR_OK)
    g_keys[pub] = g_keys[priv] = CK_INVALID_HANDLE;
}

// P-256, Ed25519, X25519 curve OIDs (DER).
static CK_BYTE OID_P256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static CK_BYTE OID_ED25519[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
static CK_BYTE OID_X25519[] = {0x06, 0x03, 0x2b, 0x65, 0x6e};

// RFC 3526-style small DH/DSA domain parameters would need a slow generation; use 1024-bit DSA/DH
// parameters generated by the library itself once.
static void gen_domain_pair(CK_SESSION_HANDLE h, CK_MECHANISM_TYPE pgen, CK_MECHANISM_TYPE kgen,
                            KeyIdx priv, KeyIdx pub) {
  CK_MECHANISM m = {pgen, NULL, 0};
  CK_ULONG bits = 1024;
  CK_ATTRIBUTE t[] = {{CKA_TOKEN, &F, 1}, {CKA_PRIME_BITS, &bits, sizeof bits}};
  CK_OBJECT_HANDLE dp;
  if (C_GenerateKey(h, &m, t, 2, &dp) != CKR_OK) return;
  CK_BYTE p[512], q[512], g[512];
  CK_ATTRIBUTE get[] = {{CKA_PRIME, p, sizeof p}, {CKA_SUBPRIME, q, sizeof q}, {CKA_BASE, g, sizeof g}};
  CK_ULONG nget = pgen == CKM_DSA_PARAMETER_GEN ? 3 : 1;
  if (pgen != CKM_DSA_PARAMETER_GEN) { get[1] = get[2]; nget = 2; }
  if (C_GetAttributeValue(h, dp, get, nget) != CKR_OK) return;
  gen_pair(h, priv, pub, kgen, get, nget);
}

// Opens the library, initialises the token and generates the key set. Call once.
static inline CK_SLOT_ID init_with_keys() {
  CK_SLOT_ID slot = init_token();
  // An anchor session logged in as the user stays open for the whole run. It keeps the token's
  // object handles valid (the library drops token-object handles when the last session of a slot
  // closes) and makes every session an input opens a R/W user session (login state is per token).
  // The API harnesses never call C_Logout / C_CloseAllSessions, so this cannot change between inputs.
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  if (C_Login(h, CKU_USER, (CK_UTF8CHAR_PTR)USER_PIN, 4) != CKR_OK) abort();
  gen_secret(h, K_AES128, CKM_AES_KEY_GEN, 16);
  gen_secret(h, K_AES256, CKM_AES_KEY_GEN, 32);
  gen_secret(h, K_DES3, CKM_DES3_KEY_GEN, 24);
  gen_secret(h, K_GENERIC, CKM_GENERIC_SECRET_KEY_GEN, 32);
  CK_ULONG bits = 1024;
  CK_BYTE e[] = {1, 0, 1};
  CK_ATTRIBUTE rsa[] = {{CKA_MODULUS_BITS, &bits, sizeof bits}, {CKA_PUBLIC_EXPONENT, e, 3}};
  gen_pair(h, K_RSA_PRIV, K_RSA_PUB, CKM_RSA_PKCS_KEY_PAIR_GEN, rsa, 2);
  CK_ATTRIBUTE ec[] = {{CKA_EC_PARAMS, OID_P256, sizeof OID_P256}};
  gen_pair(h, K_EC_PRIV, K_EC_PUB, CKM_EC_KEY_PAIR_GEN, ec, 1);
  CK_ATTRIBUTE ed[] = {{CKA_EC_PARAMS, OID_ED25519, sizeof OID_ED25519}};
  gen_pair(h, K_ED_PRIV, K_ED_PUB, CKM_EC_EDWARDS_KEY_PAIR_GEN, ed, 1);
  CK_ATTRIBUTE x[] = {{CKA_EC_PARAMS, OID_X25519, sizeof OID_X25519}};
  gen_pair(h, K_X25519_PRIV, K_X25519_PUB, CKM_EC_MONTGOMERY_KEY_PAIR_GEN, x, 1);
  gen_domain_pair(h, CKM_DSA_PARAMETER_GEN, CKM_DSA_KEY_PAIR_GEN, K_DSA_PRIV, K_DSA_PUB);
  gen_domain_pair(h, CKM_DH_PKCS_PARAMETER_GEN, CKM_DH_PKCS_KEY_PAIR_GEN, K_DH_PRIV, K_DH_PUB);
  CK_ULONG ps = 2; /* CKP_ML_KEM_768 / CKP_ML_DSA_65 */
  CK_ATTRIBUTE pq[] = {{CKA_PARAMETER_SET, &ps, sizeof ps}};
  gen_pair(h, K_MLKEM_PRIV, K_MLKEM_PUB, CKM_ML_KEM_KEY_PAIR_GEN, pq, 1);
  gen_pair(h, K_MLDSA_PRIV, K_MLDSA_PUB, CKM_ML_DSA_KEY_PAIR_GEN, pq, 1);
  return slot;
}

// Drops CKA_TOKEN from a fuzzed template and appends CKA_TOKEN=false, so objects an input creates
// are session objects that vanish with its session.
static inline void force_session(std::vector<CK_ATTRIBUTE> &a) {
  for (size_t i = 0; i < a.size();) if (a[i].type == CKA_TOKEN) a.erase(a.begin() + i); else i++;
  a.push_back({CKA_TOKEN, &F, 1});
}

static inline CK_OBJECT_HANDLE pick_key(Reader &r) { return g_keys[r.u8() % K_COUNT]; }

// Attribute types a fuzzed template draws from.
static const CK_ATTRIBUTE_TYPE ATTR_TYPES[] = {
    CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL, CKA_APPLICATION, CKA_VALUE, CKA_OBJECT_ID,
    CKA_CERTIFICATE_TYPE, CKA_ISSUER, CKA_SERIAL_NUMBER, CKA_TRUSTED, CKA_CERTIFICATE_CATEGORY,
    CKA_CHECK_VALUE, CKA_KEY_TYPE, CKA_SUBJECT, CKA_ID, CKA_SENSITIVE, CKA_ENCRYPT, CKA_DECRYPT,
    CKA_WRAP, CKA_UNWRAP, CKA_SIGN, CKA_SIGN_RECOVER, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_DERIVE,
    CKA_START_DATE, CKA_END_DATE, CKA_MODULUS, CKA_MODULUS_BITS, CKA_PUBLIC_EXPONENT,
    CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2, CKA_EXPONENT_1, CKA_EXPONENT_2, CKA_COEFFICIENT,
    CKA_PUBLIC_KEY_INFO, CKA_PRIME, CKA_SUBPRIME, CKA_BASE, CKA_PRIME_BITS, CKA_VALUE_BITS,
    CKA_VALUE_LEN, CKA_EXTRACTABLE, CKA_LOCAL, CKA_NEVER_EXTRACTABLE, CKA_ALWAYS_SENSITIVE,
    CKA_KEY_GEN_MECHANISM, CKA_MODIFIABLE, CKA_COPYABLE, CKA_DESTROYABLE, CKA_EC_PARAMS,
    CKA_EC_POINT, CKA_ALWAYS_AUTHENTICATE, CKA_WRAP_WITH_TRUSTED, CKA_WRAP_TEMPLATE,
    CKA_UNWRAP_TEMPLATE, CKA_DERIVE_TEMPLATE, CKA_ALLOWED_MECHANISMS, CKA_HW_FEATURE_TYPE,
    CKA_URL, CKA_HASH_OF_SUBJECT_PUBLIC_KEY, CKA_HASH_OF_ISSUER_PUBLIC_KEY,
    CKA_NAME_HASH_ALGORITHM, CKA_JAVA_MIDP_SECURITY_DOMAIN, CKA_PARAMETER_SET, CKA_SEED,
    CKA_OTP_FORMAT, CKA_GOSTR3410_PARAMS, CKA_VENDOR_DEFINED};

// Decodes a fuzzed attribute template. Values point into a single buffer at aligned (rarely,
// unaligned) offsets, as an application is allowed to pass. Nested templates (CKA_*_TEMPLATE) get a
// fuzzed inner array. The returned storage must outlive the template.
struct Template {
  std::vector<CK_ATTRIBUTE> attrs;
  std::vector<uint8_t> blob;
  std::vector<std::vector<CK_ATTRIBUTE>> inner;
  std::vector<std::vector<uint8_t>> innerblob;
};

static void decode_attrs(Reader &r, std::vector<CK_ATTRIBUTE> &out, std::vector<uint8_t> &blob,
                         Template &t, int depth, size_t maxn) {
  size_t cnt = r.u8() % (maxn + 1);
  std::vector<std::pair<size_t, size_t>> where;
  blob.clear();
  for (size_t i = 0; i < cnt && r.n; i++) {
    uint8_t sel = r.u8();
    CK_ATTRIBUTE a;
    a.type = ATTR_TYPES[sel % (sizeof ATTR_TYPES / sizeof ATTR_TYPES[0])];
    if (sel == 0xff) a.type = r.u32();
    a.pValue = NULL;
    a.ulValueLen = 0;
    if ((a.type == CKA_WRAP_TEMPLATE || a.type == CKA_UNWRAP_TEMPLATE || a.type == CKA_DERIVE_TEMPLATE) &&
        depth == 0 && r.b()) {
      t.inner.emplace_back();
      t.innerblob.emplace_back();
      std::vector<CK_ATTRIBUTE> &in = t.inner.back();
      decode_attrs(r, in, t.innerblob.back(), t, depth + 1, 6);
      a.pValue = in.empty() ? NULL : in.data();
      a.ulValueLen = in.size() * sizeof(CK_ATTRIBUTE);
      out.push_back(a);
      where.push_back({SIZE_MAX, 0});
      continue;
    }
    uint8_t mode = r.u8();
    size_t len;
    switch (mode & 3) {
      case 0: len = 1; break;                  // CK_BBOOL-sized
      case 1: len = sizeof(CK_ULONG); break;   // CK_ULONG-sized
      default: len = r.u8(); break;            // arbitrary
    }
    // Values are 8-byte aligned by default. An unaligned placement (allowed by PKCS#11, and the
    // class of the mined fix cd7a909c6c) is opt-in and rare: when it was the default, nearly every
    // input stopped at the same UBSan alignment report and the target explored nothing else.
    blob.insert(blob.end(), (8 - blob.size() % 8) % 8, 0);
    if (((mode >> 2) & 0x1f) == 0x1f) blob.insert(blob.end(), 1 + (r.u8() & 7) % 7, 0);
    size_t off = blob.size();
    for (size_t k = 0; k < len; k++) blob.push_back(r.u8());
    if (mode & 0x80) a.ulValueLen = r.u8();   // length lies about the buffer (within the blob slack)
    else a.ulValueLen = len;
    // A CKA_*_TEMPLATE value is an array of CK_ATTRIBUTE, i.e. pointers. Raw bytes of a whole
    // number of entries would hand the library fuzz bytes as pValue/ulValueLen, which no
    // application can do; such a length is one byte longer (still inside the slack), so raw bytes
    // only reach the length check. Real nested templates are built above.
    if ((a.type == CKA_WRAP_TEMPLATE || a.type == CKA_UNWRAP_TEMPLATE || a.type == CKA_DERIVE_TEMPLATE) &&
        a.ulValueLen != 0 && a.ulValueLen % sizeof(CK_ATTRIBUTE) == 0)
      a.ulValueLen++;
    where.push_back({off, a.ulValueLen});
    out.push_back(a);
  }
  blob.insert(blob.end(), 256, 0);  // slack so a lying length still points into our buffer
  for (size_t i = 0; i < out.size(); i++)
    if (where[i].first != SIZE_MAX) out[i].pValue = blob.data() + where[i].first;
}

static inline void decode_template(Reader &r, Template &t, size_t maxn = 16) {
  t.inner.reserve(32);
  t.innerblob.reserve(32);
  decode_attrs(r, t.attrs, t.blob, t, 0, maxn);
}

static inline CK_ATTRIBUTE *tpl_ptr(Template &t) { return t.attrs.empty() ? NULL : t.attrs.data(); }
