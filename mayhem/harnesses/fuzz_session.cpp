// PKCS#11 session/object lifecycle interpreter: each opcode opens/closes sessions, logs in/out,
// creates/copies/destroys/finds objects, starts operations (find, digest, sign, encrypt) and closes
// sessions in the middle of them, and reuses stale session/object handles.
//
// The library is initialised over a new token directory per input and finalised after it, so token
// objects, login state and handles from one input cannot reach the next.
#include "common.h"

#include <filesystem>

static CK_BYTE AESV[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Fresh library instance and token directory per input (removed at the end).
  std::string td;
  CK_SLOT_ID slot = init_token(&td);
  Reader r(data, size);
  std::vector<CK_SESSION_HANDLE> sess;
  std::vector<CK_OBJECT_HANDLE> objs;
  auto S = [&]() -> CK_SESSION_HANDLE {
    uint8_t b = r.u8();
    if (sess.empty() || b == 0xff) return (CK_SESSION_HANDLE)b;  // possibly stale/bogus handle
    return sess[b % sess.size()];
  };
  auto O = [&]() -> CK_OBJECT_HANDLE {
    uint8_t b = r.u8();
    if (objs.empty() || b == 0xff) return (CK_OBJECT_HANDLE)b;
    return objs[b % objs.size()];
  };
  int steps = 0;
  while (r.n && steps++ < 64) {
    uint8_t op = r.u8();
    switch (op % 20) {
      case 0: case 1: {
        CK_SESSION_HANDLE h;
        CK_FLAGS f = CKF_SERIAL_SESSION | ((op & 0x80) ? 0 : CKF_RW_SESSION);
        if (C_OpenSession(slot, f, NULL, NULL, &h) == CKR_OK) sess.push_back(h);
        break;
      }
      case 2: C_CloseSession(S()); break;
      case 3: C_CloseAllSessions(slot); break;
      case 4: {
        CK_USER_TYPE u = r.u8() % 3;
        bool good = r.b();
        if (u == CKU_SO) C_Login(S(), u, (CK_UTF8CHAR_PTR)(good ? SO_PIN : USER_PIN), good ? 8 : 4);
        else C_Login(S(), u, (CK_UTF8CHAR_PTR)(good ? USER_PIN : SO_PIN), good ? 4 : 8);
        break;
      }
      case 5: C_Logout(S()); break;
      case 6: case 7: {
        CK_OBJECT_CLASS c = CKO_SECRET_KEY;
        CK_KEY_TYPE kt = CKK_AES;
        CK_BBOOL tok = r.b(), priv = r.b();
        CK_ATTRIBUTE t[] = {{CKA_CLASS, &c, sizeof c}, {CKA_KEY_TYPE, &kt, sizeof kt}, {CKA_TOKEN, &tok, 1},
                            {CKA_PRIVATE, &priv, 1}, {CKA_ENCRYPT, &T, 1}, {CKA_SIGN, &T, 1},
                            {CKA_VALUE, AESV, 16}};
        CK_OBJECT_HANDLE o;
        if (C_CreateObject(S(), t, 7, &o) == CKR_OK) objs.push_back(o);
        break;
      }
      case 8: {
        CK_BBOOL tok = r.b();
        CK_ATTRIBUTE t[] = {{CKA_TOKEN, &tok, 1}};
        CK_OBJECT_HANDLE o;
        if (C_CopyObject(S(), O(), t, 1, &o) == CKR_OK) objs.push_back(o);
        break;
      }
      case 9: C_DestroyObject(S(), O()); break;
      case 10: {
        CK_OBJECT_CLASS c = CKO_SECRET_KEY;
        CK_ATTRIBUTE t[] = {{CKA_CLASS, &c, sizeof c}};
        C_FindObjectsInit(S(), t, r.b() ? 1 : 0);
        break;
      }
      case 11: {
        CK_OBJECT_HANDLE f[8];
        CK_ULONG n = 0;
        if (C_FindObjects(S(), f, r.u8() % 9, &n) == CKR_OK)
          for (CK_ULONG i = 0; i < n; i++) objs.push_back(f[i]);
        break;
      }
      case 12: C_FindObjectsFinal(S()); break;
      case 13: {
        CK_MECHANISM m = {(op & 0x80) ? CKM_SHA256 : CKM_SHA_1, NULL, 0};
        C_DigestInit(S(), &m);
        break;
      }
      case 14: {
        CK_BYTE d[8] = {0}, out[64];
        CK_ULONG l = sizeof out;
        if (op & 0x80) C_DigestUpdate(S(), d, 8);
        else C_Digest(S(), d, 8, out, &l);
        break;
      }
      case 15: {
        CK_MECHANISM m = {CKM_AES_CMAC, NULL, 0};
        C_SignInit(S(), &m, O());
        break;
      }
      case 16: {
        CK_BYTE d[8] = {0}, out[64];
        CK_ULONG l = sizeof out;
        if (op & 0x80) C_SignUpdate(S(), d, 8);
        else C_SignFinal(S(), out, &l);
        break;
      }
      case 17: {
        CK_MECHANISM m = {CKM_AES_ECB, NULL, 0};
        C_EncryptInit(S(), &m, O());
        break;
      }
      case 18: {
        CK_BYTE d[16] = {0}, out[64];
        CK_ULONG l = sizeof out;
        C_Encrypt(S(), d, 16, out, &l);
        break;
      }
      case 19: {
        CK_MECHANISM m = {CKM_AES_KEY_GEN, NULL, 0};
        CK_ULONG len = 16;
        CK_BBOOL tok = r.b();
        CK_ATTRIBUTE t[] = {{CKA_VALUE_LEN, &len, sizeof len}, {CKA_TOKEN, &tok, 1}};
        CK_OBJECT_HANDLE o;
        if (C_GenerateKey(S(), &m, t, 2, &o) == CKR_OK) objs.push_back(o);
        CK_BYTE rnd[16];
        C_GenerateRandom(S(), rnd, 16);
        CK_SESSION_INFO si;
        C_GetSessionInfo(S(), &si);
        break;
      }
    }
  }
  C_Finalize(NULL);
  std::filesystem::remove_all(std::filesystem::path(td).parent_path());
  return 0;
}
