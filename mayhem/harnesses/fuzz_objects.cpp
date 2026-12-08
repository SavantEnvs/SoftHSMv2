// C_CreateObject / C_GetAttributeValue / C_SetAttributeValue / C_CopyObject / C_FindObjectsInit
// with fuzzed attribute templates (types from the CKA_* table, fuzzed lengths, unaligned values,
// nested wrap/unwrap/derive templates).
#include "common.h"

static CK_SLOT_ID slot;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { slot = init_with_keys(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  Reader r(data, size);
  CK_SESSION_HANDLE h;
  if (C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &h) != CKR_OK) abort();
  std::vector<CK_OBJECT_HANDLE> objs;
  while (r.n) {
    uint8_t op = r.u8();
    Template t;
    decode_template(r, t);
    // Objects created by the input stay session objects, so nothing persists across inputs.
    bool create = (op % 6) == 0 || (op % 6) == 3;
    if (create) force_session(t.attrs);
    CK_OBJECT_HANDLE target = objs.empty() || (op & 0x80) ? pick_key(r) : objs[r.u8() % objs.size()];
    switch (op % 6) {
      case 0: {
        CK_OBJECT_HANDLE o;
        if (C_CreateObject(h, tpl_ptr(t), t.attrs.size(), &o) == CKR_OK) objs.push_back(o);
        break;
      }
      case 1: {
        // Get: give each attribute a buffer of the fuzzed size (or NULL for a size query).
        for (auto &a : t.attrs) if (r.b()) a.pValue = NULL;
        C_GetAttributeValue(h, target, tpl_ptr(t), t.attrs.size());
        break;
      }
      case 2:
        // Only session objects the input created are modified, never the shared token keys.
        if (!objs.empty()) C_SetAttributeValue(h, objs[r.u8() % objs.size()], tpl_ptr(t), t.attrs.size());
        break;
      case 3: {
        CK_OBJECT_HANDLE o;
        if (C_CopyObject(h, target, tpl_ptr(t), t.attrs.size(), &o) == CKR_OK) objs.push_back(o);
        break;
      }
      case 4: {
        if (C_FindObjectsInit(h, tpl_ptr(t), t.attrs.size()) == CKR_OK) {
          CK_OBJECT_HANDLE found[16];
          CK_ULONG n = 0;
          C_FindObjects(h, found, 16, &n);
          C_FindObjectsFinal(h);
        }
        break;
      }
      case 5: {
        if (!objs.empty()) {
          size_t i = r.u8() % objs.size();
          CK_ULONG sz;
          C_GetObjectSize(h, objs[i], &sz);
          if (C_DestroyObject(h, objs[i]) == CKR_OK) objs.erase(objs.begin() + i);
        }
        break;
      }
    }
  }
  C_CloseSession(h);
  return 0;
}
