/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "IOAESAcceleratorBridge.hpp"
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <string.h>

namespace {

static const uint8_t kSbox[256] = {
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
  0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
  0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
  0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
  0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
  0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
  0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
  0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
  0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
  0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
  0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
  0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
  0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
  0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static const uint8_t kInvSbox[256] = {
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39,
  0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2,
  0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76,
  0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc,
  0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d,
  0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c,
  0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41, 0x4f,
  0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
  0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62,
  0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd,
  0x5a, 0xf4, 0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f, 0x60,
  0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
  0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6,
  0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

static const uint8_t kRcon[11] = {
  0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

struct SoftAesCtx {
  uint8_t  roundKey[240];
  uint32_t nr;
};

static inline uint8_t
xtime (uint8_t x)
{
  return static_cast<uint8_t> ((static_cast<uint32_t> (x) << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static inline uint8_t
gfMul (uint8_t a, uint8_t b)
{
  uint8_t res = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1u) {
      res ^= a;
    }
    a = xtime (a);
    b >>= 1;
  }
  return res;
}

static void
aesKeyExpand (SoftAesCtx *ctx, const uint8_t *key, uint32_t keyBits)
{
  uint32_t nk = (keyBits == 128u) ? 4u : ((keyBits == 192u) ? 6u : 8u);
  uint32_t nr = nk + 6u;
  ctx->nr     = nr;

  memcpy (ctx->roundKey, key, nk * 4u);

  uint32_t totalWords = 4u * (nr + 1u);
  for (uint32_t i = nk; i < totalWords; i++) {
    uint8_t tmp[4];
    memcpy (tmp, &ctx->roundKey[(i - 1u) * 4u], 4u);

    if ((i % nk) == 0u) {
      uint8_t t = tmp[0];
      tmp[0]    = kSbox[tmp[1]] ^ kRcon[i / nk];
      tmp[1]    = kSbox[tmp[2]];
      tmp[2]    = kSbox[tmp[3]];
      tmp[3]    = kSbox[t];
    } else if ((nk > 6u) && ((i % nk) == 4u)) {
      tmp[0] = kSbox[tmp[0]];
      tmp[1] = kSbox[tmp[1]];
      tmp[2] = kSbox[tmp[2]];
      tmp[3] = kSbox[tmp[3]];
    }

    for (uint32_t j = 0; j < 4u; j++) {
      ctx->roundKey[i * 4u + j] = ctx->roundKey[(i - nk) * 4u + j] ^ tmp[j];
    }
  }
}

static void
addRoundKey (uint8_t s[16], const uint8_t *rk)
{
  for (int i = 0; i < 16; i++) {
    s[i] ^= rk[i];
  }
}

static void
aesEncryptBlock (const SoftAesCtx *ctx, const uint8_t in[16], uint8_t out[16])
{
  uint8_t s[16];
  memcpy (s, in, 16u);
  addRoundKey (s, ctx->roundKey);

  for (uint32_t r = 1u; r <= ctx->nr; r++) {
    for (int i = 0; i < 16; i++) {
      s[i] = kSbox[s[i]];
    }

    // ShiftRows (column-major state)
    uint8_t t;
    t     = s[1];
    s[1]  = s[5];
    s[5]  = s[9];
    s[9]  = s[13];
    s[13] = t;
    t     = s[2];
    s[2]  = s[10];
    s[10] = t;
    t     = s[6];
    s[6]  = s[14];
    s[14] = t;
    t     = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7]  = s[3];
    s[3]  = t;

    if (r < ctx->nr) {
      for (int c = 0; c < 4; c++) {
        uint8_t a0 = s[c * 4 + 0];
        uint8_t a1 = s[c * 4 + 1];
        uint8_t a2 = s[c * 4 + 2];
        uint8_t a3 = s[c * 4 + 3];
        uint8_t x  = a0 ^ a1 ^ a2 ^ a3;
        s[c * 4 + 0] ^= x ^ xtime (a0 ^ a1);
        s[c * 4 + 1] ^= x ^ xtime (a1 ^ a2);
        s[c * 4 + 2] ^= x ^ xtime (a2 ^ a3);
        s[c * 4 + 3] ^= x ^ xtime (a3 ^ a0);
      }
    }

    addRoundKey (s, &ctx->roundKey[r * 16u]);
  }

  memcpy (out, s, 16u);
}

static void
aesDecryptBlock (const SoftAesCtx *ctx, const uint8_t in[16], uint8_t out[16])
{
  uint8_t s[16];
  memcpy (s, in, 16u);
  addRoundKey (s, &ctx->roundKey[ctx->nr * 16u]);

  for (uint32_t r = ctx->nr; r >= 1u; r--) {
    // InvShiftRows
    uint8_t t;
    t     = s[13];
    s[13] = s[9];
    s[9]  = s[5];
    s[5]  = s[1];
    s[1]  = t;
    t     = s[2];
    s[2]  = s[10];
    s[10] = t;
    t     = s[6];
    s[6]  = s[14];
    s[14] = t;
    t     = s[3];
    s[3]  = s[7];
    s[7]  = s[11];
    s[11] = s[15];
    s[15] = t;

    for (int i = 0; i < 16; i++) {
      s[i] = kInvSbox[s[i]];
    }

    addRoundKey (s, &ctx->roundKey[(r - 1u) * 16u]);

    if (r > 1u) {
      for (int c = 0; c < 4; c++) {
        uint8_t a0   = s[c * 4 + 0];
        uint8_t a1   = s[c * 4 + 1];
        uint8_t a2   = s[c * 4 + 2];
        uint8_t a3   = s[c * 4 + 3];
        s[c * 4 + 0] = gfMul (a0, 0x0eu) ^ gfMul (a1, 0x0bu) ^ gfMul (a2, 0x0du) ^ gfMul (a3, 0x09u);
        s[c * 4 + 1] = gfMul (a0, 0x09u) ^ gfMul (a1, 0x0eu) ^ gfMul (a2, 0x0bu) ^ gfMul (a3, 0x0du);
        s[c * 4 + 2] = gfMul (a0, 0x0du) ^ gfMul (a1, 0x09u) ^ gfMul (a2, 0x0eu) ^ gfMul (a3, 0x0bu);
        s[c * 4 + 3] = gfMul (a0, 0x0bu) ^ gfMul (a1, 0x0du) ^ gfMul (a2, 0x09u) ^ gfMul (a3, 0x0eu);
      }
    }
  }

  memcpy (out, s, 16u);
}

static void
deriveVirtualKey (uint32_t keyHandle, uint8_t outKey[32])
{
  // Deterministic AES-256 key derived from the requested hardware/special key handle.
  static const uint8_t kRootSeed[32] = {
    0x41, 0x36, 0x34, 0x43, 0x6f, 0x72, 0x65, 0x53, 0x6f, 0x66, 0x74, 0x41, 0x45, 0x53, 0x52, 0x6f,
    0x6f, 0x74, 0x4b, 0x65, 0x79, 0x4d, 0x61, 0x74, 0x65, 0x72, 0x69, 0x61, 0x6c, 0x56, 0x31, 0x00,
  };
  SoftAesCtx rootCtx;
  aesKeyExpand (&rootCtx, kRootSeed, 256u);

  uint8_t blk0[16] = {};
  uint8_t blk1[16] = {};
  blk0[0]          = (uint8_t)(keyHandle & 0xFFu);
  blk0[1]          = (uint8_t)((keyHandle >> 8) & 0xFFu);
  blk0[2]          = (uint8_t)((keyHandle >> 16) & 0xFFu);
  blk0[3]          = (uint8_t)((keyHandle >> 24) & 0xFFu);
  blk0[15]         = 0x01u;
  memcpy (blk1, blk0, 16u);
  blk1[15] = 0x02u;

  aesEncryptBlock (&rootCtx, blk0, outKey);
  aesEncryptBlock (&rootCtx, blk1, outKey + 16);
}

static void
incrementCounterBe (uint8_t ctr[16])
{
  for (int i = 15; i >= 0; i--) {
    if (++ctr[i] != 0u) {
      break;
    }
  }
}

} // namespace

class AcSoftAes : public IOAESAccelerator {
OSDeclareDefaultStructors (AcSoftAes)

  public : virtual bool start (IOService *provider) override;
  virtual bool     isKeySupported (unsigned int keyHandle) override;
  virtual uint32_t getSupportedOptions () override;
  virtual IOReturn performAES (void *plainText, void *cipherText, task *task, unsigned long long size, IOAESIV *iv,
                               IOAESOperation op, IOAESKeyData *keyData, void (*callback) (void *, int),
                               void *callbackArg) override;
  virtual IOReturn performAES (IOMemoryDescriptor *plainText, IOMemoryDescriptor *cipherText, unsigned long long size,
                               IOAESIV *iv, IOAESOperation op, IOAESKeyData *keyData, unsigned long long plainOffset,
                               unsigned long long cipherOffset, void (*callback) (void *, int),
                               void              *callbackArg) override;
  virtual IOReturn performAESQuantum (IOAESAcceleratorCommand *cmd) override;
  virtual IOReturn performImmediateAES (IOAESAcceleratorCommand *cmd) override;
};

#define super IOAESAccelerator
OSDefineMetaClassAndStructors (AcSoftAes, IOAESAccelerator)

  bool AcSoftAes::start (IOService *provider)
{
  IOLog ("AcSoftAes: starting software IOAESAccelerator provider\n");

  // If /arm-io/sep exists in IODeviceTree only as a placeholder without a real hardware
  // compatible property, detach it from gIODTPlane before userspace starts so data-protection
  // tools detect that no hardware SEP is present instead of timing out waiting for AppleSEPManager.
  IORegistryEntry *sepNode = IORegistryEntry::fromPath ("/arm-io/sep", gIODTPlane);
  if (sepNode != nullptr) {
    if (sepNode->getProperty ("compatible") == nullptr) {
      IOLog ("AcSoftAes: detaching placeholder /arm-io/sep from IODeviceTree\n");
      sepNode->detachAll (gIODTPlane);
    }
    sepNode->release ();
  }

  if (!super::start (provider)) {
    IOLog ("AcSoftAes: super::start failed\n");
    return false;
  }

  IOLog ("AcSoftAes: registered software IOAESAccelerator service\n");
  return true;
}

bool
AcSoftAes::isKeySupported (unsigned int keyHandle)
{
  (void)keyHandle;
  return true;
}

uint32_t
AcSoftAes::getSupportedOptions ()
{
  return 0x1Fu;
}

IOReturn
AcSoftAes::performAES (void *plainText, void *cipherText, task *task, unsigned long long size, IOAESIV *iv,
                       IOAESOperation op, IOAESKeyData *keyData, void (*callback) (void *, int), void *callbackArg)
{
  if ((plainText == nullptr) || (cipherText == nullptr) || (keyData == nullptr) || (size == 0ULL) ||
      ((size & 0xFULL) != 0ULL)) {
    return kIOReturnBadArgument;
  }

  task_t              targetTask = (task != nullptr) ? task : kernel_task;
  IOMemoryDescriptor *plainDesc  = IOMemoryDescriptor::withAddressRange (
    reinterpret_cast<mach_vm_address_t> (plainText), static_cast<mach_vm_size_t> (size), kIODirectionInOut, targetTask);
  IOMemoryDescriptor *cipherDesc =
    IOMemoryDescriptor::withAddressRange (reinterpret_cast<mach_vm_address_t> (cipherText),
                                          static_cast<mach_vm_size_t> (size), kIODirectionInOut, targetTask);

  if ((plainDesc == nullptr) || (cipherDesc == nullptr)) {
    if (plainDesc != nullptr) {
      plainDesc->release ();
    }
    if (cipherDesc != nullptr) {
      cipherDesc->release ();
    }
    return kIOReturnNoMemory;
  }

  IOReturn ret = performAES (plainDesc, cipherDesc, size, iv, op, keyData, 0ULL, 0ULL, callback, callbackArg);
  plainDesc->release ();
  cipherDesc->release ();
  return ret;
}

IOReturn
AcSoftAes::performAES (IOMemoryDescriptor *plainText, IOMemoryDescriptor *cipherText, unsigned long long size,
                       IOAESIV *iv, IOAESOperation op, IOAESKeyData *keyData, unsigned long long plainOffset,
                       unsigned long long cipherOffset, void (*callback) (void *, int), void *callbackArg)
{
  if ((plainText == nullptr) || (cipherText == nullptr) || (keyData == nullptr) || (size == 0ULL) ||
      ((size & 0xFULL) != 0ULL)) {
    return kIOReturnBadArgument;
  }

  if (static_cast<uint32_t> (op) > static_cast<uint32_t> (kAcAesCtrDecrypt)) {
    return kIOReturnUnsupported;
  }

  uint8_t  keyBytes[32] = {};
  uint32_t keyBits      = 256u;
  uint32_t handle       = keyData->keyHandle & 0x7FFFFFFFu;

  if (handle == 0u) {
    keyBits = keyData->keyBits;
    if ((keyBits != 128u) && (keyBits != 192u) && (keyBits != 256u)) {
      return kIOReturnBadArgument;
    }
    memcpy (keyBytes, keyData->key, keyBits / 8u);
  } else {
    deriveVirtualKey (handle, keyBytes);
    keyBits = 256u;
  }

  SoftAesCtx ctx;
  aesKeyExpand (&ctx, keyBytes, keyBits);

  uint8_t stateIv[16] = {};
  if (iv != nullptr) {
    memcpy (stateIv, iv->iv, 16u);
  }

  bool                isEncrypt = (op == kAcAesCbcEncrypt) || (op == kAcAesEcbEncrypt) || (op == kAcAesCtrEncrypt);
  IOMemoryDescriptor *srcDesc   = isEncrypt ? plainText : cipherText;
  IOMemoryDescriptor *dstDesc   = isEncrypt ? cipherText : plainText;
  uint64_t            srcBase   = isEncrypt ? plainOffset : cipherOffset;
  uint64_t            dstBase   = isEncrypt ? cipherOffset : plainOffset;

  IOReturn prepSrc = srcDesc->prepare (kIODirectionOut);
  if (prepSrc != kIOReturnSuccess) {
    return prepSrc;
  }

  IOReturn prepDst = (dstDesc == srcDesc) ? kIOReturnSuccess : dstDesc->prepare (kIODirectionIn);
  if (prepDst != kIOReturnSuccess) {
    srcDesc->complete (kIODirectionOut);
    return prepDst;
  }

  static constexpr uint64_t kChunkBytes = 1024ULL; // 64 AES blocks on stack
  uint8_t                   inBuf[kChunkBytes];
  uint8_t                   outBuf[kChunkBytes];
  IOReturn                  status = kIOReturnSuccess;

  for (uint64_t pos = 0ULL; pos < size; pos += kChunkBytes) {
    uint64_t chunk = size - pos;
    if (chunk > kChunkBytes) {
      chunk = kChunkBytes;
    }

    if (srcDesc->readBytes (srcBase + pos, inBuf, chunk) != chunk) {
      status = kIOReturnIOError;
      break;
    }

    for (uint64_t off = 0ULL; off < chunk; off += 16ULL) {
      const uint8_t *inBlk  = inBuf + off;
      uint8_t       *outBlk = outBuf + off;

      if (op == kAcAesCbcEncrypt) {
        uint8_t xored[16];
        for (int i = 0; i < 16; i++) {
          xored[i] = inBlk[i] ^ stateIv[i];
        }
        aesEncryptBlock (&ctx, xored, outBlk);
        memcpy (stateIv, outBlk, 16u);
      } else if (op == kAcAesCbcDecrypt) {
        uint8_t savedCipher[16];
        memcpy (savedCipher, inBlk, 16u);
        aesDecryptBlock (&ctx, inBlk, outBlk);
        for (int i = 0; i < 16; i++) {
          outBlk[i] ^= stateIv[i];
        }
        memcpy (stateIv, savedCipher, 16u);
      } else if (op == kAcAesEcbEncrypt) {
        aesEncryptBlock (&ctx, inBlk, outBlk);
      } else if (op == kAcAesEcbDecrypt) {
        aesDecryptBlock (&ctx, inBlk, outBlk);
      } else {
        uint8_t ks[16];
        aesEncryptBlock (&ctx, stateIv, ks);
        for (int i = 0; i < 16; i++) {
          outBlk[i] = inBlk[i] ^ ks[i];
        }
        incrementCounterBe (stateIv);
      }
    }

    if (dstDesc->writeBytes (dstBase + pos, outBuf, chunk) != chunk) {
      status = kIOReturnIOError;
      break;
    }
  }

  if (dstDesc != srcDesc) {
    dstDesc->complete (kIODirectionIn);
  }
  srcDesc->complete (kIODirectionOut);

  if (callback != nullptr) {
    callback (callbackArg, status);
  }
  return status;
}

IOReturn
AcSoftAes::performAESQuantum (IOAESAcceleratorCommand *cmd)
{
  if (cmd != nullptr) {
    *reinterpret_cast<IOReturn *> (reinterpret_cast<uint8_t *> (cmd) + 0x78) = kIOReturnUnsupported;
    completeAESQuantum (cmd);
  }
  return kIOReturnUnsupported;
}

IOReturn
AcSoftAes::performImmediateAES (IOAESAcceleratorCommand *cmd)
{
  (void)cmd;
  return kIOReturnUnsupported;
}
