/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>

struct IOAESIV {
  uint8_t iv[16];
};

struct IOAESKeyData {
  uint32_t keyBits;
  uint8_t  key[32];
  uint32_t keyHandle;
  uint32_t extLen;
};

class IOAESAcceleratorCommand;

enum IOAESOperation : uint32_t {
  kAcAesCbcEncrypt = 0,
  kAcAesCbcDecrypt = 1,
  kAcAesEcbEncrypt = 2,
  kAcAesEcbDecrypt = 3,
  kAcAesCtrEncrypt = 4,
  kAcAesCtrDecrypt = 5,
};

class IOCryptoAccelerator : public IOService {
OSDeclareAbstractStructors (IOCryptoAccelerator)

  public : virtual const char *getAlgorithmName (); // slot 274 (+0x880)
};

static_assert (sizeof (IOCryptoAccelerator) == 0x88, "IOCryptoAccelerator size mismatch");

class IOAESAccelerator : public IOCryptoAccelerator {
OSDeclareAbstractStructors (IOAESAccelerator)

  public : virtual bool start (IOService *provider) override;
  virtual IOWorkLoop *getWorkLoop () const override;
  virtual IOReturn callPlatformFunction (const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                         void *param3, void *param4) override;
  virtual const char *getAlgorithmName () override;

  // Slots 275..286 matching com.apple.iokit.IOCryptoAcceleratorFamily
  virtual IOReturn performAES (void *plainText, void *cipherText, task *task, unsigned long long size, IOAESIV *iv,
                               IOAESOperation op, IOAESKeyData *keyData, void (*callback) (void *, int),
                               void *callbackArg);
  virtual IOReturn performAES (IOMemoryDescriptor *plainText, IOMemoryDescriptor *cipherText, unsigned long long size,
                               IOAESIV *iv, IOAESOperation op, IOAESKeyData *keyData, unsigned long long plainOffset,
                               unsigned long long cipherOffset, void (*callback) (void *, int), void *callbackArg);
  virtual bool     isKeySupported (unsigned int keyHandle);
  virtual uint32_t getSupportedOptions ();
  virtual IOReturn performAESQuantum (IOAESAcceleratorCommand *cmd);
  virtual void     completeAESQuantum (IOAESAcceleratorCommand *cmd);
  virtual IOReturn performImmediateAES (IOAESAcceleratorCommand *cmd);
  virtual IOReturn disableHardwareKey (unsigned int keyHandle);
  virtual void     createSpecialKeys ();
  virtual IOReturn _queueLocked (IOAESAcceleratorCommand *cmd);
  virtual void     _startCommand ();
  virtual void     _completeAES (IOAESAcceleratorCommand *cmd);

protected:
  uint8_t _aesPad[0x120 - sizeof (IOCryptoAccelerator)];
};

static_assert (sizeof (IOAESAccelerator) == 0x120, "IOAESAccelerator size mismatch");
