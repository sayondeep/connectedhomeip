/*
 *   Copyright (c) 2026 Project CHIP Authors
 *   All rights reserved.
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *
 */

#pragma once

#include <commands/example/ExampleCredentialIssuerCommands.h>
#include <controller/OperationalCredentialsDelegate.h>
#include <crypto/CHIPCryptoPAL.h>

/**
 * Credentials issuer for fabrics whose certificate authority is not chip-tool, for example a vendor cloud.
 * chip-tool joins such a fabric as one more controller: both its own NOC and the NOCs of the nodes it
 * commissions are issued by an external program.
 *
 * The program is the shell command in the CHIP_TOOL_NOC_ISSUER_COMMAND environment variable. chip-tool
 * appends two arguments and runs it once per NOC:
 *
 *     <command> controller-noc <CSR>     NOC for chip-tool itself, requested every time a commissioner starts
 *     <command> device-noc <CSR>         NOC for a node being commissioned
 *
 * <CSR> is a DER PKCS#10 request in hex. The program prints one JSON object on stdout and exits with 0:
 *
 *     { "noc": "<hex>", "rcac": "<hex>", "icac": "<hex>", "ipk": "<hex>" }
 *
 * Certificates are DER X.509 in hex. "icac" is omitted when the root signs NOCs directly. "ipk" is the
 * 16-byte IPK epoch key of the fabric. Any other exit status fails the request.
 *
 * The external authority assigns the node IDs and the fabric ID. The node ID and fabric ID arguments of
 * chip-tool commands (such as `pairing onnetwork <node-id>`) and the `--case-auth-tags` option do not
 * reach it: the commissioned node gets the node ID in the NOC that the program returns.
 *
 * The program runs on the Matter thread and blocks it until it exits.
 */
class ExternalNocIssuerCommands : public ExampleCredentialIssuerCommands
{
public:
    /// True when CHIP_TOOL_NOC_ISSUER_COMMAND is set to a non-empty value.
    static bool IsConfigured();

    CHIP_ERROR InitializeCredentialsIssuer(chip::PersistentStorageDelegate & storage) override { return CHIP_NO_ERROR; }
    chip::Controller::OperationalCredentialsDelegate * GetCredentialIssuer() override { return &mDeviceNocIssuer; }
    void SetCredentialIssuerCATValues(chip::CATValues cats) override {}
    CHIP_ERROR GenerateControllerNOCChain(chip::NodeId nodeId, chip::FabricId fabricId, const chip::CATValues & cats,
                                          chip::Crypto::P256Keypair & keypair, chip::MutableByteSpan & rcac,
                                          chip::MutableByteSpan & icac, chip::MutableByteSpan & noc) override;
    chip::ByteSpan GetIpkEpochKey() override { return chip::ByteSpan(mIpk); }

private:
    class DeviceNocIssuer : public chip::Controller::OperationalCredentialsDelegate
    {
    public:
        CHIP_ERROR GenerateNOCChain(const chip::ByteSpan & csrElements, const chip::ByteSpan & csrNonce,
                                    const chip::ByteSpan & attestationSignature, const chip::ByteSpan & attestationChallenge,
                                    const chip::ByteSpan & DAC, const chip::ByteSpan & PAI,
                                    chip::Callback::Callback<chip::Controller::OnNOCChainGeneration> * onCompletion) override;
    };

    DeviceNocIssuer mDeviceNocIssuer;
    uint8_t mIpk[chip::Crypto::CHIP_CRYPTO_SYMMETRIC_KEY_LENGTH_BYTES] = {};
};
