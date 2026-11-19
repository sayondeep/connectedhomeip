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

#include "ExternalNocIssuerCommands.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <json/json.h>
#include <lib/core/TLV.h>
#include <lib/support/BytesToHex.h>
#include <lib/support/CodeUtils.h>
#include <lib/support/logging/CHIPLogging.h>

namespace {

constexpr char kCommandEnvVar[] = "CHIP_TOOL_NOC_ISSUER_COMMAND";

struct NocChain
{
    std::vector<uint8_t> noc;
    std::vector<uint8_t> icac;
    std::vector<uint8_t> rcac;
    uint8_t ipk[chip::Crypto::CHIP_CRYPTO_SYMMETRIC_KEY_LENGTH_BYTES];
};

CHIP_ERROR RunAndCaptureStdout(const std::string & command, std::string & output)
{
    FILE * pipe = popen(command.c_str(), "r");
    VerifyOrReturnError(pipe != nullptr, CHIP_ERROR_POSIX(errno));

    char buffer[1024];
    size_t count;
    while ((count = fread(buffer, 1, sizeof(buffer), pipe)) > 0)
    {
        output.append(buffer, count);
    }

    int status = pclose(pipe);
    VerifyOrReturnError(status == 0, CHIP_ERROR_INTERNAL,
                        ChipLogError(chipTool, "NOC issuer command failed with wait status %d", status));
    return CHIP_NO_ERROR;
}

CHIP_ERROR HexMemberToBytes(const Json::Value & object, const char * name, std::vector<uint8_t> & bytes)
{
    VerifyOrReturnError(object[name].isString(), CHIP_ERROR_INVALID_ARGUMENT,
                        ChipLogError(chipTool, "NOC issuer response has no \"%s\" string", name));

    const std::string hex = object[name].asString();
    bytes.resize(hex.size() / 2);
    size_t decoded = chip::Encoding::HexToBytes(hex.data(), hex.size(), bytes.data(), bytes.size());
    VerifyOrReturnError(decoded > 0 && decoded == bytes.size(), CHIP_ERROR_INVALID_ARGUMENT,
                        ChipLogError(chipTool, "NOC issuer response member \"%s\" is not hex", name));
    return CHIP_NO_ERROR;
}

CHIP_ERROR RequestNocChain(const char * request, chip::ByteSpan csr, NocChain & chain)
{
    const char * issuerCommand = getenv(kCommandEnvVar);
    VerifyOrReturnError(issuerCommand != nullptr, CHIP_ERROR_INCORRECT_STATE);

    std::string csrHex(csr.size() * 2, '\0');
    ReturnErrorOnFailure(chip::Encoding::BytesToUppercaseHexBuffer(csr.data(), csr.size(), csrHex.data(), csrHex.size()));

    std::string response;
    ReturnErrorOnFailure(RunAndCaptureStdout(std::string(issuerCommand) + " " + request + " " + csrHex, response));

    Json::Value json;
    std::string parseErrors;
    std::unique_ptr<Json::CharReader> reader(Json::CharReaderBuilder().newCharReader());
    VerifyOrReturnError(reader->parse(response.data(), response.data() + response.size(), &json, &parseErrors) && json.isObject(),
                        CHIP_ERROR_INVALID_ARGUMENT,
                        ChipLogError(chipTool, "NOC issuer response is not a JSON object: %s", parseErrors.c_str()));

    ReturnErrorOnFailure(HexMemberToBytes(json, "noc", chain.noc));
    ReturnErrorOnFailure(HexMemberToBytes(json, "rcac", chain.rcac));
    if (json.isMember("icac"))
    {
        ReturnErrorOnFailure(HexMemberToBytes(json, "icac", chain.icac));
    }

    std::vector<uint8_t> ipk;
    ReturnErrorOnFailure(HexMemberToBytes(json, "ipk", ipk));
    VerifyOrReturnError(
        ipk.size() == sizeof(chain.ipk), CHIP_ERROR_INVALID_ARGUMENT,
        ChipLogError(chipTool, "NOC issuer response \"ipk\" must be %u bytes", static_cast<unsigned>(sizeof(chain.ipk))));
    memcpy(chain.ipk, ipk.data(), sizeof(chain.ipk));
    return CHIP_NO_ERROR;
}

chip::ByteSpan ToSpan(const std::vector<uint8_t> & bytes)
{
    return chip::ByteSpan(bytes.data(), bytes.size());
}

} // namespace

bool ExternalNocIssuerCommands::IsConfigured()
{
    const char * issuerCommand = getenv(kCommandEnvVar);
    return issuerCommand != nullptr && issuerCommand[0] != '\0';
}

CHIP_ERROR ExternalNocIssuerCommands::GenerateControllerNOCChain(chip::NodeId nodeId, chip::FabricId fabricId,
                                                                 const chip::CATValues & cats, chip::Crypto::P256Keypair & keypair,
                                                                 chip::MutableByteSpan & rcac, chip::MutableByteSpan & icac,
                                                                 chip::MutableByteSpan & noc)
{
    uint8_t csr[chip::Crypto::kMIN_CSR_Buffer_Size];
    size_t csrLength = sizeof(csr);
    ReturnErrorOnFailure(keypair.NewCertificateSigningRequest(csr, csrLength));

    NocChain chain;
    ReturnErrorOnFailure(RequestNocChain("controller-noc", chip::ByteSpan(csr, csrLength), chain));

    ReturnErrorOnFailure(chip::CopySpanToMutableSpan(ToSpan(chain.rcac), rcac));
    ReturnErrorOnFailure(chip::CopySpanToMutableSpan(ToSpan(chain.icac), icac));
    ReturnErrorOnFailure(chip::CopySpanToMutableSpan(ToSpan(chain.noc), noc));
    memcpy(mIpk, chain.ipk, sizeof(mIpk));
    return CHIP_NO_ERROR;
}

CHIP_ERROR ExternalNocIssuerCommands::DeviceNocIssuer::GenerateNOCChain(
    const chip::ByteSpan & csrElements, const chip::ByteSpan & csrNonce, const chip::ByteSpan & attestationSignature,
    const chip::ByteSpan & attestationChallenge, const chip::ByteSpan & DAC, const chip::ByteSpan & PAI,
    chip::Callback::Callback<chip::Controller::OnNOCChainGeneration> * onCompletion)
{
    chip::TLV::TLVReader reader;
    reader.Init(csrElements);
    ReturnErrorOnFailure(reader.Next(chip::TLV::kTLVType_Structure, chip::TLV::AnonymousTag()));

    chip::TLV::TLVType containerType;
    ReturnErrorOnFailure(reader.EnterContainer(containerType));
    ReturnErrorOnFailure(reader.Next(chip::TLV::kTLVType_ByteString, chip::TLV::ContextTag(1)));
    chip::ByteSpan csr;
    ReturnErrorOnFailure(reader.Get(csr));

    NocChain chain;
    ReturnErrorOnFailure(RequestNocChain("device-noc", csr, chain));

    onCompletion->mCall(onCompletion->mContext, CHIP_NO_ERROR, ToSpan(chain.noc), ToSpan(chain.icac), ToSpan(chain.rcac),
                        chip::MakeOptional(chip::Crypto::IdentityProtectionKeySpan(chain.ipk)), chip::Optional<chip::NodeId>());
    return CHIP_NO_ERROR;
}
