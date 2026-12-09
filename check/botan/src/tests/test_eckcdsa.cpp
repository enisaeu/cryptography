/*
* (C) 2016 René Korthaus, Sirrix AG
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#include "test_rng.h"

#if defined(BOTAN_HAS_ECKCDSA)
   #include "test_pubkey.h"
   #include <botan/eckcdsa.h>
   #include <botan/pk_algs.h>
   #include <botan/globals.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_ECKCDSA)

class ECKCDSA_Signature_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      ECKCDSA_Signature_KAT_Tests() :
            PK_Signature_Generation_Test("ECKCDSA", "pubkey/eckcdsa.vec", "Group,X,Hash,Msg,Nonce,Signature") {}

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         const std::string group_id = vars.get_req_str("Group");
         const BigInt x = vars.get_req_bn("X");
         Botan::EC_Group group(Botan::OID::from_string(group_id));

         return std::make_unique<Botan::ECKCDSA_PrivateKey>(Test::rng(), group, x);
      }

      std::string default_padding(const VarMap& vars) const override { return vars.get_req_str("Hash"); }

      std::unique_ptr<Botan::RandomNumberGenerator> test_rng(const std::vector<uint8_t>& nonce) const override {
         // eckcdsa signature generation extracts more random than just the nonce,
         // but the nonce is extracted first
         return std::make_unique<Fixed_Output_Position_RNG>(nonce, 1);
      }
};

class SOGIS_ECKCDSA_Signature_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
    SOGIS_ECKCDSA_Signature_KAT_Tests()
        : PK_Signature_Generation_Test(
            "ECKCDSA",
            "pubkey/eckcdsa_sign_sogis",
            "Group,X,Msg,Nonce,Signature","Hash") {}

    bool clear_between_callbacks() const override
    {
        return false;
    }

    std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override
    {
        const std::string group_id = vars.get_req_str("Group");
        const BigInt x = vars.get_req_bn("X");
        Botan::EC_Group group(Botan::OID::from_string(group_id));

        return std::make_unique<Botan::ECKCDSA_PrivateKey>(Test::rng(), group, x);
    }

    std::string default_padding(const VarMap& vars) const override
    {
        return vars.get_req_str("Hash");
    }

    std::unique_ptr<Botan::RandomNumberGenerator> test_rng(const std::vector<uint8_t>& nonce) const override
    {
        // eckcdsa signature generation extracts more random than just the nonce,
        // but the nonce is extracted first
        return std::make_unique<Fixed_Output_Position_RNG>(nonce, 1);
    }
};

class ECKCDSA_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override { return {"secp256r1", "secp384r1", "secp521r1"}; }

      std::string algo_name() const override { return "ECKCDSA"; }
};

BOTAN_REGISTER_TEST("pubkey", "eckcdsa_sign", ECKCDSA_Signature_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "eckcdsa_keygen", ECKCDSA_Keygen_Tests);

class SOGIS_ECKCDSA_Verification_Tests final : public PK_Signature_Verification_Test
{
public:
    SOGIS_ECKCDSA_Verification_Tests() : PK_Signature_Verification_Test(
        "ECKCDSA",
        "pubkey/eckcdsa_verify_sogis",
        "Valid,Group,Px,Py,Msg,Signature",
        "Hash",
        true) {}

    bool clear_between_callbacks() const override
    {
        return false;
    }

    std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override
    {
        const std::string group_id = vars.get_req_str("Group");
        const BigInt px = vars.get_req_bn("Px");
        const BigInt py = vars.get_req_bn("Py");
        Botan::EC_Group group(Botan::OID::from_string(group_id));

        // Test Debug
        Botan::g_test_debug("Curve name", group_id);
        Botan::g_test_debug("Curve p param", group.get_p());
        Botan::g_test_debug("Curve a param", group.get_a());
        Botan::g_test_debug("Curve b param", group.get_b());
        Botan::g_test_debug("Curve order", group.get_order());
        Botan::g_test_debug("Curve Gx", group.get_g_x());
        Botan::g_test_debug("Curve Gy", group.get_g_y());
        Botan::g_test_debug("Curve cofactor", group.get_cofactor());
        Botan::g_test_debug("Public Px", px);
        Botan::g_test_debug("Public Py", py);
        //

        const Botan::EC_Point public_point = group.point(px, py);

        return std::make_unique<Botan::ECKCDSA_PublicKey>(group, public_point);
    }

    std::string default_padding(const VarMap&) const override
    {
        return "Raw";
    }

    bool test_random_invalid_sigs() const override { return false; }

};

BOTAN_REGISTER_TEST("pubkey", "eckcdsa_sign_sogis", SOGIS_ECKCDSA_Signature_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "eckcdsa_verify_sogis", SOGIS_ECKCDSA_Verification_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
