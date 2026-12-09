/*
* (C) 2014,2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_DSA)
   #include "test_pubkey.h"
   #include <botan/bigint.h>
   #include <botan/dl_group.h>
   #include <botan/dsa.h>
   #include <botan/x509_key.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_DSA)

class DSA_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      DSA_KAT_Tests() :
            PK_Signature_Generation_Test("DSA",
   #if defined(BOTAN_HAS_RFC6979_GENERATOR)
                                         "pubkey/dsa_rfc6979.vec",
                                         "P,Q,G,X,Hash,Msg,Signature",
   #else
                                         "pubkey/dsa_prob.vec",
                                         "P,Q,G,X,Hash,Msg,Nonce,Signature",
   #endif
                                         "") {
      }

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         const Botan::BigInt p = vars.get_req_bn("P");
         const Botan::BigInt q = vars.get_req_bn("Q");
         const Botan::BigInt g = vars.get_req_bn("G");
         const Botan::BigInt x = vars.get_req_bn("X");

         const Botan::DL_Group group(p, q, g);

         return std::make_unique<Botan::DSA_PrivateKey>(group, x);
      }

      std::string default_padding(const VarMap& vars) const override { return vars.get_req_str("Hash"); }
};

class DSA_KAT_Verification_Tests final : public PK_Signature_Verification_Test {
   public:
      DSA_KAT_Verification_Tests() :
            PK_Signature_Verification_Test("DSA",
   #if !defined(BOTAN_HAS_RFC6979_GENERATOR)
                                           "pubkey/dsa_rfc6979.vec",
                                           "P,Q,G,X,Hash,Msg,Signature",
   #else
                                           "pubkey/dsa_prob.vec",
                                           "P,Q,G,X,Hash,Msg,Nonce,Signature",
   #endif
                                           "") {
      }

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         const Botan::BigInt p = vars.get_req_bn("P");
         const Botan::BigInt q = vars.get_req_bn("Q");
         const Botan::BigInt g = vars.get_req_bn("G");
         const Botan::BigInt x = vars.get_req_bn("X");

         const Botan::DL_Group grp(p, q, g);

         const Botan::DSA_PrivateKey priv_key(grp, x);

         return priv_key.public_key();
      }

      std::string default_padding(const VarMap& vars) const override { return vars.get_req_str("Hash"); }
};

class DSA_Verification_Tests final : public PK_Signature_Verification_Test {
   public:
      DSA_Verification_Tests() :
            PK_Signature_Verification_Test("DSA", "pubkey/dsa_verify.vec", "P,Q,G,Y,Msg,Signature") {}

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         const Botan::BigInt p = vars.get_req_bn("P");
         const Botan::BigInt q = vars.get_req_bn("Q");
         const Botan::BigInt g = vars.get_req_bn("G");
         const Botan::BigInt y = vars.get_req_bn("Y");

         const Botan::DL_Group group(p, q, g);

         return std::make_unique<Botan::DSA_PublicKey>(group, y);
      }

      std::string default_padding(const VarMap& /*unused*/) const override { return "Raw"; }
};


class SOGIS_DSA_KAT_Tests final : public PK_Signature_Generation_Test
{
public:
    SOGIS_DSA_KAT_Tests() : PK_Signature_Generation_Test(
        "DSA",
        "pubkey/dsa_sign_sogis",
        "P,Q,G,X,Msg,Nonce,Signature",
        "Hash") {}

    bool clear_between_callbacks() const override
    {
        return false;
    }

    std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override
    {
        const Botan::BigInt p = vars.get_req_bn("P");
        const Botan::BigInt q = vars.get_req_bn("Q");
        const Botan::BigInt g = vars.get_req_bn("G");
        const Botan::BigInt x = vars.get_req_bn("X");

        const Botan::DL_Group group(p, q, g);

        return std::make_unique<Botan::DSA_PrivateKey>(group, x);
    }

    std::string default_padding(const VarMap& vars) const override
    {
        return vars.get_opt_str("Hash", "");
    }

    bool skip_this_test(const std::string& /*header*/,
        const VarMap& /*vars*/) override
    {
        return Test::run_long_tests() == false;
    }

    // dCCS: This code has been duplicated from the original class in order to accomodate multithreaded-testing.
    Test::Result run_one_test(const std::string& pad_hdr, const VarMap& vars)
    {
    uint64_t start = Test::timestamp();
    const std::vector<uint8_t> message   = vars.get_req_bin("Msg");
   const std::vector<uint8_t> signature = vars.get_req_bin("Signature");
   const std::string padding = choose_padding(vars, pad_hdr);

   std::ostringstream test_name;
   test_name << algo_name();
   if(vars.has_key("Group"))
      test_name << "-" << vars.get_req_str("Group");
   test_name << "/" << padding << " signature generation";

   Test::Result result(test_name.str());

   std::unique_ptr<Botan::Private_Key> privkey;
   try
      {
      privkey = load_private_key(vars);
      }
   catch(Botan::Lookup_Error& e)
      {
      result.note_missing(e.what());
      return result;
      }

   result.confirm("private key claims to support signatures",
                  privkey->supports_operation(Botan::PublicKeyOperation::Signature));

   auto pubkey = Botan::X509::load_key(Botan::X509::BER_encode(*privkey));

   result.confirm("public key claims to support signatures",
                  privkey->supports_operation(Botan::PublicKeyOperation::Signature));

   std::vector<std::unique_ptr<Botan::PK_Verifier>> verifiers;

   for(auto const& verify_provider : possible_providers(algo_name()))
      {
      std::unique_ptr<Botan::PK_Verifier> verifier;

      try
         {
         verifier = std::make_unique<Botan::PK_Verifier>(*pubkey, padding, Botan::Signature_Format::Standard, verify_provider);
         }
      catch(Botan::Lookup_Error&)
         {
         //result.test_note("Skipping verifying with " + verify_provider);
         continue;
         }

      result.test_eq("KAT signature valid", verifier->verify_message(message, signature), true);

      check_invalid_signatures(result, *verifier, message, signature);

      result.test_eq("KAT signature valid (try 2)", verifier->verify_message(message, signature), true);

      verifiers.push_back(std::move(verifier));
      }

   for(auto const& sign_provider : possible_providers(algo_name()))
      {
      std::unique_ptr<Botan::PK_Signer> signer;

      std::vector<uint8_t> generated_signature;

      try
         {
         signer = std::make_unique<Botan::PK_Signer>(*privkey, Test::rng(), padding, Botan::Signature_Format::Standard, sign_provider);

         if(vars.has_key("Nonce"))
            {
            auto rng = test_rng(vars.get_req_bin("Nonce"));
            generated_signature = signer->sign_message(message, *rng);
            }
         else
            {
            generated_signature = signer->sign_message(message, Test::rng());
            }

         // Test Debug

         result.test_lte("Generated signature within announced bound",
                         generated_signature.size(), signer->signature_length());
         }
      catch(Botan::Lookup_Error&)
         {
         //result.test_note("Skipping signing with " + sign_provider);
         continue;
         }

      if(sign_provider == "base")
         {
         result.test_eq("generated signature matches KAT", generated_signature, signature);
         }
      else if(generated_signature != signature)
         {
         for(std::unique_ptr<Botan::PK_Verifier>& verifier : verifiers)
            {
            if(!result.test_eq("generated signature valid",
                               verifier->verify_message(message, generated_signature), true))
               {
               result.test_failure("generated signature", generated_signature);
                }
                }
            }
        }
    result.set_ns_consumed(Test::timestamp() - start);
    if(result.tests_failed())
    {
    std::ostringstream oss;
    oss << "Test failed in dsa_sign_sogis.";
    result.test_note(oss.str());
    }
    return result;
    }
};


class SOGIS_DSA_Verification_Tests final : public PK_Signature_Verification_Test
{
public:
    SOGIS_DSA_Verification_Tests() : PK_Signature_Verification_Test(
        "DSA",
        "pubkey/dsa_verify_sogis",
        "Valid,P,Q,G,Y,Msg,Signature") {}

    bool clear_between_callbacks() const override
    {
        return false;
    }

    std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override
    {
        const Botan::BigInt p = vars.get_req_bn("P");
        const Botan::BigInt q = vars.get_req_bn("Q");
        const Botan::BigInt g = vars.get_req_bn("G");
        const Botan::BigInt y = vars.get_req_bn("Y");

        const Botan::DL_Group group(p, q, g);

        return std::make_unique<Botan::DSA_PublicKey>(group, y);
    }

    std::string default_padding(const VarMap& /*unused*/) const override
    {
        return "Raw";
    }

    bool skip_this_test(const std::string& /*header*/,
        const VarMap& /*vars*/) override
    {
        return Test::run_long_tests() == false;
    }

    bool test_random_invalid_sigs() const override { return false; }

    // dCCS: This code has been duplicated from the original class in order to accomodate multithreaded-testing.
    Test::Result run_one_test(const std::string& pad_hdr, const VarMap& vars)
    {
    const std::vector<uint8_t> message   = vars.get_req_bin("Msg");
    const std::vector<uint8_t> signature = vars.get_req_bin("Signature");
    const std::string padding = choose_padding(vars, pad_hdr);
    const bool expected_valid = (vars.get_opt_sz("Valid", 1) == 1);

    auto pubkey = load_public_key(vars);

    std::ostringstream result_name;
    result_name << algo_name();
    if(vars.has_key("Group"))
        result_name << "-" << vars.get_req_str("Group");
    if(!padding.empty())
        result_name << "/" << padding;
    result_name << " signature verification";
    Test::Result result(result_name.str());

    result.confirm("public key claims to support signatures",
                    pubkey->supports_operation(Botan::PublicKeyOperation::Signature));

    for(auto const& verify_provider : possible_providers(algo_name()))
        {
        std::unique_ptr<Botan::PK_Verifier> verifier;

        try
            {
            verifier = std::make_unique<Botan::PK_Verifier>(*pubkey, padding, sig_format(), verify_provider);
            }
        catch(Botan::Lookup_Error&)
            {
            //result.test_note("Skipping verifying with " + verify_provider);
            }

        if(verifier)
            {
            try
                {
                const bool verified = verifier->verify_message(message, signature);

                if(expected_valid)
                {
                result.test_eq("correct signature valid with " + verify_provider, verified, true);

                if(test_random_invalid_sigs())
                    {
                    check_invalid_signatures(result, *verifier, message, signature);
                    }
                }
                else
                {
                result.confirm("incorrect signature is rejected", verified == false);
                }
                }
            catch(std::exception& e)
                {
                result.test_failure("verification threw exception", e.what());
                }
            }
        }

    return result;
    }
    
};

class DSA_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override {
#if defined(BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS)
         return { "dsa/jce/1024" };
#else
         return { "dsa/do-not-use-in-sogis/3072" };
#endif
      }
      std::string algo_name() const override { return "DSA"; }
};

BOTAN_REGISTER_TEST("pubkey", "dsa_kat_sign", DSA_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "dsa_kat_verify", DSA_KAT_Verification_Tests);
#if !defined(BOTAN_HAS_RFC6979_GENERATOR)
// This test needs the Nonces to be settable by the invoker, otherwise it will fail out.
BOTAN_REGISTER_TEST("pubkey", "dsa_sign_sogis", SOGIS_DSA_KAT_Tests);
#endif
BOTAN_REGISTER_TEST("pubkey", "dsa_verify_sogis", SOGIS_DSA_Verification_Tests);
BOTAN_REGISTER_TEST("pubkey", "dsa_misc_verify", DSA_Verification_Tests);
BOTAN_REGISTER_TEST("pubkey", "dsa_keygen", DSA_Keygen_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
