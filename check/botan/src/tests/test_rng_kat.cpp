/*
* (C) 2014,2015,2017 Jack Lloyd
* (C) 2016 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_HMAC_DRBG)
   #include <botan/hmac_drbg.h>
#endif

#if defined(BOTAN_HAS_CHACHA_RNG)
   #include <botan/chacha_rng.h>
#endif

#if defined(BOTAN_HAS_HASH_DRBG)
   #include <botan/hash_drbg.h>
   #include <botan/secmem.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_HMAC_DRBG)

class HMAC_DRBG_Tests final : public Text_Based_Test {
   public:
      HMAC_DRBG_Tests() :
            Text_Based_Test(
               "rng/hmac_drbg.vec", "EntropyInput,EntropyInputReseed,Out", "AdditionalInput1,AdditionalInput2") {}

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> seed_input = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> reseed_input = vars.get_req_bin("EntropyInputReseed");
         const std::vector<uint8_t> expected = vars.get_req_bin("Out");

         const std::vector<uint8_t> ad1 = vars.get_opt_bin("AdditionalInput1");
         const std::vector<uint8_t> ad2 = vars.get_opt_bin("AdditionalInput2");

         Test::Result result("HMAC_DRBG(" + algo + ")");

         auto mac = Botan::MessageAuthenticationCode::create("HMAC(" + algo + ")");

         if(!mac) {
            result.note_missing("HMAC(" + algo + ")");
            return result;
         }

         auto rng = std::make_unique<Botan::HMAC_DRBG>(std::move(mac));
         rng->initialize_with(seed_input.data(), seed_input.size());

         // now reseed
         rng->add_entropy(reseed_input.data(), reseed_input.size());

         std::vector<uint8_t> out(expected.size());
         // first block is discarded
         rng->randomize_with_input(out.data(), out.size(), ad1.data(), ad1.size());
         rng->randomize_with_input(out.data(), out.size(), ad2.data(), ad2.size());

         result.test_eq("rng", out, expected);
         return result;
      }
};

BOTAN_REGISTER_SMOKE_TEST("rng", "hmac_drbg", HMAC_DRBG_Tests);

std::vector<uint8_t> vector_concat(const std::vector<uint8_t>& arr1, const std::vector<uint8_t>& arr2) {
    const size_t out_size = arr1.size() + arr2.size();
    std::vector<uint8_t> out;
    out.reserve(out_size);
    std::copy(std::begin(arr1), std::end(arr1), std::back_inserter(out));
    std::copy(std::begin(arr2), std::end(arr2), std::back_inserter(out));
    return out;
}

class HMAC_DRBG_SOGIS_Tests final : public Text_Based_Test
{
   public:
      HMAC_DRBG_SOGIS_Tests()
         : Text_Based_Test("rng_sogis",
                           "Mode,EntropyInput,Nonce,ReturnedBits",
                           "PersonalizationString,AdditionalInput_1,AdditionalInput_2,"
                           "EntropyInputReseed,AdditionalInputReseed,"
                           "EntropyInputPR_1,EntropyInputPR_2") {}

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
      {
         // read vector data
         const std::string mode = vars.get_req_str("Mode");
         const std::vector<uint8_t> entropy_in = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> nonce = vars.get_req_bin("Nonce");
         const std::vector<uint8_t> expected = vars.get_req_bin("ReturnedBits");

         const std::vector<uint8_t> pers_str = vars.get_opt_bin("PersonalizationString");
         const std::vector<uint8_t> add_in_1 = vars.get_opt_bin("AdditionalInput_1");
         const std::vector<uint8_t> add_in_2 = vars.get_opt_bin("AdditionalInput_2");

         const std::vector<uint8_t> entropy_in_reseed = vars.get_opt_bin("EntropyInputReseed");
         const std::vector<uint8_t> add_in_reseed = vars.get_opt_bin("AdditionalInputReseed");

         const std::vector<uint8_t> entropy_in_pr_1 = vars.get_opt_bin("EntropyInputPR_1");
         const std::vector<uint8_t> entropy_in_pr_2 = vars.get_opt_bin("EntropyInputPR_2");

         // setup
         Test::Result result("HMAC_DRBG_SOGIS(" + algo + ") " + mode);

         auto mac = Botan::MessageAuthenticationCode::create("HMAC(" + algo + ")");

         if (!mac)
         {
            result.note_missing("HMAC(" + algo + ")");
            return result;
         }
         
         // we manually concatenate the init data since BOTAN does not support nonce or personalization string
         const std::vector<uint8_t> init_data_ = vector_concat(entropy_in, nonce);
         std::vector<uint8_t> init_data = vector_concat(init_data_ , pers_str);

         // initialize DRBG
         auto rng = std::make_unique<Botan::HMAC_DRBG>(std::move(mac));
         rng->initialize_with(init_data.data(), init_data.size());

         // perform operations depending on the mode
         std::vector<uint8_t> out(expected.size());
         if (mode == "no_reseed") {
            // generate two blocks
            rng->randomize_with_input(out.data(), out.size(), add_in_1.data(), add_in_1.size());
            rng->randomize_with_input(out.data(), out.size(), add_in_2.data(), add_in_2.size());
         } else if (mode == "pr_true") {
            // concatenate entropy in and additional in for reseeds
            std::vector<uint8_t> reseed_data_1 = vector_concat(entropy_in_pr_1, add_in_1);
            std::vector<uint8_t> reseed_data_2 = vector_concat(entropy_in_pr_2, add_in_2);
            // reseed and generate first block
            rng->add_entropy(reseed_data_1.data(), reseed_data_1.size());
            rng->randomize_with_input(out.data(), out.size(), {}, 0);
            // reseed and generate second block
            rng->add_entropy(reseed_data_2.data(), reseed_data_2.size());
            rng->randomize_with_input(out.data(), out.size(), {}, 0);
         } else if (mode == "pr_false") {
            // concatenate entropy in and additional in for reseed
            std::vector<uint8_t> reseed_data = vector_concat(entropy_in_reseed, add_in_reseed);
            // reseed and generate two blocks
            rng->add_entropy(reseed_data.data(), reseed_data.size());
            rng->randomize_with_input(out.data(), out.size(), add_in_1.data(), add_in_1.size());
            rng->randomize_with_input(out.data(), out.size(), add_in_2.data(), add_in_2.size());
         } else {
            result.test_note("Unrecognized mode: " + mode);
            return result;
         }

         result.test_eq("rng", out, expected);

         return result;
      }
      bool clear_between_callbacks() const override
      {
         return false;
      }
};

BOTAN_REGISTER_TEST("rng", "hmac_drbg_sogis", HMAC_DRBG_SOGIS_Tests);

#endif

#if defined(BOTAN_HAS_CHACHA_RNG)

class ChaCha_RNG_Tests final : public Text_Based_Test {
   public:
      ChaCha_RNG_Tests() :
            Text_Based_Test(
               "rng/chacha_rng.vec", "EntropyInput,EntropyInputReseed,Out", "AdditionalInput1,AdditionalInput2") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::vector<uint8_t> seed_input = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> reseed_input = vars.get_req_bin("EntropyInputReseed");
         const std::vector<uint8_t> expected = vars.get_req_bin("Out");

         const std::vector<uint8_t> ad1 = vars.get_opt_bin("AdditionalInput1");
         const std::vector<uint8_t> ad2 = vars.get_opt_bin("AdditionalInput2");

         Test::Result result("ChaCha_RNG");

         Botan::ChaCha_RNG rng;
         rng.initialize_with(seed_input.data(), seed_input.size());

         // now reseed
         rng.add_entropy(reseed_input.data(), reseed_input.size());

         std::vector<uint8_t> out(expected.size());
         // first block is discarded
         rng.randomize_with_input(out.data(), out.size(), ad1.data(), ad1.size());
         rng.randomize_with_input(out.data(), out.size(), ad2.data(), ad2.size());

         result.test_eq("rng", out, expected);
         return result;
      }
};

BOTAN_REGISTER_TEST("rng", "chacha_rng", ChaCha_RNG_Tests);

#endif

}  // namespace

#if defined(BOTAN_HAS_HASH_DRBG)

class Hash_DRBG_Tests final : public Text_Based_Test
   {
   public:
      Hash_DRBG_Tests()
         : Text_Based_Test("rng/hash_drbg.vec",
                           "COUNT,EntropyInput,Nonce,PersonalizationString,AdditionalInput,EntropyInputPR,AdditionalInput_2,EntropyInputPR_2,ReturnedBits",
                           "") {}

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const uint8_t COUNT                                  = vars.get_req_u8("COUNT");
         const std::vector<uint8_t> t_EntropyInput            = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> t_Nonce                   = vars.get_req_bin("Nonce");
         const std::vector<uint8_t> t_PersonalizationString   = vars.get_req_bin("PersonalizationString");
         const std::vector<uint8_t> t_AdditionalInput         = vars.get_req_bin("AdditionalInput");
         const std::vector<uint8_t> t_EntropyInputPR          = vars.get_req_bin("EntropyInputPR");
         const std::vector<uint8_t> t_AdditionalInput_2       = vars.get_req_bin("AdditionalInput_2");
         const std::vector<uint8_t> t_EntropyInputPR_2        = vars.get_req_bin("EntropyInputPR_2");
         const std::vector<uint8_t> t_ReturnedBits            = vars.get_req_bin("ReturnedBits");

         Test::Result result("Hash_DRBG(" + algo + ")");

         auto rng = std::make_unique<Botan::Hash_DRBG>(algo);
         Botan::secure_vector<uint8_t> entropy_input           = Botan::secure_vector<uint8_t>(t_EntropyInput.begin(), t_EntropyInput.end());
         Botan::secure_vector<uint8_t> personalization_string  = Botan::secure_vector<uint8_t>(t_PersonalizationString.begin(), t_PersonalizationString.end());
         Botan::secure_vector<uint8_t> nonce                   = Botan::secure_vector<uint8_t>(t_Nonce.begin(), t_Nonce.end());

         Botan::secure_vector<uint8_t> entropy_input_1         = Botan::secure_vector<uint8_t>(t_EntropyInputPR.begin(), t_EntropyInputPR.end());
         Botan::secure_vector<uint8_t> additional_input_1      = Botan::secure_vector<uint8_t>(t_AdditionalInput.begin(), t_AdditionalInput.end());

         Botan::secure_vector<uint8_t> entropy_input_2         = Botan::secure_vector<uint8_t>(t_EntropyInputPR_2.begin(), t_EntropyInputPR_2.end());
         Botan::secure_vector<uint8_t> additional_input_2      = Botan::secure_vector<uint8_t>(t_AdditionalInput_2.begin(), t_AdditionalInput_2.end());

         if (t_PersonalizationString.size() == 1 ){
            Botan::secure_vector<uint8_t> personalization_string_empty = Botan::secure_vector<uint8_t>();
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string_empty, nonce);
         } else {
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string, nonce);
         }

         std::vector<uint8_t> output(t_ReturnedBits.size()*8);
         size_t requested_number_of_bits = t_ReturnedBits.size()*8;

         if (t_AdditionalInput.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    true,
                                    t_EntropyInputPR);
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput,
                                    true,
                                    t_EntropyInputPR);
         }

         if (t_AdditionalInput_2.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    true,
                                    t_EntropyInputPR_2);
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput_2,
                                    true,
                                    t_EntropyInputPR_2);
         }

         std::vector<uint8_t> out = std::vector<uint8_t>(&output[0], &output[t_ReturnedBits.size()]);

         result.test_eq("rng", out, t_ReturnedBits);
         return result;
         }

   };

BOTAN_REGISTER_TEST("rng", "hash_drbg", Hash_DRBG_Tests);



class Hash_DRBG_No_PR_Tests final : public Text_Based_Test
   {
   public:
      Hash_DRBG_No_PR_Tests()
         : Text_Based_Test("rng/hash_drbg_no_pr.vec",
                           "COUNT,EntropyInput,Nonce,PersonalizationString,EntropyInputReseed,AdditionalInputReseed,AdditionalInput,AdditionalInput_2,ReturnedBits",
                           "") {}

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const uint8_t COUNT                                  = vars.get_req_u8("COUNT");
         const std::vector<uint8_t> t_EntropyInput            = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> t_Nonce                   = vars.get_req_bin("Nonce");
         const std::vector<uint8_t> t_PersonalizationString   = vars.get_req_bin("PersonalizationString");
         const std::vector<uint8_t> t_EntropyInputReseed      = vars.get_req_bin("EntropyInputReseed");
         const std::vector<uint8_t> t_AdditionalInputReseed   = vars.get_req_bin("AdditionalInputReseed");
         const std::vector<uint8_t> t_AdditionalInput         = vars.get_req_bin("AdditionalInput");
         const std::vector<uint8_t> t_AdditionalInput_2       = vars.get_req_bin("AdditionalInput_2");
         const std::vector<uint8_t> t_ReturnedBits            = vars.get_req_bin("ReturnedBits");

         Test::Result result("Hash_DRBG(" + algo + ")");

         auto rng = std::make_unique<Botan::Hash_DRBG>(algo);
         Botan::secure_vector<uint8_t> entropy_input           = Botan::secure_vector<uint8_t>(t_EntropyInput.begin(), t_EntropyInput.end());
         Botan::secure_vector<uint8_t> personalization_string  = Botan::secure_vector<uint8_t>(t_PersonalizationString.begin(), t_PersonalizationString.end());
         Botan::secure_vector<uint8_t> nonce                   = Botan::secure_vector<uint8_t>(t_Nonce.begin(), t_Nonce.end());

         if (t_PersonalizationString.size() == 1 ){
            Botan::secure_vector<uint8_t> personalization_string_empty = Botan::secure_vector<uint8_t>();
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string_empty, nonce);
         } else {
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string, nonce);
         }

         if (t_AdditionalInputReseed.size() == 1 ){
            rng->Hash_DRBG_reseed({},
                                  t_EntropyInputReseed);
         } else {
            rng->Hash_DRBG_reseed(t_AdditionalInputReseed,
                                  t_EntropyInputReseed);
         }    

         std::vector<uint8_t> output(t_ReturnedBits.size()*8);
         size_t requested_number_of_bits = t_ReturnedBits.size()*8;

/*
void Hash_DRBG::Hash_DRBG_generate(uint8_t output[], size_t requested_number_of_bits,
                                   const uint8_t additional_input[], const size_t additional_input_len,
                                   const bool prediction_resistance,
                                   const uint8_t EntropyInputPR[], const size_t EntropyInputPR_len)*/

         if (t_AdditionalInput.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    false,
                                    {});
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput,
                                    false,
                                    {});
         }

         if (t_AdditionalInput_2.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    false,
                                    {});
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput_2,
                                    false,
                                    {});
         }

         std::vector<uint8_t> out = std::vector<uint8_t>(&output[0], &output[t_ReturnedBits.size()]);

         result.test_eq("rng", out, t_ReturnedBits);
         return result;
         }

   };

BOTAN_REGISTER_TEST("rng", "hash_drbg_no_pr", Hash_DRBG_No_PR_Tests);



class Hash_DRBG_No_PR_No_Reseed_Tests final : public Text_Based_Test
   {
   public:
      Hash_DRBG_No_PR_No_Reseed_Tests()
         : Text_Based_Test("rng/hash_drbg_no_pr_no_reseed.vec",
                           "COUNT,EntropyInput,Nonce,PersonalizationString,AdditionalInput,AdditionalInput_2,ReturnedBits",
                           "") {}

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const uint8_t COUNT                                  = vars.get_req_u8("COUNT");
         const std::vector<uint8_t> t_EntropyInput            = vars.get_req_bin("EntropyInput");
         const std::vector<uint8_t> t_Nonce                   = vars.get_req_bin("Nonce");
         const std::vector<uint8_t> t_PersonalizationString   = vars.get_req_bin("PersonalizationString");
         const std::vector<uint8_t> t_AdditionalInput         = vars.get_req_bin("AdditionalInput");
         const std::vector<uint8_t> t_AdditionalInput_2       = vars.get_req_bin("AdditionalInput_2");
         const std::vector<uint8_t> t_ReturnedBits            = vars.get_req_bin("ReturnedBits");

         Test::Result result("Hash_DRBG(" + algo + ")");

         auto rng = std::make_unique<Botan::Hash_DRBG>(algo);
         Botan::secure_vector<uint8_t> entropy_input           = Botan::secure_vector<uint8_t>(t_EntropyInput.begin(), t_EntropyInput.end());
         Botan::secure_vector<uint8_t> personalization_string  = Botan::secure_vector<uint8_t>(t_PersonalizationString.begin(), t_PersonalizationString.end());
         Botan::secure_vector<uint8_t> nonce                   = Botan::secure_vector<uint8_t>(t_Nonce.begin(), t_Nonce.end());

         if (t_PersonalizationString.size() == 1 ){
            Botan::secure_vector<uint8_t> personalization_string_empty = Botan::secure_vector<uint8_t>();
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string_empty, nonce);
         } else {
            rng->Hash_DRBG_instantiate(entropy_input, personalization_string, nonce);
         }

         std::vector<uint8_t> output(t_ReturnedBits.size()*8);
         size_t requested_number_of_bits = t_ReturnedBits.size()*8;

/*
void Hash_DRBG::Hash_DRBG_generate(uint8_t output[], size_t requested_number_of_bits,
                                   const uint8_t additional_input[], const size_t additional_input_len,
                                   const bool prediction_resistance,
                                   const uint8_t EntropyInputPR[], const size_t EntropyInputPR_len)*/

         if (t_AdditionalInput.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    false,
                                    {});
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput,
                                    false,
                                    {});
         }

         if (t_AdditionalInput_2.size() == 1 ){
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    {},
                                    false,
                                    {});
         } else {
            rng->Hash_DRBG_generate(output, requested_number_of_bits, 
                                    t_AdditionalInput_2,
                                    false,
                                    {});
         }

         std::vector<uint8_t> out = std::vector<uint8_t>(&output[0], &output[t_ReturnedBits.size()]);

         result.test_eq("rng", out, t_ReturnedBits);
         return result;
         }

   };

BOTAN_REGISTER_TEST("rng", "hash_drbg_no_pr_no_reseed", Hash_DRBG_No_PR_No_Reseed_Tests);


#endif

}  // namespace Botan_Tests
