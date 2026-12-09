/*
* Hash_DRBG
* (C) 2021 dC_CiberSec (equipo desarollo Botan-CCN) <botan-ccn@dccibersec.com>
* Based on HMAC_DRBG (C) 2014,2015,2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/hash_drbg.h>
#include <algorithm>
#include <botan/bigint.h>
#include <botan/internal/divide.h>

#if defined(BOTAN_HAS_PROCESSOR_RNG)
   #include <botan/processor_rng.h>
#endif

#if defined(BOTAN_HAS_SYSTEM_RNG)
   #include <botan/system_rng.h>
#endif

namespace Botan {

   /**
    * security strength of the hash function
    * for pre-image resistance (see NIST SP 800-57 Part 1 Rev 5)
    * SHA-224, SHA-512/224, SHA3-224: 192 bits,
    * SHA-256, SHA-512/256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, KMAC256: >= 256 bits
    */
   size_t hash_drbg_security_strength(size_t hash_outlen) {
      if(hash_outlen == 28) {
         return 192;
      } else {
         return 256;
      }
   }


   /**
    * seed length for Hash_DRBG (see NIST SP 800-57 Part 1 Rev 5)
    * SHA-224, SHA-512/224, SHA-256 and SHA-512/256: 440 bits,
    * SHA-384, SHA-512: 888 bits
    */
   uint32_t hash_drbg_seedlen(size_t hash_outlen) {
      if(hash_outlen <= 32) {
         return 440;
      } else {
         return 888;
      }
   }


   void check_limits(size_t reseed_interval,
                     size_t max_number_of_bytes_per_request) {
      // SP800-90A Rev 1 permits up to 2^48 for reseed_interval, but it is not usable on 32 bit
      // platforms, so we only allow up to 2^24, which is still reasonably high
      if(reseed_interval == 0 || reseed_interval > static_cast<size_t>(1) << 24) {
         throw Invalid_Argument("Invalid value for reseed_interval");
      }
      // SP800-90A Rev 1 permits 2^19 bits for max_number_of_bytes_per_request, which is 65536 (64*1024)
      if(max_number_of_bytes_per_request == 0 || max_number_of_bytes_per_request > 64 * 1024) {
         throw Invalid_Argument("Invalid value for max_number_of_bytes_per_request");
      }
   }


Hash_DRBG::Hash_DRBG(std::unique_ptr<HashFunction> hash,
                     std::span<uint8_t> personalization_string,
                     size_t reseed_interval,
                     size_t max_number_of_bytes_per_request) :
   m_reseed_interval(reseed_interval),
   m_hash(std::move(hash)),
   m_max_number_of_bytes_per_request(max_number_of_bytes_per_request),
   m_security_strength(hash_drbg_security_strength(m_hash->output_length()))
   {
   BOTAN_ASSERT_NONNULL(m_hash);
   check_limits(reseed_interval, max_number_of_bytes_per_request);
   if (!personalization_string.empty()){
      m_personalization_string = secure_vector<uint8_t>(personalization_string.begin(), personalization_string.end());
   }}


Hash_DRBG::Hash_DRBG(const std::string& hash,
                     std::span<uint8_t> personalization_string,
                     size_t reseed_interval,
                     size_t max_number_of_bytes_per_request) :
   m_reseed_interval(reseed_interval),
   m_hash(HashFunction::create_or_throw(hash)),
   m_max_number_of_bytes_per_request(max_number_of_bytes_per_request),
   m_security_strength(hash_drbg_security_strength(m_hash->output_length()))
   {
   check_limits(reseed_interval, max_number_of_bytes_per_request);
   if (!personalization_string.empty()){
       m_personalization_string = secure_vector<uint8_t>(personalization_string.begin(), personalization_string.end());
   }
}


std::string Hash_DRBG::name() const {
   return "Hash_DRBG(" + m_hash->name() + ")";
}


/**
 * NIST SP800-90A Rev 1 section 9
 * Get_entropy_input: A function that is used to obtain entropy input. The function call is:
 * (status, entropy_input) = Get_entropy_input (min_entropy, min_ length, max_length, prediction_resistance_request),
 * which requests a string of bits (entropy_input) with at least min_entropy bits of entropy. The
 * length for the string shall be equal to or greater than min_length bits, and less than or equal
 * to max_length bits. The prediction_resistance_request parameter indicates whether or not
 * prediction resistance is to be provided during the request (i.e., whether fresh entropy is
 * required). A status code is returned from the function.
 */
secure_vector<uint8_t> Hash_DRBG::get_entropy_input (size_t bytes_of_entropy){
   std::unique_ptr<Botan::RandomNumberGenerator> rng_provider;
#if defined(BOTAN_HAS_PROCESSOR_RNG)
   // Let's use the default Processor_RNG input.
   if(Botan::Processor_RNG::available())
      rng_provider = std::make_unique<Botan::Processor_RNG>();
   else
   #if defined(BOTAN_HAS_SYSTEM_RNG)
      {
         // Processor_RNG was unavailable, lets fall back to System_RNG
         rng_provider = std::make_unique<Botan::System_RNG>();
      }
   #else
      {
         // Processor_RNG was unavailable, and no alternative is available! Abort.
         throw Invalid_Argument("Processor_RNG unavailable! Aborting.");
      }
   #endif
   // END Processor_RNG
#else
#if defined(BOTAN_HAS_SYSTEM_RNG)
   // Let's use the alternative System_RNG input.
   rng_provider = std::make_unique<Botan::System_RNG>();
   // END System_RNG
#else
   #error Either Processor_RNG or System_RNG is required as an entropy input.
#endif
#endif
   secure_vector<uint8_t> entropy_vector = rng_provider->random_vec(bytes_of_entropy);
   // TODO: What will happen if the system is unable to provide the randomness?
   return entropy_vector;
}


/**
 * NIST SP800-90A Rev 1 section 10.3.1 - Derivation Function Using a Hash Function (Hash_df)
 */
secure_vector<uint8_t> Hash_DRBG::hash_df (secure_vector<uint8_t> input_string, uint32_t no_of_bits_to_return){

   uint8_t* no_of_bits_to_return_array = (uint8_t*)&no_of_bits_to_return;
   secure_vector<uint8_t> sec_no_of_bits_to_return = secure_vector<uint8_t>();
   sec_no_of_bits_to_return.resize(4);
   sec_no_of_bits_to_return[0] = no_of_bits_to_return_array[3];
   sec_no_of_bits_to_return[1] = no_of_bits_to_return_array[2];
   sec_no_of_bits_to_return[2] = no_of_bits_to_return_array[1];
   sec_no_of_bits_to_return[3] = no_of_bits_to_return_array[0];

   // 1. temp = the Null string
   secure_vector<uint8_t> temp;

   // 2. len = ceiling ( no_of_bits_to_return / outlen )
   size_t len = (no_of_bits_to_return + (m_hash->output_length()*8) - 1) / (m_hash->output_length()*8);

   // 3. counter = 0x01
   uint8_t counter = 0x01;

   // 4. for i=1 to len do
   for(size_t i = 1; i <= len; i++) { 
      // 4.1. temp = temp || Hash (counter || no_of_bits_to_return || input_string).
      // Hash (counter)
      m_hash->update(counter);
      // Hash (counter || no_of_bits_to_return)
      m_hash->update(sec_no_of_bits_to_return);
      // Hash (counter || no_of_bits_to_return || input_string)
      m_hash->update(input_string);

      secure_vector<uint8_t> hash_out = secure_vector<uint8_t> (m_hash->output_length());
      m_hash->final(hash_out.data());
      temp.insert( temp.end(),  hash_out.begin(), hash_out.end() );

      // 4.2. counter = counter + 1
      counter = ++counter;
   }
   // 5. requested_bits = leftmost (temp, no_of_bits_to_return)
   secure_vector<uint8_t> requested_bits;
   requested_bits.insert( requested_bits.end(),  temp.begin(),  temp.begin() + no_of_bits_to_return/8 );

   // 6. return requested_bits
   return requested_bits;
}


/*
 * Hash_DRBG instantiation
 * AKA instantiate, Hash_DRBG_Instantiate_algorithm / Hash_DRBG Instantiate Process
 * See NIST SP800-90A Rev 1 section 10.1.1.2
 */
void Hash_DRBG::Hash_DRBG_instantiate(secure_vector<uint8_t> entropy_input,
                                      secure_vector<uint8_t> personalization_string,
                                      secure_vector<uint8_t> nonce) {
   if (nonce.size() == 0) {
      /* 
       * SP800-90A Rev 1 8.6.7 states that
       * "the entropy for the entropy input is equal to or greater than (3/2 security_strength) bits"
       * By going for the double, we are compliant, and we do not deal with the hassle of calculating 3/2.
       */
      nonce = get_entropy_input(m_security_strength*2);
   } else if (nonce.size()*8 < m_security_strength/2){
      throw Invalid_Argument("Hash_DRBG critical nonce error! (nonce size (" + std::to_string(nonce.size()*8) +
                             ") < security_strength(" + std::to_string(m_security_strength/2) + ")).");
   }
   // The nonce is ok, we can proceed.

   if (entropy_input.size() == 0){
      /* 
       * entropy_input will be zero, if the value is not to be fixed (usually zero is the expected value)
       * If we need to validate the algorithm, such as when performing a CAVP validation, we can set it.
       */
      // SP800-90A Rev 1 9.1 - Required information not provided by the consuming application during instantiation
      entropy_input = get_entropy_input(m_security_strength*2);
   } else if (entropy_input.size()*8 < m_security_strength / 2) {
      // TODO: Review these sizes.
      throw Invalid_Argument("Hash_DRBG critical entropy_input error! (entropy_input size (" + std::to_string(entropy_input.size()*8) +
                             ") < security_strength(" + std::to_string(m_security_strength/2) + ")).");
   }
   // The entropy_input is ok, we can proceed.
   
   // 1. seed_material = entropy_input || nonce || personalization_string
   secure_vector<uint8_t> seed_material;
   // seed_material = entropy_input
   seed_material.insert( seed_material.end(),  entropy_input.begin(), entropy_input.end() );
   // seed_material = entropy_input || nonce
   seed_material.insert( seed_material.end(),  nonce.begin(), nonce.end() );
   // seed_material = entropy_input || nonce || personalization_string
   seed_material.insert( seed_material.end(),  personalization_string.begin(), personalization_string.end() );

   // 2. seed = Hash_df(seed_material, seedlen)
   // 3. V = seed
   m_V = hash_df (seed_material, hash_drbg_seedlen(m_hash->output_length()));

   // 4. C = Hash_df ((0x00) || V), seedlen)  //Precede V with a byte of zeros
   // (0x00) || V)
   secure_vector<uint8_t> m_V_with_00 = m_V;
   m_V_with_00.insert(m_V_with_00.begin(), 1, 0x00);

   // C = Hash_df ((0x00) || V), seedlen)
   m_C = hash_df (m_V_with_00, hash_drbg_seedlen(m_hash->output_length()));

   // 5. reseed_counter = 1
   m_reseed_counter = 1;

   // return (V, C, reseed_counter)
}


/*
 * Hash_DRBG Hashgen
 * See NIST SP800-90A Rev 1 section 10.1.1.4
 */
secure_vector<uint8_t> Hash_DRBG::hashgen(size_t requested_no_of_bits)
{
   // 1. m = ceiling ( no_of_bits_to_return / outlen )
   size_t m = (requested_no_of_bits + (m_hash->output_length()*8) - 1) / (m_hash->output_length()*8);

   // 2. data = V.
   secure_vector<uint8_t> data = m_V;

   // 3. W = the Null string.
   secure_vector<uint8_t> W = secure_vector<uint8_t>(0);;

   secure_vector<uint8_t> w = secure_vector<uint8_t>(m_hash->output_length());
   // 4. For i = 1 to m
   for(size_t i = 0; i <= m; i++) {
      // 4.1 w = Hash (data).
      m_hash->update(data);
      m_hash->final(w.data());

      // 4.2 W = W || w.
      W += w;

      // 4.3 data = (data + 1) mod 2^seedlen .
      Botan::BigInt bint_data = Botan::BigInt::decode(data);
      bint_data = bint_data + 1;
      Botan::BigInt bint_pwr_2_seedlen = Botan::BigInt::power_of_2(hash_drbg_seedlen(m_hash->output_length()));
      Botan::BigInt bint_modulo_data = ct_modulo(bint_data, bint_pwr_2_seedlen);

      data = Botan::BigInt::encode_locked(bint_modulo_data);

      // data vector length must be hash_drbg_seedlen, so that the output beginning is not pruned!!
      while (data.size() < (hash_drbg_seedlen(m_hash->output_length())/8)){
         data.insert(data.begin(), 1, 0x00);
      }

      // TODO: Review if this clear is necessary
      m_hash->clear();
   }

   // 5. returned_bits = leftmost (W, requested_no_of_bits).
   secure_vector<uint8_t> returned_bits = secure_vector<uint8_t>(0);
   returned_bits.insert( returned_bits.end(),  W.begin(),  W.begin() + requested_no_of_bits/8 );

   // 6. Return (returned_bits).
   return returned_bits;
}


/*
 * Hash_DRBG generation
 * AKA: generate, Hash_DRBG_Generate_algorithm / Hash_DRBG_Generate Process
 * See NIST SP800-90A Rev 1 section 10.1.1.4
 */
void Hash_DRBG::Hash_DRBG_generate(std::span<uint8_t> output, size_t requested_number_of_bits,
                                   std::span<const uint8_t> additional_input,
                                   const bool prediction_resistance,
                                   std::span<const uint8_t> EntropyInputPR)
{

   Botan::BigInt bint_pwr_2_seedlen = Botan::BigInt::power_of_2(hash_drbg_seedlen(m_hash->output_length()));
   secure_vector<word> ws;

   secure_vector<uint8_t> w = secure_vector<uint8_t> (m_hash->output_length());
   secure_vector<uint8_t> H = secure_vector<uint8_t> (m_hash->output_length());
   
   Botan::BigInt bint_V; 
   Botan::BigInt bint_w;
   Botan::BigInt bint_C;
   Botan::BigInt bint_H;

   if ( requested_number_of_bits > m_max_number_of_bytes_per_request*8 ){
      throw Invalid_Argument("Hash_DRBG_generate error! Too many bits requested");
   }

   // SP800-90A Rev 1 permits up to 2^35 for max_personalization_string_length, but it is not usable on 32 bit
   // platforms, so we only allow up to 2^24, which is still reasonably high
   if ( additional_input.size() > static_cast<size_t>(1) << 24) {
      throw Invalid_Argument("additional_input is too large ( > 2^24)");
   }

   // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
   // B.1.3 -> 6.
   if ( m_reseed_counter > m_reseed_interval || prediction_resistance ){
      if (!EntropyInputPR.empty()){
         Hash_DRBG_reseed(additional_input, EntropyInputPR);
      } else {
         Hash_DRBG_reseed(additional_input);
      }
   }

   // 2. If (additional_input != Null), then do
   if ( !additional_input.empty() && !prediction_resistance ){
      // 2.1 w = Hash (0x02 || V || additional_input).
      m_hash->update(0x02);
      m_hash->update(m_V);
      m_hash->update(additional_input);
      m_hash->final(w.data());
      m_hash->clear();

      // 2.2 V = (V + w) mod 2^seedlen .
      bint_V = Botan::BigInt::decode(m_V);
      bint_w = Botan::BigInt::decode(w);
      bint_w = bint_V + bint_w;
      bint_V = ct_modulo(bint_w, bint_pwr_2_seedlen);
      // m_V vector length must be hash_drbg_seedlen, so that the output beginning is not pruned!!
      m_V = Botan::BigInt::encode_locked(bint_V);
      while (m_V.size() < (hash_drbg_seedlen(m_hash->output_length())/8)){
         m_V.insert(m_V.begin(), 1, 0x00);
      }
   }

   // 3. (returned_bits) = Hashgen (requested_number_of_bits, V).
   secure_vector<uint8_t> returned_bits = hashgen(requested_number_of_bits);

   // 4. H = Hash (0x03 || V).
   m_hash->update(0x03);
   m_hash->update(m_V);
   m_hash->final(H.data());
   m_hash->clear();

   bint_H = Botan::BigInt::decode(H);
   bint_V = Botan::BigInt::decode(m_V); 
   bint_C = Botan::BigInt::decode(m_C);

   // 5. V = (V + H + C + reseed_counter) mod 2^seedlen.
   Botan::BigInt bint_reseed_counter = m_reseed_counter;
   bint_V = bint_V + bint_H + bint_C + bint_reseed_counter;
   Botan::BigInt bint_modulo_data = ct_modulo(bint_V, bint_pwr_2_seedlen);
   m_V = Botan::BigInt::encode_locked(bint_modulo_data);
   // m_V vector length must be hash_drbg_seedlen, so that the output beginning is not pruned!!
   while (m_V.size() < (hash_drbg_seedlen(m_hash->output_length())/8)){
      m_V.insert(m_V.begin(), 1, 0x00);
   }

   // 6. reseed_counter = reseed_counter + 1.
   m_reseed_counter =  m_reseed_counter + 1;

   // 7. Return (SUCCESS, returned_bits, V, C, reseed_counter).
   copy_mem(output.data(), returned_bits.data(), requested_number_of_bits / 8);
}

void Hash_DRBG::fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input)
{
    Hash_DRBG_generate(output, output.size()*8); //Solicita el tamano en bits
}


/*
 * Calculate new V, C (with the optional additional input), and increase reseed counter.
 * AKA: reseed, Hash_DRBG_Reseed_algorithm / Hash_DRBG Reseed Process
 * See NIST SP800-90A Rev 1 section 10.1.1.3
 */
void Hash_DRBG::Hash_DRBG_reseed(std::span<const uint8_t> additional_input,
                                 std::span<const uint8_t> entropy_input) {

   secure_vector<uint8_t> sec_additional_input = secure_vector<uint8_t>();
   secure_vector<uint8_t> sec_entropy_input = secure_vector<uint8_t>();

   // SP800-90A Rev 1 permits up to 2^35 for max_personalization_string_length, but it is not usable on 32 bit
   // platforms, so we only allow up to 2^24, which is still reasonably high
   if (additional_input.size() > static_cast<size_t>(1) << 24) {
      throw Invalid_Argument("additional_input is too large ( > 2^24)");
   } else if (!additional_input.empty()){
      sec_additional_input =  secure_vector<uint8_t>(additional_input.begin(), additional_input.end());
   }

   // If an specific entropy_input has been defined (as we are testing),
   // set that value, instead of feeding out of the true RNG.
   if (entropy_input.size() > static_cast<size_t>(1) << 24) {
      throw Invalid_Argument("entropy_input is too large ( > 2^24)");
   } else if (!entropy_input.empty()){
      sec_entropy_input = secure_vector<uint8_t>(entropy_input.begin(), entropy_input.end());
   } else {
      sec_entropy_input = get_entropy_input((m_security_strength/8)*3);
   }

   // 1. seed_material = 0x01 || V || entropy_input || additional_input.
   secure_vector<uint8_t> seed_material = secure_vector<uint8_t>();
   //seed_material = 0x01
   seed_material.resize(1);
   seed_material[0] = 0x01;
   //seed_material = 0x01 || V
   seed_material+=m_V; // TODO: If this sintaxis works, migrate everything to this.
   //seed_material = 0x01 || V || entropy_input
   seed_material+=sec_entropy_input;
   //seed_material = 0x01 || V || entropy_input || additional_input
   seed_material+=sec_additional_input;

   // 2. seed = Hash_df (seed_material, seedlen).
   // 3. V = seed.
   m_V = hash_df (seed_material, hash_drbg_seedlen(m_hash->output_length()));

   // 4. C = Hash_df ((0x00) || V), seedlen)  //Precede V with a byte of zeros
   // (0x00) || V)
   secure_vector<uint8_t> m_V_with_00 = m_V;
   m_V_with_00.insert(m_V_with_00.begin(), 1, 0x00);

   // C = Hash_df ((0x00) || V), seedlen)
   m_C = hash_df (m_V_with_00, hash_drbg_seedlen(m_hash->output_length()));

   // 5. reseed_counter = 1
   m_reseed_counter = 1;
   // 6. Return (V, C, and reseed_counter).
}


size_t Hash_DRBG::security_level() const
{
   return m_security_strength;
}


// Botan::RandomNumberGenerator compatibility layer
/*void Hash_DRBG::randomize(uint8_t output[], size_t length) {
   Hash_DRBG_generate(output, length);
}*/

}
