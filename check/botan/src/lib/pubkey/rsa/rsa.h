/*
* RSA
* (C) 1999-2008,2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_RSA_H_
#define BOTAN_RSA_H_

#include <botan/bigint.h>
#include <botan/pk_keys.h>
#include <memory>
#include <string>
#include <vector>
#include <botan/secmem.h>
#include <botan/internal/blinding.h>
#include <botan/internal/monty.h>
#include <botan/internal/pk_ops_impl.h>

namespace Botan {

/**
* RSA Public Data
*/
class BOTAN_PUBLIC_API(2,0) RSA_Public_Data final
   {
   public:
      RSA_Public_Data(BigInt n, BigInt e);
      BigInt public_op(const BigInt& m) const;

      size_t public_modulus_bits() const;
      size_t public_modulus_bytes() const;
      const BigInt& get_n() const;
      const BigInt& get_e() const;
   private:
      BigInt m_n;
      BigInt m_e;
      std::shared_ptr<const Botan::Montgomery_Params> m_monty_n;
      size_t m_public_modulus_bits;
      size_t m_public_modulus_bytes;
      
   };


class RSA_Private_Data final
   {
   public:
      RSA_Private_Data(BigInt&& d, BigInt&& p, BigInt&& q,
                       BigInt&& d1, BigInt&& d2, BigInt&& c);

      const BigInt& get_d() const;
      const BigInt& get_p() const;
      const BigInt& get_q() const;
      const BigInt& get_d1() const;
      const BigInt& get_d2() const;
      const BigInt& get_c() const;

      const Modular_Reducer& mod_p() const;
      const Modular_Reducer& mod_q() const;

      const std::shared_ptr<const Montgomery_Params>& monty_p() const;
      const std::shared_ptr<const Montgomery_Params>& monty_q() const;

      size_t p_bits() const { return m_p_bits; }
      size_t q_bits() const { return m_q_bits; }

   private:
       BigInt m_d;
       BigInt m_p;
       BigInt m_q;
       BigInt m_d1;
       BigInt m_d2;
       BigInt m_c;

       Modular_Reducer m_mod_p;
       Modular_Reducer m_mod_q;
       std::shared_ptr<const Montgomery_Params> m_monty_p;
       std::shared_ptr<const Montgomery_Params> m_monty_q;
       size_t m_p_bits;
       size_t m_q_bits;
   };


/**
* RSA Public Key
*/
class BOTAN_PUBLIC_API(2, 0) RSA_PublicKey : public virtual Public_Key {
   public:
      /**
      * Load a public key.
      * @param alg_id the X.509 algorithm identifier
      * @param key_bits DER encoded public key bits
      */
      RSA_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
      * Create a public key.
      * @arg n the modulus
      * @arg e the exponent
      */
      RSA_PublicKey(const BigInt& n, const BigInt& e);

      std::string algo_name() const override { return "RSA"; }

      bool check_key(RandomNumberGenerator& rng, bool) const override;

      AlgorithmIdentifier algorithm_identifier() const override;

      std::vector<uint8_t> public_key_bits() const override;

      /**
      * @return public modulus
      */
      const BigInt& get_n() const;

      /**
      * @return public exponent
      */
      const BigInt& get_e() const;

      size_t key_length() const override;
      size_t estimated_strength() const override;

      const BigInt& get_int_field(std::string_view field) const override;

      bool supports_operation(PublicKeyOperation op) const override;

      // internal functions:
      std::shared_ptr<const RSA_Public_Data> public_data() const;

      std::unique_ptr<PK_Ops::Encryption> create_encryption_op(RandomNumberGenerator& rng,
                                                               std::string_view params,
                                                               std::string_view provider) const override;

      std::unique_ptr<PK_Ops::KEM_Encryption> create_kem_encryption_op(std::string_view params,
                                                                       std::string_view provider) const override;

      std::unique_ptr<PK_Ops::Verification> create_verification_op(std::string_view params,
                                                                   std::string_view provider) const override;

      std::unique_ptr<PK_Ops::Verification> create_x509_verification_op(const AlgorithmIdentifier& alg_id,
                                                                        std::string_view provider) const override;

   protected:
      RSA_PublicKey() = default;

      void init(BigInt&& n, BigInt&& e);

      std::shared_ptr<const RSA_Public_Data> m_public;
};

/**
* RSA Private Key
*/

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

class BOTAN_PUBLIC_API(2, 0) RSA_PrivateKey final : public Private_Key,
                                                    public RSA_PublicKey {
   public:
      /**
      * Load a private key.
      * @param alg_id the X.509 algorithm identifier
      * @param key_bits PKCS#1 RSAPrivateKey bits
      */
      RSA_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
      * Construct a private key from the specified parameters.
      * @param p the first prime
      * @param q the second prime
      * @param e the exponent
      * @param d if specified, this has to be d with
      * exp * d = 1 mod (p - 1, q - 1). Leave it as 0 if you wish to
      * the constructor to calculate it.
      * @param n if specified, this must be n = p * q. Leave it as 0
      * if you wish to the constructor to calculate it.
      */
      RSA_PrivateKey(const BigInt& p,
                     const BigInt& q,
                     const BigInt& e,
                     const BigInt& d = BigInt::zero(),
                     const BigInt& n = BigInt::zero());

      /**
      * Create a new private key with the specified bit length
      * @param rng the random number generator to use
      * @param bits the desired bit length of the private key
      * @param exp the public exponent to be used
      */
      RSA_PrivateKey(RandomNumberGenerator& rng, size_t bits, size_t exp = 65537);

      std::unique_ptr<Public_Key> public_key() const override;

      bool check_key(RandomNumberGenerator& rng, bool) const override;

      const BigInt& get_int_field(std::string_view field) const override;

      /**
      * Get the first prime p.
      * @return prime p
      */
      const BigInt& get_p() const;

      /**
      * Get the second prime q.
      * @return prime q
      */
      const BigInt& get_q() const;

      /**
      * Get d with exp * d = 1 mod (p - 1, q - 1).
      * @return d
      */
      const BigInt& get_d() const;

      const BigInt& get_c() const;
      const BigInt& get_d1() const;
      const BigInt& get_d2() const;

      secure_vector<uint8_t> private_key_bits() const override;

      // internal functions:
      std::shared_ptr<const RSA_Private_Data> private_data() const;

      std::unique_ptr<PK_Ops::Decryption> create_decryption_op(RandomNumberGenerator& rng,
                                                               std::string_view params,
                                                               std::string_view provider) const override;

      std::unique_ptr<PK_Ops::KEM_Decryption> create_kem_decryption_op(RandomNumberGenerator& rng,
                                                                       std::string_view params,
                                                                       std::string_view provider) const override;

      std::unique_ptr<PK_Ops::Signature> create_signature_op(RandomNumberGenerator& rng,
                                                             std::string_view params,
                                                             std::string_view provider) const override;

   private:
      void init(BigInt&& d, BigInt&& p, BigInt&& q, BigInt&& d1, BigInt&& d2, BigInt&& c);

      std::shared_ptr<const RSA_Private_Data> m_private;
};

BOTAN_DIAGNOSTIC_POP

class BOTAN_PUBLIC_API(2, 0) RSA_Private_Operation
    {
    public:
        size_t public_modulus_bits() const;
        size_t public_modulus_bytes() const;

        explicit RSA_Private_Operation(const RSA_PrivateKey & rsa, RandomNumberGenerator & rng) :
            m_public(rsa.public_data()),
            m_private(rsa.private_data()),
            m_blinder(m_public->get_n(), rng,
                [this](const BigInt& k) { return m_public->public_op(k); },
                [this](const BigInt& k) { return inverse_mod(k, m_public->get_n()); }),
            m_blinding_bits(64),
            m_max_d1_bits(m_private->p_bits() + m_blinding_bits),
            m_max_d2_bits(m_private->q_bits() + m_blinding_bits)
        {
        }

        void raw_op(std::span<uint8_t> out, std::span<const uint8_t> input);
        secure_vector<uint8_t> raw_op(const uint8_t input[], size_t input_len);

        BigInt rsa_private_op(const BigInt & m) const;

    private:
        std::shared_ptr<const RSA_Public_Data> m_public;
        std::shared_ptr<const RSA_Private_Data> m_private;

        // XXX could the blinder starting pair be shared?
        Blinder m_blinder;
        const size_t m_blinding_bits;
        const size_t m_max_d1_bits;
        const size_t m_max_d2_bits;
    };

}

#endif
