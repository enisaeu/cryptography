About Botan-CCN SOG-IS Adaptation
========================================

This library is Botan-CCN, the Spanish National SOG-IS adaptation of the
`Botan Library <https://botan.randombit.net/>`_ (from now on refered as "upstream").

The objective of this library is to be conformant with the document 
"CCN-STIC 221 sobre mecanismos criptograficos autorizados por el CCN", which follows the recommendations of SOG-IS Crypto Evaluation
Scheme Agreed Cryptographic Mechanisms document (ACM), on its 1.3 version. In order to satisfy
some additional constraints required by the Centro Criptologico Nacional (CCN), the compliance
is not absolute.

Additionally, the Monte-Carlo tests (MCT) requested on the document "Metodologia de evaluacion de productos criptograficos del CCN" 
following the Harmonised Cryptographic Evaluation Procedures document (HEP), on its 0.16 version, have been implemented as well.

The changes of Botan-CCN with upstream are:

 * Removal of non-agreed algorithms, cryptographic components and parameters of some algortihms:
	- SHA-1: Botan-CCN doesn't allow to use this algorithm alone, but it's possible to use SHA-1 with other algorithms which use this. In order to get that, Botan-CCN has implemented the variable FOR-NON-CRYPTO-USAGE-ONLY-SHA-1 and has modified the class "SHA-1" into "FOR_NON_CRYPTO_USAGE_ONLY_SHA_1".
	- Agreed parameters in Finite Fields: Following the recomendations of CCN-STIC 221, it is not possible to use a prime of size less than 3000 bits in multiplicative finite fields. So, the variable "BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS" has been defined to avoid non-agreed groups. 
	Currently, modp groups (RFC3526) achieving last condition are allowed, but ffdhe groups (RFC7919) are not allowed. However, ffdhe groups will be allowed in following versions.
 * Inclusion of SOG-IS HEP Tests, including Monte-Carlo Tests, KATs, and other low level cryptographic primitives:
	- Added tests and implemented a specific class (of testing) to check correct execution of "key agreement schemes" (NIST SP-800 56A).
	- Included tests to check specific and edge falls of each algorithm, following the HEP and "Metodologia de evaluacion de productos criptograficos del CCN" documents.
	- Added Monte-Carlo tests (MCT) and implemented classes of all cryptographic primitives required in the HEP and "Metodologia de evaluacion de productos criptograficos del CCN" documents.
 * Implementation of a new debug mode which allows obtain additional and intermediate values of many test. It is useful, for example, to discover errors in some test and look for these test.
 * Changes on the entropy generation systems. (Mostly blacklisting)
    - Forbidden to use the "System_rng" system to get entrophy to use in the library. To achieve that, Botan-CCN has implemented and/or modified some variables like BOTAN_HAS_SYSTEM_RNG, BOTAN_DO_NOT_COMPILE_SYSTEM_RNG and SOGIS_internal_system_rng.
	- Forbidden to use the "rdseed", "hwrng", "getentropy", "system_stats" system to get entrophy to use in the library.
	- Established the minimal length of stateful RNG to 4096 bits.
 * Inclusion of other type of deterministic random bit generator, allowed by ACM:
	- Implemented the Hash-DRBG scheme, referenced in SP-800-90A and ISO18031, depending directly of the "RandomNumberGenerator" generic interfece of all RNGs.
 * Maintain algorithms which upstream deleted in previous versions:
	- CBC-MAC: An older authentication code based on a block cipher with serious security problems. It should be avoid unless required for compatibility.
 * Inclusion of functions in FFI (C Binding) and python binding:
	- ECDSA: Specific operations to create and load public and private keys over ECDSA algortihm.
	- ECKCDSA: Specific operations to create and load public and private keys over ECKCDSA algortihm.
	- ECGDSA: Specific operations to create and load public and private keys over ECGDSA algortihm.


.. note::
  Please take into consideration that some of the links of this guide may refer to the upstream
  Botan implementation (botan.randombit.net). This is not an intended effect, and it's a known
  limitation of this documentation.

.. warning::
  Some changes performed to the library may cause instability on non-tested platforms (such as
  embedded systems). Please report any failures to the CCN. Security vulnerabilities should
  be reported as well. More information is available in :doc:`security`

Getting Started
----------------------------

If you need to build the library first, start with :doc:`building`.

.. only:: html

   The :ref:`genindex` and :ref:`search` may be useful to get started.

.. only:: html and website

   You can also download this manual as a `PDF <https://botan.randombit.net/handbook/botan.pdf>`_.

Examples
----------

Some examples of usage are included in this documentation. However a better
source for example code is in the implementation of the
`command line interface <https://github.com/randombit/botan/tree/master/src/cli>`_,
which was intentionally written to act as practical examples of usage.

Books and other references
----------------------------

You should have some knowledge of cryptography *before* trying to use
the library. This is an area where it is very easy to make mistakes,
and where things are often subtle and/or counterintuitive. Obviously
the library tries to provide things at a high level precisely to
minimize the number of ways things can go wrong, but naive use will
almost certainly not result in a secure system.

Especially recommended are:

- *Cryptography Engineering*
  by Niels Ferguson, Bruce Schneier, and Tadayoshi Kohno

- `Security Engineering -- A Guide to Building Dependable Distributed Systems
  <https://www.cl.cam.ac.uk/~rja14/book.html>`_ by Ross Anderson

- `Handbook of Applied Cryptography <http://www.cacr.math.uwaterloo.ca/hac/>`_
  by Alfred J. Menezes, Paul C. Van Oorschot, and Scott A. Vanstone

If you're doing something non-trivial or unique, you might want to at
the very least ask for review/input at a place such as the
`cryptography stack exchange <https://crypto.stackexchange.com/>`_.
And (if possible) pay a professional cryptographer or security company
to review your design and code.


.. toctree::
   :maxdepth: 1
   :numbered:
