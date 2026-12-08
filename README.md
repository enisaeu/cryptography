# ENISA Crypto Test Vectors

[ACM] Agreed Cryptographic Mechanisms, v2.0, April 2025 **to be updated**

[HEP] Harmonised cryptographic Evaluation Procedures, draft v0.16, December 2020

[Deprecated] **TODO**

## Goal of the tests
The objective of these tests is to provide a common and reusable test suite for verifying the conformity of cryptographic implementations against cryptographic mechanisms defined in [ACM]. The tests are intended to support both evaluators during cryptographic evaluations and developers during the preparation and validation of their implementations.

The current test suite primarily focuses on conformity testing for cryptographic mechanisms included in [ACM]. Since not all ACM mechanisms are currently covered, one of the objectives of the ECCG Cryptographic sub-group, supported by ENISA, is to progressively extend the test suite to achieve full coverage of the ACM catalogue.

The tests can be used as part of a cryptographic evaluation process to verify the correct implementation of supported cryptographic mechanisms [HEP]. However, they are not intended to replace a complete cryptographic assessment, performed in the context of an EUCC evaluation or other assessments (such as under the CRA), which may also require additional activities such as source code analysis (when source code is available) and robustness analysis.

## Nature of tests
The tests primarily consist of conformity tests implemented in the form of Known Answer Tests (KATs). They are intended to verify that a cryptographic implementation conforms to the expected behaviour of the corresponding cryptographic mechanism by comparing the implementation output against predefined reference values.  
In addition to basic functional verification, the test suite may include additional checks depending on the characteristics of the cryptographic mechanism being tested. These may cover, for example: a) validation of input and output lengths for mechanisms supporting variable-length parameters, b) verification of chaining mechanisms, c) verification of padding mechanisms. 

The group also defines some “corner case” tests targeting scenarios that are unlikely to occur during normal operation (for example for schemes that need to verify padding correctness).

## Verification of tests
Before publication, all tests are executed against two reference cryptographic libraries. Only tests that produce the expected results on both reference implementations are published.

We used version 3.23.0 of PyCryptoDome and version 3.2.0 of Botan.

## Overall structure

The current directory structure of the repository is as follows:

```
.
├── KATs
│   ├── Deprecated    
│   ├── ae
│   ├── asymmetric-encryption
│   ├── disk-encryption
│   ├── drbg
│   ├── kdf
│   ├── kem
│   ├── mac
│   ├── sha
│   ├── symmetric-encryption
└── check
    ├── botan
    └── pycryptodome
```

with:

* `/KATs` contains the Known-Answer Test files, sorted in several subdirectories for the various primitives,
* `/check` contains the verification scripts for two libraries: botan and pycryptodome,
* `/KATs/Deprecated` contains tests covering deprecated mechanisms and are included solely to support testing scenarios that assess interoperability.
This directory contains tests for some deprecated algorithms. Not all algorithms listed in [Deprecated] are covered. In addition, the list of deprecated algorithms in [Deprecated] is based solely on ACM history and should not be interpreted as any official blacklist of obsolete algorithms. Only the algorithms mentioned as deprecated in previous versions of ACM are listed there; other algorithms may never have been integrated into ACM and as such their absence of this list does not necessarily indicate that they are more or less secure than the deprecated ones.

## How to run

The directory `check` contains source code performing verification on all the KAT files. Each subdirectory implements the verification for a specific cryptographic library.

For two libraries, the tests are already ready to execute: pycryptodome (a Python library: https://pypi.org/project/pycryptodome/) and Botan (https://botan.randombit.net/).

To run tests using both libraries using docker, simply use the command

```sh
$ ./run_all.sh
```

It will build the image, create a `/logs` directory that will contain the results of the tests, and run all the tests for all the implementations.
Note that the whole computation can take up to one half hour.

To run pycryptodome tests only, use:

```sh
$ ./run_pycryptodome.sh
```

To run Botan tests only, use:

```sh
$ ./run_botan.sh
```

### Python

The files in `/check/pycryptodome/` verify the KAT files provided in `/KATs` using the `pycryptodome` cryptographic library.

The results are stored in files `logs/logs.pycryptodome.*.txt`.

### Botan

The files are in `/check/botan/`, along with the whole library. They verify as well the files provided in `/KATs`. To this end, the test vectors are first converted to a format more convenient for Botan and stored in temporary directory `KATs_botan_sogis`.

Note that in the computation trace you will see that Botan performs some computation on algorithms and data that are not included the ENISA Test Vectors.
The explanation is that at startup Botan performs its own selftests, that cannot be disabled.

The result corresponding to our test vectors can be found in `logs/logs.botan.txt`.

Note: In this file, a few FAILED test will appear. They all correspond to test classes for which no test vector is currently available (cfr. message "Error reading test data dir").

## Contact (credits/Copyright?)

Contact:

* Alkiviadis.Giannakoulias@enisa.europa.eu

**Credits/copyright**

## Disclaimer 
Neither ENISA nor any person acting on its behalf or in connection with the maintenance of the scheme is responsible or liable for any use of the contents of this repository.

The tools, resources and information in this repository do not constitute, confer or replace official certification.

## Licence
© European Union Agency for Cybersecurity (ENISA), 2026

The artefacts of this repository are licensed under Apache 2.0 licence. 

