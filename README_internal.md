All the content of this branch can be made public, except:
- This file
- The directory `KATs/ONGOING`. It contains test vectors that for some reason could not be published yet. Most of the time, the reason is that the algorithm is not supported for both libraries. However when some subfamily could not be validated while some other could, we chose to wait before publishing anything (e.g. we did not publish anything regarding signature, despite the fact that a significant part of the test vectors actually works).
To have a more complete status regarding all test vectors, one can mix the content of `KATs/ONGOING` with the one of `KATs` before launching
```sh
$ ./run_all.sh
```
- For the specific case of ECKCDSA on curve secp521r1, we have two sets of test vectors (one from the `main` branch, one from the `spain` branch), none of them working. We archived the latter in directory `KATs/ONGOING/signature/eckcdsa-spain`.
