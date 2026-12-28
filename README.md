# BriansFreeSpeechPlace

An uncensored, cryptographically signed publishing and discussion platform built in C++20 on **BriansDB** (`.bdb`), **IGDC** lossless compression, and **Ed25519** signatures.

## Architecture
- `include/bfsp_bdb_storage.hpp` & `src/bfsp_bdb_storage.cpp`: `BRIANDB\0` binary container with CRC32 verification and self-inverse IGDC dyadic block-swapping + Move-To-Front + Elias-Gamma RLE compression.
- `include/bfsp_crypto.hpp` & `src/bfsp_crypto.cpp`: OpenSSL `EVP_PKEY_ED25519` key generation, canonical signing, and signature verification.
- `include/bfsp_http_server.hpp` & `src/bfsp_http_server.cpp`: Zero-dependency POSIX HTTP server exposing `/` and `GET /api/feed` (`bfsp://feed` compatible with `BriansSoftwareTVOS`) + `POST /api/post`.
- `web/index.html`: Zero-dependency dark-mode browser client using native WebCrypto `Ed25519` keypairs.
- `tests/test_bfsp.cpp`: CTest round-trip and signature verification suite.

## Build & Run
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/bfsp_node
```

## License
Licensed under **GNU AGPL-3.0-or-later**. See `LICENSE` for details.
