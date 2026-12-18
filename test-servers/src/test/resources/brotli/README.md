Brotli test streams from google/brotli tests/testdata (commit 717514a67b3f8abf53365d4471a102a60fff8ef5, MIT License,
Copyright Google Inc.): the compressed files of at most 1000 bytes. PortableBrotliTest decodes each one with the
wallet's common decoder and with org.brotli:dec and compares the results.
