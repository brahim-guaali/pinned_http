# Test fixtures

Self-signed certificates and their private keys, made with openssl for the tests only. They protect nothing.

`expected-pins.txt` was computed with openssl, independently of this package:

```sh
openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

`test-ca.pem` is a test certificate authority. `ca-localhost.pem`, `ca-other.pem` and `ca-backup.pem` are chains (leaf, then the CA) for `localhost`, `pinned.localhost`, `*.pinned.localhost` and `127.0.0.1` (Apple refuses a wildcard right under a top-level name such as `*.localhost`), signed by it: `ca-localhost`, `ca-other` and `ca-backup` use the keys of `localhost-rsa`, `other-ec` and `backup-rsa`, so their pins are the ones above. Tests pass `test-ca.pem` as `extraRootCertificates`, so the default path (normal validation, then the pin) runs against them. `test-ca.key` is kept for regenerating them with `make-ca-chains.sh` (same keys, so the same pins). The leaves are valid 825 days, the longest Apple's trust evaluation accepts, until 2029-03-06: rerun the script before then.
