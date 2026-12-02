# Test fixtures

Self-signed certificates and their private keys, made with openssl for the tests only. They protect nothing.

`expected-pins.txt` was computed with openssl, independently of this package:

```sh
openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```
