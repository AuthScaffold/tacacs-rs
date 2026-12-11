# Static TLS test fixtures

These public test credentials support Rust unit and interoperability tests, networking examples, and container test stages. Their private keys are known test data. Do not use these credentials for production or as a trust anchor outside tests.

The LDE Compose stack does not load these files. Its PKI service generates credentials in Docker volumes and exports only the public CA and CRL. The static fixtures remain separate so that tests do not require a running LDE or change when its CA is recreated.

Run `generate-certificates.sh` from this directory to regenerate the complete static fixture set, including the DER variants.
