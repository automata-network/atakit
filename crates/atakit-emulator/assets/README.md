The two runtime artifacts are compiled from stateless mock hardware verifier
contracts (`EmulatorDcapAttestation.sol` and `EmulatorTpmAttestation.sol`). They
patch hardware verification backends only. See `../scripts/refresh-mocks.py` to
regenerate and record hashes.

`gcp-ak-certs.json` and `gcp-ak-pub.hex` contain public certificate/public-key
fixture data for local emulation. They contain no private AK key. Software
session and TPM delegation keys are generated independently at runtime.
