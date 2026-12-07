# Synthetic offline Sigstore evidence

The Sigstore bundle signs the SLSA v1 predicate and exact descriptor produced by the synthetic release in `test_delivery.py`. The tests use a synthetic Fulcio-style leaf certificate for `builder@perfeng.invalid`, a certificate transparency timestamp, a Rekor-style intoto v0.0.2 entry, its signed entry timestamp and a signed inclusion checkpoint. All signing keys were generated locally and discarded. The trusted root contains only their public verification material.

Cosign 3.0.2 validates these signatures and the descriptor independently of the Python verifier. Changing release bytes or the predicate requires generating new synthetic evidence. The fixture establishes offline cryptographic interoperability. Actual hosted workflow identity, production roots, approved packages and physical recovery remain separate qualification.
