# Portable Evidence Bundle Format

An evidence bundle is verified offline without firmware imports via Python (`verifier/python/glass_verify.py`), JS/WebCrypto (`verifier/js/glass_verify.mjs` tested in Node + browser), `glassctl verify`, or against on-chain logs (`glassctl verify --rpc` reading `contracts/src/GlassLog.sol` events).

```text
evidence/<bundle>/
├── device_public_key.json     # device_id, signing_public_key, encryption_public_key, suite_id
├── epoch_open.json            # Signed EpochOpen (fixed 291B binary digest, beacon_commitment)
├── accepted.json              # Ordered list (sequence, final_position, tx_id, cell_hash, intent_hex)
├── close.json                 # Signed EpochClose (fixed 299B binary digest, revealed beacon)
├── receipts/
│   ├── 0001.json              # Signed Receipt (fixed 259B binary digest)
│   └── ...
├── status.json                # Optional Status witness snapshot
└── executed_block.json        # Host batch for offline omission/injection/reordering/duplicate comparison
```
