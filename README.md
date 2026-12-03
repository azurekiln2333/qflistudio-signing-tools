# QFLI APK payload tools

Compare the contents of an Android APK before and after signing. The tools
exclude only the exact JAR signature files authenticated by the Android
verifier; ignored or unproved signature-looking files remain in the comparison.

This repository distributes two scripts:

- `scripts/android_signing.py`
- `scripts/VerifiedJarMetadata.java`

## Use

Run on a GitHub-hosted Linux runner with Python 3, JDK 17 and Android SDK
build-tools **35.0.0**. Keep both scripts in the same directory. Set
`ANDROID_SDK_ROOT` or `ANDROID_HOME` to the trusted SDK directory; if both are
set, they must resolve to the same directory. Put that build-tools directory
and the JDK's `bin` directory on `PATH`.

Use a reviewed checkout pinned to a full commit SHA. Verify the script hashes
below before executing them.

```bash
python3 scripts/android_signing.py inventory \
  --apk input.apk --output input-inventory.json

python3 scripts/android_signing.py compare-inventory \
  --before input-inventory.json --after signed.apk \
  --output signed-inventory.json
```

`--after` takes an APK. Both successful commands write a JSON array to the
output path, with one `{name, size, sha256}` record per substantive ZIP entry.
Sizes and hashes describe uncompressed member contents; explicit directory
entries are included. An unequal inventory exits with status 1 and writes no
new output. Keep the original inventory trusted and bound to the exact input
APK, and keep APK bytes unchanged during verification and comparison.

The supported external interface is these two CLI commands. Python imports,
the Java helper's internal output, other subcommands and
`--aligned-intermediate` are not supported producer interfaces.

## What the result establishes

The comparison detects changed member contents. It does not establish an
expected signing identity, whole-APK byte equality, ZIP path safety, runtime
compatibility or release eligibility. Signature validation is a separate
requirement: an APK without JAR signature candidates can be inventoried
without full signature verification. This raw array is not the Next canonical
APK inventory format.

## Source verification

The scripts are an unchanged distribution of the reviewed source pair at
commit `3ae0f5b7648df0f3585cbdbb6fb2243b135383d2` of the private central
signing project. That source revision passed hosted checks; this public
distribution receives a separate hosted transport check before merge.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `scripts/android_signing.py` | 32241 | `0676d17520a6b9bb292baaf865cc42d60fea7dacdf5f37dd46ff6903d88de595` |
| `scripts/VerifiedJarMetadata.java` | 7273 | `dfcac1891adde25a6fadcbe26e27863fa3f9429cba325132d7aaf790336ec037` |

Git blob IDs are `e67af3ffe94ace80e3a53cfe587f4355929f9ec0` and
`9303eae8579e2c4beab91a93c64c49a9612d5e15`, respectively. Retrieve both files
from the same full public commit SHA and verify their byte sizes and hashes.
Do not use a mutable branch name as a production source pin.

Hosted validation runs in the central project. Its commit status on the public
PR identifies the exact source commit tested. The public repository contains
only this explanation and the two scripts; signing keys and credentials are
not distributed here.
