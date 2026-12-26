## Building and signing the macOS agent

### Abstract
This document describes how to make a self-signed code signing certificate, how to build the macOS agent, and how to sign it with that certificate.
There are two ways to do it: on a Mac with Apple's tools and codesign, or on Linux with a cross compiler and rcodesign. Both give an agent that macOS treats the same.


### Contents
- [Why the signature matters](#why-the-signature-matters)
- [1. Make the certificate](#1-make-the-certificate)
- [2. Build and sign on a Mac](#2-build-and-sign-on-a-mac)
- [3. Build and sign on Linux](#3-build-and-sign-on-linux)
- [4. Check the signature](#4-check-the-signature)
- [5. Sign officially, with a Developer ID](#5-sign-officially-with-a-developer-id)
- [6. Sign in the GitHub workflow](#6-sign-in-the-github-workflow)
- [Changing to another certificate](#changing-to-another-certificate)


### Why the signature matters
The agent needs two privacy grants from the user: Screen Recording for the picture, and Accessibility for the mouse and keyboard.
macOS stores each grant with the path of the agent and with a rule about its signature:

| Signature | Rule that macOS stores | After an update |
|---|---|---|
| Ad-hoc | The hash of this one build | The grants are lost |
| With a certificate | The identifier and the certificate | The grants stay |

So these have to stay the same for every build:

- The certificate. A renewed self-signed certificate is another certificate, also when it has the same key.
  With an official certificate of Apple the rule holds the team instead, see section 5.
- The identifier, which is `meshagent`.
- The path of the installed agent.

The certificate does not have to come from Apple, and it does not have to be installed or trusted on the Macs that run the agent.
A self-signed certificate does not satisfy Gatekeeper, which checks files that were downloaded. That takes an official signature, see section 5.


### 1. Make the certificate
This is done once. The commands work with OpenSSL on Linux and with the openssl that comes with macOS.
Skip this step when there is a certificate already.

```sh
umask 077
cat > codesign.cnf <<'END'
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = My organisation code signing
[extensions]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
END
openssl rand -hex 24 | tr -d '\n' > codesign.password.txt
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 10950 -config codesign.cnf \
    -keyout codesign.key -out codesign.crt
openssl pkcs12 -export -inkey codesign.key -in codesign.crt -name "My organisation code signing" \
    -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
    -passout file:codesign.password.txt -out codesign.p12
rm codesign.key codesign.cnf
```

| File | Content |
|---|---|
| `codesign.p12` | The certificate and its private key, protected with the password |
| `codesign.password.txt` | The password |
| `codesign.crt` | The certificate only, which is public |

- **The name** after `CN` is in every signed agent, where anybody can read it.
- **RSA** and not an elliptic curve key, because rcodesign 0.29.0 changes an elliptic curve certificate while signing. macOS then rejects the signature.
- **The lifetime** is 30 years. It cannot be made longer later without losing the grants.
- **PBE-SHA1-3DES and sha1** are the older file format. rcodesign 0.29.0 cannot read the default format of OpenSSL 3.
- **Keep `codesign.p12` and the password safe**, with a copy in another place, and never add them to a repository. Whoever has both can sign a program that gets the grants of the agent.


### 2. Build and sign on a Mac
Needed: the Command Line Tools (`xcode-select --install`). The OpenSSL and libjpeg-turbo libraries are in the repository.

**Build**

```sh
make macos ARCHID=29
make clean
make macos ARCHID=16
```

| ARCHID | Platform | File |
|---|---|---|
| 29 | Apple silicon | `meshagent_osx-arm-64` |
| 16 | Intel | `meshagent_osx-x86-64` |

An agent for both, when needed:

```sh
lipo -create meshagent_osx-arm-64 meshagent_osx-x86-64 -output meshagent_osx-universal-64
```

**Import the certificate** into a keychain of its own, so that it can be removed again afterwards. This also works over ssh.

```sh
KEYCHAIN="$HOME/Library/Keychains/meshagent-sign.keychain-db"
KEYCHAIN_PASSWORD=$(uuidgen)
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import codesign.p12 -k "$KEYCHAIN" -P "$(cat codesign.password.txt)" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" > /dev/null
security list-keychains -d user -s "$KEYCHAIN" login.keychain-db
IDENTITY=$(security find-identity -p codesigning "$KEYCHAIN" | awk '/ 1\) / {print $2; exit}')
echo "$IDENTITY"
```

The last line shows the SHA-1 of the certificate. macOS lists it as not trusted, which is fine for signing.
`security list-keychains -s` replaces the list of keychains that are searched. Add the others too when `security list-keychains -d user` shows more than the login keychain.

**Sign** each file, as the last step:

```sh
codesign --force --identifier meshagent --options runtime --sign "$IDENTITY" meshagent_osx-arm-64
```

**Remove the keychain** when done. This also takes it out of the search list.

```sh
security delete-keychain "$KEYCHAIN"
```


### 3. Build and sign on Linux
Needed:

- **clang, lld and llvm**, which have the compiler, the linker `ld64.lld` and `llvm-strip`. The strip of Linux cannot read macOS files.
- **A macOS SDK**, for example packaged from Xcode with the scripts of [osxcross](https://github.com/tpoechtrager/osxcross). The compiler of osxcross itself is not needed.
- **rcodesign** from [apple-platform-rs](https://github.com/indygreg/apple-platform-rs).

**Build**, with the path of the SDK in `SDK`:

```sh
SDK=/path/to/MacOSX.sdk
make macos ARCHID=29 MACOSARCH="" \
    CC="clang -target arm64-apple-macos11 -isysroot $SDK -fuse-ld=lld" \
    STRIP="llvm-strip ./meshagent_osx-arm-64"
make clean
make macos ARCHID=16 MACOSARCH="" \
    CC="clang -target x86_64-apple-macos10.15 -isysroot $SDK -fuse-ld=lld" \
    STRIP="llvm-strip ./meshagent_osx-x86-64"
```

- `-target` sets the platform and the oldest macOS version, so `MACOSARCH` is empty.
- Some distributions add a version to the names, such as `clang-19` and `ld64.lld-19`. clang looks for a linker that is called `ld64.lld`.
  Make a link with that name in an empty folder, and add `-B<folder>` to `CC`.

An agent for both, when needed:

```sh
llvm-lipo -create meshagent_osx-arm-64 meshagent_osx-x86-64 -output meshagent_osx-universal-64
```

**Sign** each file, as the last step:

```sh
rcodesign sign --p12-file codesign.p12 --p12-password-file codesign.password.txt \
    --binary-identifier meshagent --code-signature-flags runtime meshagent_osx-arm-64
```

rcodesign gets a timestamp from a server of Apple. Without a network connection, add `--timestamp-url none`.


### 4. Check the signature
On a Mac:

```sh
codesign --verify --strict --verbose=2 meshagent_osx-arm-64
codesign -d -r- meshagent_osx-arm-64
```

The first command has to say `valid on disk` and `satisfies its Designated Requirement`. The second one shows the rule.

On Linux:

```sh
rcodesign print-signature-info meshagent_osx-arm-64 | grep designated
```

The rule has the identifier `meshagent` and the SHA-1 of the certificate. codesign writes `certificate leaf` and rcodesign writes `certificate root`.
For a self-signed certificate both are the same certificate. An ad-hoc signature shows `cdhash` instead. This gives the SHA-1 to compare with:

```sh
openssl x509 -in codesign.crt -noout -fingerprint -sha1
```


### 5. Sign officially, with a Developer ID
An official signature has two parts: a Developer ID certificate from Apple, and notarization, where Apple checks the signed file.
Gatekeeper then accepts the agent on every Mac, also after a download.

Needed: a membership of the [Apple Developer Program](https://developer.apple.com/programs/). Only the Account Holder can make the certificates.

| Certificate | Signs |
|---|---|
| Developer ID Application | The agent |
| Developer ID Installer | An installer package (`.pkg`) with the agent |

**Make the certificate.** Make a key and a request, upload the request on the
[certificates page](https://developer.apple.com/account/resources/certificates/list) as "Developer ID Application", and download the certificate:

```sh
umask 077
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=My organisation" \
    -keyout developerid.key -out developerid.csr
```

Download the intermediate certificate "Developer ID - G2" from [Apple PKI](https://www.apple.com/certificateauthority/) too.
Then combine the key and both certificates into one file. This replaces step 1:

```sh
openssl rand -hex 24 | tr -d '\n' > codesign.password.txt
openssl x509 -inform der -in developerID_application.cer -out developerid.crt
openssl x509 -inform der -in DeveloperIDG2CA.cer -out intermediate.crt
openssl pkcs12 -export -inkey developerid.key -in developerid.crt -certfile intermediate.crt \
    -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
    -passout file:codesign.password.txt -out codesign.p12
```

**Sign on a Mac.** Import `codesign.p12` as in section 2. Notarization needs the runtime option and a timestamp of Apple:

```sh
codesign --force --identifier meshagent --options runtime --timestamp --sign "$IDENTITY" meshagent_osx-universal-64
```

**Sign on Linux** with the rcodesign command of section 3, without `--timestamp-url none`.

**Notarize.** This needs an App Store Connect API key, which has a key file (`AuthKey_<key id>.p8`), a key id and an issuer id.
Apple takes a zip file, a disk image or a signed installer package, so the agent goes into a zip file. On a Mac:

```sh
xcrun notarytool store-credentials meshagent --key AuthKey_<key id>.p8 --key-id <key id> --issuer <issuer id>
zip meshagent.zip meshagent_osx-universal-64
xcrun notarytool submit meshagent.zip --keychain-profile meshagent --wait
```

The status has to be `Accepted`. When it is not, `xcrun notarytool log <submission id> --keychain-profile meshagent` gives the reasons. On Linux:

```sh
rcodesign encode-app-store-connect-api-key --output-path notary-key.json <issuer id> <key id> AuthKey_<key id>.p8
zip meshagent.zip meshagent_osx-universal-64
rcodesign notary-submit --api-key-file notary-key.json --wait meshagent.zip
```

- **Notarize every build.** Apple approves the exact file, so sign first and do not change the file afterwards.
- **Stapling** puts the approval inside the file, for a Mac without a network connection. That works for an installer package or a disk image, not for the agent file itself.
  For the agent file, macOS asks Apple over the network.
- **An installer package** is signed with the other certificate, notarized and then stapled:

  ```sh
  productsign --sign "Developer ID Installer: <name> (<team id>)" meshagent.pkg meshagent-signed.pkg
  xcrun notarytool submit meshagent-signed.pkg --keychain-profile meshagent --wait
  xcrun stapler staple meshagent-signed.pkg
  ```

**Check** on a Mac, the second command after the notarization:

```sh
codesign --verify --strict --verbose=2 meshagent_osx-universal-64
codesign --verify --verbose=2 --check-notarization -R="notarized" meshagent_osx-universal-64
```

**The privacy grants.** The rule that macOS stores then has the identifier and the team id, not the hash of one certificate.
So a new certificate of the same team keeps the grants. The user still has to give them once: an official signature does not grant anything by itself.

**When the certificate ends.** An agent that is already signed keeps working after the certificate has expired, but new builds need a new certificate.
An installer package has to be signed again. When Apple revokes the certificate, macOS stops the agents that were signed with it.


### 6. Sign in the GitHub workflow
The macOS workflow signs the three agents with the certificate from two secrets of the repository. Without them it signs ad-hoc.
A fork sets its own secrets to sign with its own certificate.

| Secret | Content |
|---|---|
| `MACOS_SIGN_P12` | `codesign.p12`, base64 encoded |
| `MACOS_SIGN_PASSWORD` | The password |

```sh
openssl base64 -A -in codesign.p12 | gh secret set MACOS_SIGN_P12 --repo <owner>/MeshAgent
gh secret set MACOS_SIGN_PASSWORD --repo <owner>/MeshAgent < codesign.password.txt
```


The `codesign.p12` of section 5 works in the same two secrets.

**Notarization** is in the workflow as a step that is commented out, because it only works with a Developer ID certificate. It runs for a version tag only. To use it:

1. Uncomment the Notarize step and the `MACOS_NOTARY` lines in `mac-build.yml`, and the `MACOS_NOTARY` lines in `release.yml`.
2. Add `--timestamp` to the codesign command in the Sign step.
3. Set three more secrets:

| Secret | Content |
|---|---|
| `MACOS_NOTARY_KEY` | The content of `AuthKey_<key id>.p8` |
| `MACOS_NOTARY_KEY_ID` | The key id |
| `MACOS_NOTARY_ISSUER_ID` | The issuer id |

```sh
gh secret set MACOS_NOTARY_KEY --repo <owner>/MeshAgent < AuthKey_<key id>.p8
gh secret set MACOS_NOTARY_KEY_ID --repo <owner>/MeshAgent
gh secret set MACOS_NOTARY_ISSUER_ID --repo <owner>/MeshAgent
gh secret list --repo <owner>/MeshAgent
```

The second and third command ask for the value. The last one shows which secrets are set, not their values.


### Changing to another certificate
An agent that is signed with another certificate than the installed one loses its grants once. In System Settings, Privacy & Security, the old entry can still show as on.
Remove it with the - button and add the agent again with the + button.
