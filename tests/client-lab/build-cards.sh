#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/client-lab/build-cards.sh
#
# ---------------------------------------------------------------------------
# THE CLIENT LAB'S CARDS, BUILT FROM SOURCE (#2056), in the Dockerfile's
# `cards` stage and nowhere else:
#
#   jcardsim   licel/jcardsim          Apache-2.0   mvn package
#   SmartPGP   ANSSI-FR/SmartPGP       GPL-2.0      javac against jcardsim
#   PivApplet  arekinath/PivApplet     MPL-2.0      its jpp preprocessor,
#                                                   then javac
#
# Each is fetched at the commit the Dockerfile pins (a fetch by commit, so a
# moved tag or branch changes nothing). jcardsim compiles against Oracle's
# Java Card 3.0.5 classic API jar, which is checked against its pinned
# SHA-256 before it is used. The output, under $1:
#
#   jcardsim.jar        the simulator, with its own dependencies
#   smartpgp/           SmartPGP's class files
#   pivapplet-yubikey/  PivApplet's class files, patched to attest as a
#                       YubiKey 5 (patches/pivapplet-yubikey-attestation.patch)
#   pivapplet-stock/    PivApplet's class files as published, but for its
#                       attestation serial's DER (#2265, below)
#   PINS                what was built, from which commit
#
# EVERY DOWNLOAD FIRST, RETRIED; THEN THE BUILD, ONCE (#2854, #2898's
# review). The loop below fetches the three repositories, the API jar and
# jcardsim's Maven dependencies, four attempts a minute apart from clean
# directories (what Maven fetched stays in ~/.m2 between attempts); the
# patches, `mvn -o package`, javac and ant run once after it, so a compile
# error costs one build rather than four.
# ---------------------------------------------------------------------------
set -euo pipefail

OUT="$1"
mkdir -p "${OUT}"

# MAVEN CENTRAL ANSWERS 429 WHEN SEVERAL BUILDS ASK AT ONCE (run 49974688016,
# 2026-12-17: maven-install-plugin's pom, and the whole build failed). So, as
# tests/tools/maven-resolve.sh does for the drivers, the resolver retries a
# 429 or 503 itself, inside the loop's attempts. jcardsim's pom installs the
# API jar from ${JC_CLASSIC_HOME}/lib/api_classic.jar in the `initialize`
# phase, which its dependencies are resolved against (its own README runs
# `mvn initialize` first for that reason), so the resolution is a second
# invocation after it: in one, Maven resolves the project's dependencies
# before the API jar is there. `dependency:go-offline` does not fetch what
# a plugin loads only when it runs (maven-resources-plugin's
# maven-filtering: `mvn -o package` failed without it), so a third pass
# runs `package` with nothing compiled, tested or documented — every
# plugin of the build loaded, no source read — and its target/ is removed
# before the build.
MVN_RETRY="-Daether.connector.http.retryHandler.count=5"
MVN_RETRY="${MVN_RETRY} -Daether.connector.http.retryHandler.interval=10000"
MVN_RETRY="${MVN_RETRY} -Daether.connector.http.retryHandler.serviceUnavailable=429,503"

# Oracle's Java Card classic API, jcardsim, SmartPGP, PivApplet, and
# jcardsim's Maven dependencies and plugins. Each repository at one commit,
# into a directory of its own: a fetch by commit, so what arrives is that
# commit or nothing. Written out in the loop rather than through a helper,
# so tests/fetch_images.js can see that each `git fetch` names its pinned
# commit (an ARG of 40 hex digits) and is retried.
for try in 1 2 3 4; do
  rm -rf jcsdk jcardsim smartpgp pivapplet
  mkdir -p jcsdk/lib &&
    curl -fsSL -o jcsdk/lib/api_classic.jar \
      "https://github.com/martinpaljak/oracle_javacard_sdks/raw/${JCSDK_COMMIT}/jc305u3_kit/lib/api_classic.jar" &&
    echo "${JCSDK_API_SHA256}  jcsdk/lib/api_classic.jar" | sha256sum -c - &&
    git init -q jcardsim &&
    git -C jcardsim fetch -q --depth 1 \
      https://github.com/licel/jcardsim.git "${JCARDSIM_COMMIT}" &&
    git -C jcardsim checkout -q FETCH_HEAD &&
    git init -q smartpgp &&
    git -C smartpgp fetch -q --depth 1 \
      https://github.com/ANSSI-FR/SmartPGP.git "${SMARTPGP_COMMIT}" &&
    git -C smartpgp checkout -q FETCH_HEAD &&
    git init -q pivapplet &&
    git -C pivapplet fetch -q --depth 1 \
      https://github.com/arekinath/PivApplet.git "${PIVAPPLET_COMMIT}" &&
    git -C pivapplet checkout -q FETCH_HEAD &&
    # shellcheck disable=SC2086
    (cd jcardsim && JC_CLASSIC_HOME=/build/jcsdk mvn -B -q ${MVN_RETRY} \
       initialize) &&
    # shellcheck disable=SC2086
    (cd jcardsim && JC_CLASSIC_HOME=/build/jcsdk mvn -B -q ${MVN_RETRY} \
       dependency:go-offline) &&
    # shellcheck disable=SC2086
    (cd jcardsim && JC_CLASSIC_HOME=/build/jcsdk mvn -B -q ${MVN_RETRY} \
       -Dmaven.main.skip=true -Dmaven.test.skip=true \
       -Dmaven.javadoc.skip=true package) &&
    break
  [ "${try}" -lt 4 ] || exit 1
  echo "build-cards: a download failed (attempt ${try}); retrying." >&2
  sleep 60
done

: > "${OUT}/PINS"
{
  echo "martinpaljak/oracle_javacard_sdks ${JCSDK_COMMIT}"
  echo "  jc305u3_kit/lib/api_classic.jar sha256:${JCSDK_API_SHA256}"
  echo "licel/jcardsim ${JCARDSIM_COMMIT}"
} >> "${OUT}/PINS"
# ONE CHANGE TO jcardsim: SEED ITS KEY-GENERATION RANDOMNESS. Its
# SecureRandomNullProvider (key pairs, signature nonces) is a SHA-1
# DigestRandomGenerator that is never seeded, so every factory-fresh card
# generates the same keys in the same order on every start — keys anyone
# with jcardsim could make — and an ECDSA nonce from the same stream (the
# first attestation's r was the 9a key's x). An instance initializer seeds
# it from the platform's SecureRandom; nothing else in jcardsim changes.
nullrng=jcardsim/src/main/java/com/licel/jcardsim/crypto
nullrng="${nullrng}/SecureRandomNullProvider.java"
field='RandomGenerator engine = new DigestRandomGenerator(new SHA1Digest());'
seed='{ engine.addSeedMaterial(new SecureRandom().generateSeed(32)); }'
sed -i "s|${field}|& ${seed}|" \
  "${nullrng}"
grep -q 'engine.addSeedMaterial(new SecureRandom().generateSeed(32))' \
  "${nullrng}"
echo "  patched: SecureRandomNullProvider seeded from SecureRandom" \
  >> "${OUT}/PINS"
# A SECOND CHANGE (#2059): RAW RSA WITH A PRIVATE KEY ON A FULL BLOCK. A
# PIV card signs with RSA as raw RSA over the k-byte PKCS#1 block the host
# padded (SP 800-73-4 Part 2, GENERAL AUTHENTICATE), which PivApplet does
# with Cipher.ALG_RSA_NOPAD in MODE_ENCRYPT. jcardsim sizes that cipher's
# buffer to Bouncy Castle's encrypt-mode input block, k - 1 bytes, so every
# 2048-bit PIV signature is refused (CryptoException, 6F00 at the reader)
# although Bouncy Castle itself takes a k-byte block below the modulus. For
# ALG_RSA_NOPAD the buffer is the larger of the two block sizes; every other
# algorithm is unchanged. (MIT kinit's PKINIT signs with CKM_RSA_PKCS only:
# krb5 1.20's pkinit_crypto_openssl.c has no PKCS#11 EC.)
asym=jcardsim/src/main/java/com/licel/jcardsim/crypto
asym="${asym}/AsymmetricCipherImpl.java"
was='JCSystem.makeTransientByteArray((short) engine.getInputBlockSize(), JCSystem.CLEAR_ON_DESELECT)'
now='JCSystem.makeTransientByteArray((short) (algorithm == ALG_RSA_NOPAD ? Math.max(engine.getInputBlockSize(), engine.getOutputBlockSize()) : engine.getInputBlockSize()), JCSystem.CLEAR_ON_DESELECT)'
sed -i "s|${was}|${now}|" "${asym}"
grep -q 'algorithm == ALG_RSA_NOPAD ? Math.max' "${asym}"
echo "  patched: AsymmetricCipherImpl's ALG_RSA_NOPAD buffer a full block" \
  >> "${OUT}/PINS"
# The build, offline: everything it needs is in ~/.m2 since the loop.
rm -rf jcardsim/target
(cd jcardsim && JC_CLASSIC_HOME=/build/jcsdk mvn -B -q -o \
   -DskipTests -Dmaven.javadoc.skip=true package)
cp "$(ls jcardsim/target/jcardsim-*.jar \
      | grep -v -e sources -e javadoc -e android -e original \
      | head -1)" "${OUT}/jcardsim.jar"

echo "ANSSI-FR/SmartPGP ${SMARTPGP_COMMIT}" >> "${OUT}/PINS"
mkdir -p "${OUT}/smartpgp"
# shellcheck disable=SC2046
javac -nowarn --release 11 -cp "${OUT}/jcardsim.jar" -d "${OUT}/smartpgp" \
  $(find smartpgp/src -name '*.java')

echo "arekinath/PivApplet ${PIVAPPLET_COMMIT}" >> "${OUT}/PINS"
# ONE CHANGE TO BOTH PIVAPPLET BUILDS (#2265): ITS ATTESTATION'S SERIAL IN
# DER'S SHORTEST FORM. PivApplet draws a 16-byte certificate serial and
# clears only its top bit, so in one attestation in 512 the INTEGER starts
# 00 before a byte below 80 — a redundant leading zero (X.690 8.3.2) that
# OpenSSL refuses as illegal padding, and `yubico-piv-tool -a attest` then
# fails "Failed parsing x509 information." (sts_piv_smime, cells mode, run
# 45666573002; the same fault as 1a3049bb9 and 3288ba038). The first byte
# is made 40-7F, positive and never zero; the stock card's attestation is
# otherwise as published, so its refusal (STS-PIV-0006, 0007) is unchanged.
# Applied to the source before either build, so the yubikey patch's
# context is untouched.
pivsrc=pivapplet/src/net/cooperi/pivapplet/PivApplet.java
was='certSerial\[0\] = (byte)(certSerial\[0\] \& (byte)0x7F);'
now='certSerial[0] = (byte)((byte)(certSerial[0] \& (byte)0x3F) | (byte)0x40); /* MODIFIED (#2265): a minimal DER INTEGER */'
sed -i "s@${was}@${now}@" "${pivsrc}"
grep -q 'MODIFIED (#2265): a minimal DER INTEGER' "${pivsrc}"
echo "  patched: PivApplet's attestation serial a minimal DER INTEGER" \
  >> "${OUT}/PINS"
# Its own build preprocesses the sources (the feature flags in build.xml,
# YKPIV_ATTESTATION among them, all as shipped) and then converts them to a
# CAP; only the first step is needed for jcardsim. TWICE: stock, and with
# patches/pivapplet-yubikey-attestation.patch, which makes its attestation
# a YubiKey 5's (the patch's header says field by field). The lab runs the
# patched one by default and the stock one on request (bin/lab-piv-card),
# so the service's refusal of a non-YubiKey attestation stays asserted.
(cd pivapplet && ant -q preprocess)
mkdir -p "${OUT}/pivapplet-stock"
# shellcheck disable=SC2046
javac -nowarn --release 11 -cp "${OUT}/jcardsim.jar" \
  -d "${OUT}/pivapplet-stock" $(find pivapplet/src-gen -name '*.java')
rm -rf pivapplet/src-gen
git -C pivapplet apply /build/patches/pivapplet-yubikey-attestation.patch
grep -q 'MODIFIED (#2056)' pivapplet/src/net/cooperi/pivapplet/PivApplet.java
(cd pivapplet && ant -q preprocess)
mkdir -p "${OUT}/pivapplet-yubikey"
# shellcheck disable=SC2046
javac -nowarn --release 11 -cp "${OUT}/jcardsim.jar" \
  -d "${OUT}/pivapplet-yubikey" $(find pivapplet/src-gen -name '*.java')
{
  echo "  patched: patches/pivapplet-yubikey-attestation.patch"
  echo "    (pivapplet-yubikey/; pivapplet-stock/ is unpatched)"
} >> "${OUT}/PINS"

cat "${OUT}/PINS"
