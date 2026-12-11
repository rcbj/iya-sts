// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: common/crypto_impl/door_kek.js
//
// ---------------------------------------------------------------------------
// THE KEY-ENCRYPTION KEY'S DOOR (#2647 P4, 2026-12-11): every operation a
// REMOTE KEY SERVICE or a PKCS#11 TOKEN performs for `common/secrets.js`,
// reached through `common/crypto.js`, which spreads these functions into its
// exports and is the only file that requires this one.
//
// rcbj's rule on #2647: "Everything passes through the crypto module." Until
// this file, `secrets.js` loaded the AWS KMS, Cloud KMS and Key Vault keys
// SDKs, node-vault and `pkcs11js` itself and called the wrap and the unwrap
// on them, so the inventory recorded it `outside`. It now loads none of
// them. What moved, and what did not:
//
//   * THE PACKAGES ARE LOADED HERE (`kekSdk()`), lazily, exactly as they were
//     loaded there: at the first read of a provider that needs one, through
//     a test's loader when one was handed in (`setKekSdkLoader()`, which
//     `secrets.setSdkLoader()` forwards to), otherwise `require`. Each is an
//     optional package in `/opt/sts-sdk`, found through `NODE_PATH`, so a
//     require from this directory resolves to the same file as one from
//     `common/`. A missing package is the loader's own error; `secrets.js`
//     still turns it into the sentence that names the package to install
//     (`missingModule()`, STS-KEYS-0045), and asks `kekSdkPackage()` which
//     package that is, so no package name is spelt there.
//
//   * WHAT secrets.js HOLDS IS A HANDLE, NEVER A METHOD CALL. `kekSdk()`
//     answers the loaded module, and the client constructors answer the
//     client (AWS and Azure: `{ sdk, client }`, because a command or a
//     cryptography client is made from the SDK). `secrets.js` keeps them in
//     its handles and hands them back here; it reads no member of them and
//     calls none. That was the smaller change of the two the brief allowed —
//     the other, passing the options in and building the client here, would
//     have moved the timeout, retry and outbound-agent configuration
//     (`awsLimits()`, `gcpLimits()`, `azureLimits()`, `vaultLimits()`) with
//     it, which is secrets.js's configuration and no cryptography. So the
//     configuration arrives here built (an AWS or Azure client's options),
//     or as the function that bounds a client (Cloud KMS's `gcpLimits()`,
//     a Proxy over the client this file makes), and the ORDER of loading,
//     checking and constructing is the order it was.
//
//   * NODE-VAULT IS ONE CLIENT FOR THREE USES. `secrets.js` reads the KV
//     store through it, logs in through it (the cert auth method) and asks
//     the Transit engine through it — and a token a re-login obtains must
//     serve all three. So this file LOADS node-vault and builds the client
//     (`kekVaultClient()`), because the inventory classifies a package by
//     the cryptography it carries and node-vault's is Transit's; secrets.js
//     keeps the client and its KV reads and logins, which are not
//     cryptography; and every Transit call — the key's read, encrypt,
//     decrypt and rotate — is a function here taking that client. The
//     re-login on a 403 stays in secrets.js, around these calls, because
//     the login is its.
//
//   * EVERY CALL ON A KEY SERVICE IS HERE, not only the wrap and unwrap:
//     the key's description, its rotation and its rotation facts as well.
//     Each is made from the SDK this file loaded, and a client this file
//     handed out with its methods called elsewhere would be the object
//     method rule 4 of #2647 forbids.
//
//   * EACH FUNCTION ANSWERS WHAT THE SERVICE ANSWERED, UNCHANGED. The
//     checks of an answer ("answered no ciphertext"), their error codes, the
//     stored form (`$dekkms$1$…`) and the bookkeeping of versions stay in
//     secrets.js, so a refusal is the sentence and the code it always was,
//     and a request carries the same parameters to the same service.
//
//   * PKCS#11. The binding is loaded here (`kekSdk('pkcs11')`) and handed,
//     by `secrets.js`, to `crypto.openPkcs11Token()`, as it was; the per-
//     thread token cache, the PIN and the RFC 7512 URIs stay secrets.js's
//     (the PIN is a secret it reads, and `crypto.js`'s
//     `setPkcs11KeyResolver()` slot is still filled from there for that
//     reason). The token's key search, its mechanism choice, the wrap, the
//     unwrap, the probe's attribute read and the close are functions here,
//     each calling the engine's `Pkcs11Token` (`pkcs11.js`), which keeps the
//     sessions and the logins.
//
// A LEAF, like everything in this directory: it requires bunyan and
// nothing of this service. It keeps one piece of state, the test loader,
// which is what `secrets.js` kept before; nothing in the service sets it.
// ---------------------------------------------------------------------------

'use strict';

const bunyan = require('bunyan');

// A node consumer (a test loads this file directly) may have no CONFIG_FILE,
// so the level falls back to info rather than failing to load.
let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'door_kek',
  level: (function () {
    try {
      return require(String(process.env.CONFIG_FILE)).logLevel || 'info';
    } catch (e) {
      // No logger exists yet; reported on the line after it does.
      logLevelProblem = (e && e.message) || String(e);
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('Caught in door_kek log level: ' + logLevelProblem);
}

// ---------------------------------------------------------------------------
// THE PACKAGES, by the provider that needs each. Constants named for a
// package, which is how `tests/tools/crypto_discovery.js` reads a package
// named rather than required (`namesALoad()`): the inventory's LIBRARIES
// rows name this file for each.
// ---------------------------------------------------------------------------
const VAULT_PACKAGE = 'node-vault';
const AWS_KMS_PACKAGE = '@aws-sdk/client-kms';
const GCP_KMS_PACKAGE = '@google-cloud/kms';
const AZURE_KEYS_PACKAGE = '@azure/keyvault-keys';
const PKCS11_PACKAGE = 'pkcs11js';

const PACKAGES = {
  'vault': VAULT_PACKAGE,
  'vault-transit': VAULT_PACKAGE,
  'aws-kms': AWS_KMS_PACKAGE,
  'gcp-kms': GCP_KMS_PACKAGE,
  'azure-keys': AZURE_KEYS_PACKAGE,
  'pkcs11': PKCS11_PACKAGE
};

// HOW A PACKAGE IS LOADED: `require`, unless a test handed in a loader of its
// own. `secrets.setSdkLoader()` sets both its own and this one, so a test
// that hands in a fake KMS SDK or a fake binding reaches both halves.
let sdkLoader = null;

/**
 * Hands in the function packages are loaded with, for a test; `null` puts
 * `require` back. Called by `secrets.setSdkLoader()` and nothing else.
 *
 * @param fn - `(packageName) => module`, or null
 */
function setKekSdkLoader(fn) {
  log.debug('Entering setKekSdkLoader().');
  sdkLoader = typeof fn === 'function' ? fn : null;
  log.debug('Leaving setKekSdkLoader().');
}

/**
 * The package a provider's operations need.
 *
 * @param provider - `vault`, `vault-transit`, `aws-kms`, `gcp-kms`,
 *   `azure-keys` or `pkcs11`
 * @returns the package's name
 */
function kekSdkPackage(provider) {
  log.debug('Entering kekSdkPackage(). ' + provider);
  const name = PACKAGES[String(provider)];
  if (!name) {
    log.debug('Leaving kekSdkPackage(). No such provider.');
    throw new Error('no key service package for "' + provider + '"');
  }
  log.debug('Leaving kekSdkPackage().');
  return name;
}

/**
 * Loads a provider's package, lazily, through a test's loader when one was
 * handed in. The loader's error is thrown as it came: the caller owns the
 * sentence that names the package to install.
 *
 * @param provider - as `kekSdkPackage()` takes
 * @param [options] - `{ direct: true }` loads with `require` even where a
 *   test handed in a loader: `secrets.js`'s unauthenticated Vault client
 *   always did
 * @returns the loaded package, a handle the caller hands back here
 */
function kekSdk(provider, options) {
  log.debug('Entering kekSdk(). ' + provider);
  const name = kekSdkPackage(provider);
  const direct = !!(options && options.direct);
  const sdk = sdkLoader && !direct ? sdkLoader(name) : loadPackage(name);
  log.debug('Leaving kekSdk().');
  return sdk;
}

// `require` by a name held in a variable. Its own function so the walk
// reads the constants above, not this, as what is loaded.
function loadPackage(name) {
  log.debug('Entering loadPackage(). ' + name);
  log.debug('Leaving loadPackage().');
  return require(name);
}

// ---------------------------------------------------------------------------
// VAULT OR OPENBAO: the client, and the Transit engine.
// ---------------------------------------------------------------------------
/**
 * Builds a node-vault client. The KV reads and the login on it are
 * `secrets.js`'s; every Transit call is a function below.
 *
 * @param sdk - `kekSdk('vault')`'s answer
 * @param options - node-vault's options, built by `secrets.js`
 * @returns the client
 */
function kekVaultClient(sdk, options) {
  log.debug('Entering kekVaultClient().');
  const client = sdk(options);
  log.debug('Leaving kekVaultClient().');
  return client;
}

// One Transit request, the request line every call below shares: the same
// options object `secrets.js` built (`json` only where there is a body).
function transitRequest(client, mount, path, method, json) {
  log.debug('Entering transitRequest(). ' + method + ' ' + path);
  log.debug('Leaving transitRequest().');
  return client.request(Object.assign(
    { path: '/' + mount + path, method: method },
    json ? { json: json } : {}));
}

/**
 * Reads a Transit key: its type, versions and rotation facts.
 *
 * @param client - `kekVaultClient()`'s, logged in
 * @param mount - the Transit mount, a plain path
 * @param name - the key's name
 * @returns a promise of Transit's answer
 */
async function kekTransitKey(client, mount, name) {
  log.debug('Entering kekTransitKey().');
  const answer = await transitRequest(client, mount,
                                      '/keys/' + encodeURIComponent(name),
                                      'GET', null);
  log.debug('Leaving kekTransitKey().');
  return answer;
}

/**
 * Wraps a data key under a Transit key, with its AAD as Transit's
 * `associated_data`.
 *
 * @param client - `kekVaultClient()`'s, logged in
 * @param mount - the Transit mount
 * @param name - the key's name
 * @param dek - the data key's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of Transit's answer (`data.ciphertext`)
 */
async function kekTransitEncrypt(client, mount, name, dek, aad) {
  log.debug('Entering kekTransitEncrypt().');
  const answer = await transitRequest(client, mount,
    '/encrypt/' + encodeURIComponent(name), 'POST',
    { plaintext: Buffer.from(dek).toString('base64'),
      associated_data: Buffer.from(String(aad), 'utf8')
        .toString('base64') });
  log.debug('Leaving kekTransitEncrypt().');
  return answer;
}

/**
 * Unwraps a data key under a Transit key.
 *
 * @param client - `kekVaultClient()`'s, logged in
 * @param mount - the Transit mount
 * @param name - the key's name
 * @param ciphertext - Transit's ciphertext (`vault:v<n>:…`)
 * @param aad - the data key's AAD (text)
 * @returns a promise of Transit's answer (`data.plaintext`, base64)
 */
async function kekTransitDecrypt(client, mount, name, ciphertext, aad) {
  log.debug('Entering kekTransitDecrypt().');
  const answer = await transitRequest(client, mount,
    '/decrypt/' + encodeURIComponent(name), 'POST',
    { ciphertext: ciphertext,
      associated_data: Buffer.from(String(aad), 'utf8')
        .toString('base64') });
  log.debug('Leaving kekTransitDecrypt().');
  return answer;
}

/**
 * Makes a new version of a Transit key.
 *
 * @param client - `kekVaultClient()`'s, logged in
 * @param mount - the Transit mount
 * @param name - the key's name
 * @returns a promise of Transit's answer
 */
async function kekTransitRotate(client, mount, name) {
  log.debug('Entering kekTransitRotate().');
  const answer = await transitRequest(client, mount,
    '/keys/' + encodeURIComponent(name) + '/rotate', 'POST', null);
  log.debug('Leaving kekTransitRotate().');
  return answer;
}

// ---------------------------------------------------------------------------
// AWS KMS. A connection is `{ sdk, client }`: every command is made from the
// SDK that made the client.
// ---------------------------------------------------------------------------
/**
 * Builds an AWS KMS client.
 *
 * @param sdk - `kekSdk('aws-kms')`'s answer
 * @param config - the client's configuration, built by `secrets.js`
 *   (`awsLimits()`)
 * @returns the connection the functions below take
 */
function kekAwsKmsConnect(sdk, config) {
  log.debug('Entering kekAwsKmsConnect().');
  const conn = { sdk: sdk, client: new sdk.KMSClient(config) };
  log.debug('Leaving kekAwsKmsConnect().');
  return conn;
}

/**
 * DescribeKey.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key's id, ARN or alias
 * @returns a promise of KMS's answer
 */
async function kekAwsKmsDescribeKey(conn, keyId) {
  log.debug('Entering kekAwsKmsDescribeKey().');
  const answer = await conn.client.send(new conn.sdk.DescribeKeyCommand(
    { KeyId: keyId }));
  log.debug('Leaving kekAwsKmsDescribeKey().');
  return answer;
}

/**
 * Encrypt: wraps a data key, its AAD as the encryption context.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key
 * @param dek - the data key's bytes
 * @param context - the encryption context
 * @returns a promise of KMS's answer (`CiphertextBlob`)
 */
async function kekAwsKmsEncrypt(conn, keyId, dek, context) {
  log.debug('Entering kekAwsKmsEncrypt().');
  const answer = await conn.client.send(new conn.sdk.EncryptCommand({
    KeyId: keyId, Plaintext: Buffer.from(dek),
    EncryptionContext: context }));
  log.debug('Leaving kekAwsKmsEncrypt().');
  return answer;
}

/**
 * Decrypt: unwraps a data key.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key
 * @param ciphertext - the ciphertext blob's bytes
 * @param context - the encryption context
 * @returns a promise of KMS's answer (`Plaintext`)
 */
async function kekAwsKmsDecrypt(conn, keyId, ciphertext, context) {
  log.debug('Entering kekAwsKmsDecrypt().');
  const answer = await conn.client.send(new conn.sdk.DecryptCommand({
    KeyId: keyId, CiphertextBlob: ciphertext,
    EncryptionContext: context }));
  log.debug('Leaving kekAwsKmsDecrypt().');
  return answer;
}

/**
 * RotateKeyOnDemand. KMS's own error (ConflictException among them) is
 * thrown as it came.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key (a replica's primary, by ARN)
 * @returns a promise of KMS's answer
 */
async function kekAwsKmsRotateOnDemand(conn, keyId) {
  log.debug('Entering kekAwsKmsRotateOnDemand().');
  const answer = await conn.client.send(
    new conn.sdk.RotateKeyOnDemandCommand({ KeyId: keyId }));
  log.debug('Leaving kekAwsKmsRotateOnDemand().');
  return answer;
}

/**
 * One page of ListKeyRotations.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key
 * @param [marker] - the page to read, from the last page's `NextMarker`
 * @returns a promise of KMS's answer
 */
async function kekAwsKmsListRotations(conn, keyId, marker) {
  log.debug('Entering kekAwsKmsListRotations().');
  const answer = await conn.client.send(
    new conn.sdk.ListKeyRotationsCommand(Object.assign(
      { KeyId: keyId }, marker ? { Marker: marker } : {})));
  log.debug('Leaving kekAwsKmsListRotations().');
  return answer;
}

/**
 * GetKeyRotationStatus.
 *
 * @param conn - `kekAwsKmsConnect()`'s
 * @param keyId - the key
 * @returns a promise of KMS's answer
 */
async function kekAwsKmsRotationStatus(conn, keyId) {
  log.debug('Entering kekAwsKmsRotationStatus().');
  const answer = await conn.client.send(
    new conn.sdk.GetKeyRotationStatusCommand({ KeyId: keyId }));
  log.debug('Leaving kekAwsKmsRotationStatus().');
  return answer;
}

// ---------------------------------------------------------------------------
// GOOGLE CLOUD KMS. The client is the SDK's, bounded by the function
// `secrets.js` hands in (`gcpLimits()`); each answer is the GAPIC array.
// ---------------------------------------------------------------------------
/**
 * Builds a Cloud KMS client.
 *
 * @param sdk - `kekSdk('gcp-kms')`'s answer
 * @param bound - `(client) => client`, the timeout and retry bound
 * @returns the client the functions below take
 */
function kekGcpKmsClient(sdk, bound) {
  log.debug('Entering kekGcpKmsClient().');
  const client = bound(new sdk.KeyManagementServiceClient());
  log.debug('Leaving kekGcpKmsClient().');
  return client;
}

/**
 * getCryptoKey.
 *
 * @param client - `kekGcpKmsClient()`'s
 * @param name - the CryptoKey's resource name
 * @returns a promise of the GAPIC answer, `[key]`
 */
async function kekGcpKmsGetKey(client, name) {
  log.debug('Entering kekGcpKmsGetKey().');
  const answer = await client.getCryptoKey({ name: name });
  log.debug('Leaving kekGcpKmsGetKey().');
  return answer;
}

/**
 * encrypt: wraps a data key under the primary version, its AAD as the
 * additional authenticated data.
 *
 * @param client - `kekGcpKmsClient()`'s
 * @param name - the CryptoKey
 * @param dek - the data key's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of the GAPIC answer, `[{ name, ciphertext }]`
 */
async function kekGcpKmsEncrypt(client, name, dek, aad) {
  log.debug('Entering kekGcpKmsEncrypt().');
  const answer = await client.encrypt({
    name: name, plaintext: Buffer.from(dek),
    additionalAuthenticatedData: Buffer.from(String(aad), 'utf8') });
  log.debug('Leaving kekGcpKmsEncrypt().');
  return answer;
}

/**
 * decrypt: unwraps a data key.
 *
 * @param client - `kekGcpKmsClient()`'s
 * @param name - the CryptoKey
 * @param ciphertext - the ciphertext's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of the GAPIC answer, `[{ plaintext }]`
 */
async function kekGcpKmsDecrypt(client, name, ciphertext, aad) {
  log.debug('Entering kekGcpKmsDecrypt().');
  const answer = await client.decrypt({
    name: name, ciphertext: ciphertext,
    additionalAuthenticatedData: Buffer.from(String(aad), 'utf8') });
  log.debug('Leaving kekGcpKmsDecrypt().');
  return answer;
}

/**
 * createCryptoKeyVersion: a new version of the key.
 *
 * @param client - `kekGcpKmsClient()`'s
 * @param name - the CryptoKey
 * @returns a promise of the GAPIC answer, `[version]`
 */
async function kekGcpKmsNewVersion(client, name) {
  log.debug('Entering kekGcpKmsNewVersion().');
  const answer = await client.createCryptoKeyVersion({
    parent: name, cryptoKeyVersion: {} });
  log.debug('Leaving kekGcpKmsNewVersion().');
  return answer;
}

/**
 * updateCryptoKeyPrimaryVersion: a version made the primary.
 *
 * @param client - `kekGcpKmsClient()`'s
 * @param name - the CryptoKey
 * @param version - the version's number
 * @returns a promise of the GAPIC answer
 */
async function kekGcpKmsSetPrimary(client, name, version) {
  log.debug('Entering kekGcpKmsSetPrimary().');
  const answer = await client.updateCryptoKeyPrimaryVersion({
    name: name, cryptoKeyVersionId: version });
  log.debug('Leaving kekGcpKmsSetPrimary().');
  return answer;
}

// ---------------------------------------------------------------------------
// AZURE KEY VAULT OR MANAGED HSM. A connection is `{ sdk, client }` (a
// KeyClient); a key version's CryptographyClient is made from the same SDK.
// The credential is `secrets.js`'s (`@azure/identity` carries no
// cryptography of its own and stays there).
// ---------------------------------------------------------------------------
/**
 * Builds a KeyClient.
 *
 * @param sdk - `kekSdk('azure-keys')`'s answer
 * @param vault - the vault's URL
 * @param credential - the credential, `secrets.js`'s
 * @param options - the client's options (`azureLimits()`)
 * @returns the connection the functions below take
 */
function kekAzureConnect(sdk, vault, credential, options) {
  log.debug('Entering kekAzureConnect().');
  const conn = { sdk: sdk,
                 client: new sdk.KeyClient(vault, credential, options) };
  log.debug('Leaving kekAzureConnect().');
  return conn;
}

/**
 * Builds the CryptographyClient of one key version.
 *
 * @param conn - `kekAzureConnect()`'s
 * @param keyId - the version's id, `<vault>/keys/<name>/<version>`
 * @param credential - the credential
 * @param options - the client's options (`azureLimits()`)
 * @returns the client `kekAzureEncrypt()` and the rest take
 */
function kekAzureCryptoClient(conn, keyId, credential, options) {
  log.debug('Entering kekAzureCryptoClient().');
  const client = new conn.sdk.CryptographyClient(keyId, credential, options);
  log.debug('Leaving kekAzureCryptoClient().');
  return client;
}

/**
 * getKey.
 *
 * @param conn - `kekAzureConnect()`'s
 * @param name - the key's name
 * @returns a promise of the key
 */
async function kekAzureGetKey(conn, name) {
  log.debug('Entering kekAzureGetKey().');
  const key = await conn.client.getKey(name);
  log.debug('Leaving kekAzureGetKey().');
  return key;
}

/**
 * rotateKey: a new version, made in the vault.
 *
 * @param conn - `kekAzureConnect()`'s
 * @param name - the key's name
 * @returns a promise of the new version
 */
async function kekAzureRotateKey(conn, name) {
  log.debug('Entering kekAzureRotateKey().');
  const made = await conn.client.rotateKey(name);
  log.debug('Leaving kekAzureRotateKey().');
  return made;
}

/**
 * getKeyRotationPolicy. Its error is thrown as it came.
 *
 * @param conn - `kekAzureConnect()`'s
 * @param name - the key's name
 * @returns a promise of the policy
 */
async function kekAzureRotationPolicy(conn, name) {
  log.debug('Entering kekAzureRotationPolicy().');
  const policy = await conn.client.getKeyRotationPolicy(name);
  log.debug('Leaving kekAzureRotationPolicy().');
  return policy;
}

/**
 * encrypt with A256GCM (an oct-HSM key), the AAD bound by the HSM.
 *
 * @param client - `kekAzureCryptoClient()`'s
 * @param dek - the data key's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of the answer (`result`, `iv`, `authenticationTag`)
 */
async function kekAzureEncrypt(client, dek, aad) {
  log.debug('Entering kekAzureEncrypt().');
  const answer = await client.encrypt({
    algorithm: 'A256GCM', plaintext: Buffer.from(dek),
    additionalAuthenticatedData: Buffer.from(String(aad), 'utf8') });
  log.debug('Leaving kekAzureEncrypt().');
  return answer;
}

/**
 * decrypt with A256GCM.
 *
 * @param client - `kekAzureCryptoClient()`'s
 * @param iv - the IV's bytes
 * @param tag - the authentication tag's bytes
 * @param ciphertext - the ciphertext's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of the answer (`result`)
 */
async function kekAzureDecrypt(client, iv, tag, ciphertext, aad) {
  log.debug('Entering kekAzureDecrypt().');
  const answer = await client.decrypt({
    algorithm: 'A256GCM', iv: iv, authenticationTag: tag,
    ciphertext: ciphertext,
    additionalAuthenticatedData: Buffer.from(String(aad), 'utf8') });
  log.debug('Leaving kekAzureDecrypt().');
  return answer;
}

/**
 * wrapKey with RSA-OAEP-256 (an RSA key): what is wrapped is the caller's,
 * the data key followed by the digest of its AAD.
 *
 * @param client - `kekAzureCryptoClient()`'s
 * @param plaintext - the bytes to wrap
 * @returns a promise of the answer (`result`)
 */
async function kekAzureWrapKey(client, plaintext) {
  log.debug('Entering kekAzureWrapKey().');
  const answer = await client.wrapKey('RSA-OAEP-256', plaintext);
  log.debug('Leaving kekAzureWrapKey().');
  return answer;
}

/**
 * unwrapKey with RSA-OAEP-256. The digest check is the caller's.
 *
 * @param client - `kekAzureCryptoClient()`'s
 * @param wrapped - the wrapped bytes
 * @returns a promise of the answer (`result`)
 */
async function kekAzureUnwrapKey(client, wrapped) {
  log.debug('Entering kekAzureUnwrapKey().');
  const answer = await client.unwrapKey('RSA-OAEP-256', wrapped);
  log.debug('Leaving kekAzureUnwrapKey().');
  return answer;
}

// ---------------------------------------------------------------------------
// A PKCS#11 TOKEN'S KEY-ENCRYPTION KEY. The token is the engine's
// (`crypto.openPkcs11Token()`); these are the calls `secrets.js` made on it.
// ---------------------------------------------------------------------------
/**
 * Finds the key-encryption key on a token, or makes it where asked.
 *
 * @param token - the engine's token
 * @param ref - `{ label, id, generate }`
 * @returns `{ key, keyType, generated }`, the engine's answer
 */
function kekPkcs11Key(token, ref) {
  log.debug('Entering kekPkcs11Key().');
  const found = token.secretKey(ref);
  log.debug('Leaving kekPkcs11Key().');
  return found;
}

/**
 * The wrapping mechanism's tag a token and a key allow.
 *
 * @param token - the engine's token
 * @param wanted - `keys.pkcs11Mechanism`, or `auto`
 * @param keyType - the key's CKA_KEY_TYPE
 * @returns the tag (`g1`, `k1` or `y1`)
 */
function kekPkcs11Mechanism(token, wanted, keyType) {
  log.debug('Entering kekPkcs11Mechanism().');
  const tag = token.wrapMechanism(wanted, keyType);
  log.debug('Leaving kekPkcs11Mechanism(). ' + tag);
  return tag;
}

/**
 * Wraps a data key in the token.
 *
 * @param token - the engine's token
 * @param key - `kekPkcs11Key()`'s `key`
 * @param tag - the mechanism's tag
 * @param dek - the data key's bytes
 * @param aad - the data key's AAD (text)
 * @returns a promise of the engine's stored text
 */
async function kekPkcs11Wrap(token, key, tag, dek, aad) {
  log.debug('Entering kekPkcs11Wrap().');
  const text = await token.wrapData(key, tag, dek, aad);
  log.debug('Leaving kekPkcs11Wrap().');
  return text;
}

/**
 * Unwraps a data key in the token; the tag in the text names the mechanism.
 *
 * @param token - the engine's token
 * @param key - `kekPkcs11Key()`'s `key`
 * @param text - the engine's stored text
 * @param aad - the data key's AAD (text)
 * @returns a promise of the data key's bytes
 */
async function kekPkcs11Unwrap(token, key, text, aad) {
  log.debug('Entering kekPkcs11Unwrap().');
  const dek = await token.unwrapData(key, text, aad);
  log.debug('Leaving kekPkcs11Unwrap().');
  return dek;
}

/**
 * What a token says about the secret keys a label and an id name, for the
 * secret-store report: the search and four attributes (CKA_KEY_TYPE,
 * CKA_VALUE_LEN, CKA_EXTRACTABLE, CKA_SENSITIVE) of a single match, off the
 * event loop. An absent key is an answer, not a failure.
 *
 * @param token - the engine's token
 * @param label - the key's CKA_LABEL, or empty
 * @param id - the key's CKA_ID, or null
 * @returns a promise of `{ matches, facts }`, `facts` a Map by attribute
 */
async function kekPkcs11KeyFacts(token, label, id) {
  log.debug('Entering kekPkcs11KeyFacts().');
  /** @type {Array<{ type: number, value: any }>} */
  const template = [{ type: 0x0, value: 4 }];
  if (label) {
    template.push({ type: 0x3, value: label });
  }
  if (id) {
    template.push({ type: 0x102, value: id });
  }
  const found = await token.findAsync(template);
  const facts = found.length === 1
    ? await token.attributesAsync(found[0], [0x100, 0x161, 0x162, 0x103])
    : new Map();
  log.debug('Leaving kekPkcs11KeyFacts(). ' + found.length + ' found.');
  return { matches: found.length, facts: facts };
}

/**
 * Closes a token's sessions, for a test's forgetting of this thread's
 * tokens.
 *
 * @param token - the engine's token
 */
function closePkcs11Token(token) {
  log.debug('Entering closePkcs11Token().');
  token.close();
  log.debug('Leaving closePkcs11Token().');
}

module.exports = {
  setKekSdkLoader: setKekSdkLoader,
  kekSdkPackage: kekSdkPackage,
  kekSdk: kekSdk,
  kekVaultClient: kekVaultClient,
  kekTransitKey: kekTransitKey,
  kekTransitEncrypt: kekTransitEncrypt,
  kekTransitDecrypt: kekTransitDecrypt,
  kekTransitRotate: kekTransitRotate,
  kekAwsKmsConnect: kekAwsKmsConnect,
  kekAwsKmsDescribeKey: kekAwsKmsDescribeKey,
  kekAwsKmsEncrypt: kekAwsKmsEncrypt,
  kekAwsKmsDecrypt: kekAwsKmsDecrypt,
  kekAwsKmsRotateOnDemand: kekAwsKmsRotateOnDemand,
  kekAwsKmsListRotations: kekAwsKmsListRotations,
  kekAwsKmsRotationStatus: kekAwsKmsRotationStatus,
  kekGcpKmsClient: kekGcpKmsClient,
  kekGcpKmsGetKey: kekGcpKmsGetKey,
  kekGcpKmsEncrypt: kekGcpKmsEncrypt,
  kekGcpKmsDecrypt: kekGcpKmsDecrypt,
  kekGcpKmsNewVersion: kekGcpKmsNewVersion,
  kekGcpKmsSetPrimary: kekGcpKmsSetPrimary,
  kekAzureConnect: kekAzureConnect,
  kekAzureCryptoClient: kekAzureCryptoClient,
  kekAzureGetKey: kekAzureGetKey,
  kekAzureRotateKey: kekAzureRotateKey,
  kekAzureRotationPolicy: kekAzureRotationPolicy,
  kekAzureEncrypt: kekAzureEncrypt,
  kekAzureDecrypt: kekAzureDecrypt,
  kekAzureWrapKey: kekAzureWrapKey,
  kekAzureUnwrapKey: kekAzureUnwrapKey,
  kekPkcs11Key: kekPkcs11Key,
  kekPkcs11Mechanism: kekPkcs11Mechanism,
  kekPkcs11Wrap: kekPkcs11Wrap,
  kekPkcs11Unwrap: kekPkcs11Unwrap,
  kekPkcs11KeyFacts: kekPkcs11KeyFacts,
  closePkcs11Token: closePkcs11Token
};
