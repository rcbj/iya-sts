// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PORTABLE SYMMETRIC KEY CONTAINER, READ (`common/pskc.ts`, RFC 6030,
//! #1955 P4): the seed file a vendor sends with hardware OATH tokens, turned
//! into the keys `crate::oath_tokens` keeps unassigned. It decides nothing
//! about who gets a token.
//!
//! The parser refuses a document type or an entity before it reads anything
//! else, as it does for SAML's messages. Children are matched by local name,
//! because the RFC's own Figure 7 puts `Salt` in no namespace. A key that is
//! not an HOTP or TOTP secret this service can verify is SKIPPED and
//! reported, and the rest of the file goes on.
//!
//! **THE MAC FIRST** (section 6.1.1). AES-CBC has no integrity, so each
//! sealed secret's MAC is checked before it is decrypted: a wrong key and an
//! altered value are one refusal, and there is no padding to ask about.
//!
//! **THE KEY OR PASSWORD IS NEVER KEPT**: it is an argument of
//! [`Seeds::open`] and of nothing else.

use sts_core::errors::{codes, ErrorCode};
use sts_crypto::pskc::{derive_key, is_mac, mac_verifies, Cipher, Pbkdf2};
use sts_xml::dom::{Document, NodeId};

const NAMESPACE: &str = "urn:ietf:params:xml:ns:keyprov:pskc";
const PBKDF2_URIS: [&str; 2] = [
    "http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5v2-0#pbkdf2",
    "http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5#pbkdf2",
];
/// The largest seed file one import reads, in characters.
pub const MAX_TEXT: usize = 4 * 1024 * 1024;
/// The most key packages one import takes.
pub const MAX_PACKAGES: usize = 2000;

/// A refusal: its code and the sentence.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: String,
}

fn refusal(code: ErrorCode, why: impl Into<String>) -> Refusal {
    Refusal {
        code,
        why: why.into(),
    }
}

/// How the file is protected (section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    None,
    PreShared,
    Password,
}

impl Protection {
    /// The word the inventory and the audit row keep.
    // Hot path (every row): no span.
    pub fn as_str(self) -> &'static str {
        match self {
            Protection::None => "none",
            Protection::PreShared => "pre-shared",
            Protection::Password => "pbe",
        }
    }
}

#[derive(Clone, Debug)]
struct Sealed {
    algorithm: String,
    cipher: Vec<u8>,
    mac: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
enum Secret {
    Plain(Vec<u8>),
    Sealed(Sealed),
}

/// One token's key, its secret as the file holds it.
#[derive(Clone, Debug)]
struct Found {
    seed: Seed,
    secret: Secret,
}

/// One token's key. `secret` is empty until the file is opened.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seed {
    pub index: usize,
    pub vendor: String,
    pub serial: String,
    pub model: String,
    pub issue_no: String,
    pub key_id: String,
    pub issuer: String,
    /// `hotp` or `totp`.
    pub kind: &'static str,
    pub digits: u32,
    pub algorithm: &'static str,
    pub counter: u64,
    pub period: u32,
    pub secret: Vec<u8>,
}

/// A key that was not imported, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Skipped {
    pub index: usize,
    pub serial: String,
    pub key_id: String,
    pub refusal: Refusal,
}

/// The key a file is opened with, as the upload gave it.
#[derive(Clone, Copy, Default)]
pub struct Given<'a> {
    /// In hexadecimal or base64.
    pub pre_shared_key: &'a str,
    pub password: &'a str,
}

/// A parsed file, nothing in it opened.
#[derive(Clone, Debug)]
pub struct Seeds {
    pub protection: Protection,
    key_name: String,
    pbkdf2: Pbkdf2,
    /// The MAC's algorithm, and its key, sealed.
    mac: Option<(String, Sealed)>,
    keys: Vec<Found>,
    pub skipped: Vec<Skipped>,
}

/// The tree read by local name.
struct Tree {
    doc: Document,
}

// Hot path: every method runs for every element of a file of up to two
// thousand packages, so none has a span.
impl Tree {
    fn kids(&self, node: NodeId, name: &str) -> Vec<NodeId> {
        let mut out = self.doc.child_elements(node);
        out.retain(|one| {
            self.doc.element(*one).is_some_and(|e| e.local == name)
        });
        out
    }

    /// The first child at the end of a path of local names.
    fn at(&self, node: Option<NodeId>, path: &[&str]) -> Option<NodeId> {
        path.iter()
            .try_fold(node?, |at, name| self.doc.child_by_local(at, name))
    }

    fn text(&self, node: Option<NodeId>, path: &[&str]) -> String {
        self.at(node, path)
            .map(|one| self.doc.text(one).trim().to_string())
            .unwrap_or_default()
    }

    fn attr(&self, node: Option<NodeId>, name: &str) -> String {
        node.and_then(|one| self.doc.element(one))
            .and_then(|e| e.attr(name))
            .unwrap_or_default()
            .to_string()
    }

    fn bytes(&self, node: Option<NodeId>, path: &[&str]) -> Vec<u8> {
        sts_crypto::b64::decode_as_node(&self.text(node, path))
    }

    /// `encryptedOf()`: a sealed value, and the MAC beside it.
    fn sealed(
        &self,
        node: Option<NodeId>,
        mac: Option<NodeId>,
    ) -> Option<Sealed> {
        let method = self.at(node, &["EncryptionMethod"])?;
        let value = ["CipherData", "CipherValue"];
        self.at(node, &value)?;
        Some(Sealed {
            algorithm: self.attr(Some(method), "Algorithm"),
            cipher: self.bytes(node, &value),
            mac: mac.map(|one| self.bytes(Some(one), &[])),
        })
    }

    /// `plainOf()`: a counter or a time's plain value; `None` where the
    /// element is absent, and `encrypted` for one that is not plain.
    fn plain(&self, data: Option<NodeId>, name: &str) -> Option<String> {
        let node = self.at(data, &[name])?;
        Some(match self.at(Some(node), &["PlainValue"]) {
            Some(value) => self.text(Some(value), &[]),
            None => "encrypted".to_string(),
        })
    }
}

fn digits_only(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len())
        && text.bytes().all(|one| one.is_ascii_digit())
}

/// `KEY_ALGORITHMS`: the RFC's URNs, and the spelling of the profiles draft
/// vendors still write.
fn kind_of(uri: &str) -> Option<&'static str> {
    match uri.strip_prefix(NAMESPACE)? {
        ":hotp" | "#hotp" => Some("hotp"),
        ":totp" | "#totp" => Some("totp"),
        _ => None,
    }
}

/// `SUITES`: the HMAC a suite names; SHA-1 where none is, as RFC 4226's.
fn suite_of(text: &str) -> Option<&'static str> {
    let name = text.strip_prefix("HMAC-").unwrap_or(text);
    match name.replace("SHA-", "SHA").as_str() {
        "" | "SHA1" => Some("SHA1"),
        "SHA256" => Some("SHA256"),
        "SHA512" => Some("SHA512"),
        _ => None,
    }
}

impl Seeds {
    /// `parse()`: the file, its secrets unopened.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(source: &str) -> Result<Seeds, Refusal> {
        if source.trim().is_empty() || source.encode_utf16().count() > MAX_TEXT
        {
            return Err(refusal(
                codes::STS_OATH_0020,
                format!(
                    "A PSKC seed file was expected: XML text of at most \
                     {MAX_TEXT} characters."
                ),
            ));
        }
        let unreadable = || {
            refusal(
                codes::STS_OATH_0020,
                "The seed file is not XML this service will read (it must be \
                 well formed and declare no document type or entity).",
            )
        };
        let doc = Document::parse(source).map_err(|e| {
            tracing::debug!("oath: a seed file did not parse: {e}");
            unreadable()
        })?;
        let root = doc.document_element().ok_or_else(unreadable)?;
        let tree = Tree { doc };
        let named = tree.doc.element(root).is_some_and(|e| {
            e.local == "KeyContainer" && e.ns.as_deref() == Some(NAMESPACE)
        });
        let root = Some(root);
        if !named || tree.attr(root, "Version") != "1.0" {
            return Err(refusal(
                codes::STS_OATH_0021,
                format!(
                    "The file is not an RFC 6030 KeyContainer of version 1.0 \
                     in the {NAMESPACE} namespace."
                ),
            ));
        }
        let mut out = Seeds::protected(&tree, root)?;
        let packages =
            root.map(|r| tree.kids(r, "KeyPackage")).unwrap_or_default();
        if packages.is_empty() || packages.len() > MAX_PACKAGES {
            return Err(refusal(
                codes::STS_OATH_0029,
                format!(
                    "A seed file must hold from 1 to {MAX_PACKAGES} key \
                     packages; this one holds {}.",
                    packages.len()
                ),
            ));
        }
        for (index, package) in packages.into_iter().enumerate() {
            match package_of(&tree, package, index) {
                Ok(found) => out.keys.push(found),
                Err(skipped) => out.skipped.push(*skipped),
            }
        }
        Ok(out)
    }

    /// `protectionOf()`: section 6's `EncryptionKey`, and the `MACMethod`
    /// beside it.
    fn protected(tree: &Tree, root: Option<NodeId>) -> Result<Seeds, Refusal> {
        let no = |why: &str| Err(refusal(codes::STS_OATH_0023, why));
        let mut mac = None;
        if let Some(method) = tree.at(root, &["MACMethod"]) {
            let method = Some(method);
            let key = tree.sealed(tree.at(method, &["MACKey"]), None);
            let referred = tree.at(method, &["MACKeyReference"]).is_some();
            let Some(key) = key.filter(|_| !referred) else {
                return no("The file's MAC key is named by reference \
                     (MACKeyReference) rather than carried in it; this \
                     service imports only a file that carries its MAC key.");
            };
            let algorithm = tree.attr(method, "Algorithm");
            if !is_mac(&algorithm) {
                return no(&format!(
                    "The MAC algorithm {algorithm} is not one this service \
                     computes."
                ));
            }
            mac = Some((algorithm, key));
        }
        let mut out = Seeds {
            protection: Protection::None,
            key_name: String::new(),
            pbkdf2: Pbkdf2::default(),
            mac,
            keys: Vec::new(),
            skipped: Vec::new(),
        };
        let Some(enc) = tree.at(root, &["EncryptionKey"]) else {
            return Ok(out);
        };
        let enc = Some(enc);
        if tree.at(enc, &["X509Data"]).is_some() {
            return no(
                "The file is encrypted to a certificate (RFC 6030 section \
                 6.3). Ask the vendor for a file protected by a pre-shared \
                 key or a password.",
            );
        }
        let Some(derived) = tree.at(enc, &["DerivedKey"]) else {
            out.protection = Protection::PreShared;
            out.key_name = tree.text(enc, &["KeyName"]);
            return Ok(out);
        };
        let method = tree.at(Some(derived), &["KeyDerivationMethod"]);
        let params = tree.at(method, &["PBKDF2-params"]);
        let algorithm = tree.attr(method, "Algorithm");
        if !PBKDF2_URIS.contains(&algorithm.as_str()) || params.is_none() {
            return no(
                "The file's key derivation is not PBKDF2 (RFC 6030 section \
                 6.2).",
            );
        }
        let number = |name: &str, absent: f64| {
            let text = tree.text(params, &[name]);
            if text.is_empty() {
                absent
            } else {
                text.parse::<f64>().unwrap_or(f64::NAN)
            }
        };
        out.protection = Protection::Password;
        out.key_name = tree.text(Some(derived), &["MasterKeyName"]);
        out.pbkdf2 = Pbkdf2 {
            salt: tree.bytes(params, &["Salt", "Specified"]),
            iterations: number("IterationCount", 0.0),
            key_length: number("KeyLength", 16.0),
            prf: tree.attr(tree.at(params, &["PRF"]), "Algorithm"),
        };
        Ok(out)
    }

    /// `open()`: every secret as bytes, the MAC first. It may derive a key
    /// from a password for as long as the file says, so the caller runs it
    /// off the request's thread. `plain_refused` is
    /// `mode.refusesPlaintextSeedFiles()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(
        &self,
        given: Given<'_>,
        plain_refused: bool,
    ) -> Result<Vec<Seed>, Refusal> {
        let plain = |one: &Found| matches!(one.secret, Secret::Plain(_));
        if plain_refused && self.keys.iter().any(plain) {
            return Err(refusal(
                codes::STS_OATH_0024,
                "This seed file carries token secrets in plaintext, which \
                 product mode refuses unless pskc.allowPlaintextImport is \
                 on. Ask the vendor for an encrypted file.",
            ));
        }
        let mut key = Vec::new();
        if self.mac.is_some() || !self.keys.iter().all(plain) {
            key = self.key_of(given).ok_or_else(|| self.key_wanted())?;
        }
        let mut mac = None;
        if let Some((algorithm, sealed)) = &self.mac {
            let opened = Cipher::named(&sealed.algorithm)
                .and_then(|c| c.open(&key, &sealed.cipher).ok());
            let Some(opened) = opened else {
                return Err(refusal(
                    codes::STS_OATH_0026,
                    "The key or password is wrong, or the file was altered: \
                     its MAC key did not decrypt.",
                ));
            };
            mac = Some((algorithm.as_str(), opened));
        }
        let mac = mac.as_ref().map(|(uri, key)| (*uri, key.as_slice()));
        self.keys
            .iter()
            .map(|one| {
                let secret = secret_of(one, &key, mac)?;
                Ok(Seed {
                    secret,
                    ..one.seed.clone()
                })
            })
            .collect()
    }

    fn key_wanted(&self) -> Refusal {
        let named: String = self.key_name.chars().take(64).collect();
        let why = match (self.protection, named.is_empty()) {
            (Protection::Password, _) => "This seed file is protected by a \
                                          password; give it with the upload."
                .to_string(),
            (_, true) => "This seed file is encrypted under a pre-shared \
                          key; give it, in hexadecimal or base64, with the \
                          upload."
                .to_string(),
            _ => format!(
                "This seed file is encrypted under a pre-shared key \
                 (\"{named}\"); give it, in hexadecimal or base64, with the \
                 upload."
            ),
        };
        refusal(codes::STS_OATH_0025, why)
    }

    /// `keyOf()`: the bytes given, or those of the password.
    fn key_of(&self, given: Given<'_>) -> Option<Vec<u8>> {
        if self.protection == Protection::Password {
            if given.password.is_empty() {
                return None;
            }
            return derive_key(given.password, &self.pbkdf2)
                .map_err(|e| {
                    tracing::debug!("oath: a seed file's key: {e}");
                })
                .ok();
        }
        let text: String = given.pre_shared_key.split_whitespace().collect();
        let hex = !text.is_empty()
            && text.len() % 2 == 0
            && text.bytes().all(|one| one.is_ascii_hexdigit());
        let out = if hex {
            text.as_bytes()
                .chunks(2)
                .filter_map(|two| std::str::from_utf8(two).ok())
                .filter_map(|two| u8::from_str_radix(two, 16).ok())
                .collect()
        } else {
            sts_crypto::b64::decode_as_node(&text)
        };
        [16, 24, 32].contains(&out.len()).then_some(out)
    }
}

/// `packageOf()`: one key package, read and checked, its secret as found.
fn package_of(
    tree: &Tree,
    package: NodeId,
    index: usize,
) -> Result<Found, Box<Skipped>> {
    let device = tree.at(Some(package), &["DeviceInfo"]);
    let key = tree.at(Some(package), &["Key"]);
    let serial = tree.text(device, &["SerialNo"]);
    let key_id = tree.attr(key, "Id");
    let nth = index + 1;
    let skip = |code: ErrorCode, why: String| {
        Box::new(Skipped {
            index,
            serial: serial.clone(),
            key_id: key_id.clone(),
            refusal: refusal(code, format!("Key package {nth} {why}")),
        })
    };
    let unusable = |why: String| skip(codes::STS_OATH_0022, why);
    if key.is_none() {
        return Err(unusable("holds no Key.".into()));
    }
    let algorithm = tree.attr(key, "Algorithm");
    let Some(kind) = kind_of(&algorithm) else {
        let named = if algorithm.is_empty() {
            "nameless"
        } else {
            &algorithm
        };
        return Err(unusable(format!(
            "is a {named} key, not an HOTP or TOTP token secret; it was \
             skipped."
        )));
    };
    if !(1..=64).contains(&serial.len())
        || !serial.bytes().all(|one| one.is_ascii_graphic())
    {
        return Err(skip(
            codes::STS_OATH_0028,
            "names no device serial (DeviceInfo/SerialNo) a token can be \
             kept and claimed by."
                .into(),
        ));
    }
    let params = tree.at(key, &["AlgorithmParameters"]);
    let format = tree.at(params, &["ResponseFormat"]);
    let (mut digits, mut encoding) = (6, "DECIMAL".to_string());
    if format.is_some() {
        digits = tree.attr(format, "Length").trim().parse().unwrap_or(0);
        let named = tree.attr(format, "Encoding");
        if !named.is_empty() {
            encoding = named;
        }
    }
    let suite = tree.text(params, &["Suite"]).to_uppercase();
    let hash = suite_of(&suite);
    // HOTP and PSKC have no post-quantum MAC, and the refusal says so
    // rather than looking like a format error.
    let post_quantum = [
        "ML-DSA",
        "ML-KEM",
        "SLH-DSA",
        "SPHINCS",
        "DILITHIUM",
        "KYBER",
    ];
    if hash.is_none() && post_quantum.iter().any(|one| suite.contains(one)) {
        return Err(unusable(format!(
            "names {suite}. HOTP (RFC 4226) and PSKC (RFC 6030) have no \
             post-quantum MAC; a token here uses HMAC-SHA-1, -256 or -512."
        )));
    }
    let decimal = encoding.eq_ignore_ascii_case("DECIMAL");
    let Some(hash) = hash.filter(|_| decimal && (6..=8).contains(&digits))
    else {
        return Err(unusable(format!(
            "answers {} {encoding} characters{}; a token here gives 6 to 8 \
             decimal digits over HMAC-SHA-1, -256 or -512.",
            if digits == 0 {
                "?".to_string()
            } else {
                digits.to_string()
            },
            if suite.is_empty() {
                String::new()
            } else {
                format!(" under {suite}")
            }
        )));
    };
    let data = tree.at(key, &["Data"]);
    let held = tree.at(data, &["Secret"]);
    let secret = if tree.at(held, &["PlainValue"]).is_some() {
        Secret::Plain(tree.bytes(held, &["PlainValue"]))
    } else {
        let mac = tree.at(held, &["ValueMAC"]);
        let value = tree.at(held, &["EncryptedValue"]);
        match tree.sealed(value, mac) {
            Some(sealed) => Secret::Sealed(sealed),
            None => return Err(unusable("carries no secret.".into())),
        }
    };
    let counter = tree.plain(data, "Counter");
    let time = tree.plain(data, "Time");
    let interval = tree.plain(data, "TimeInterval");
    let fits = |value: &Option<String>, most: usize| {
        value.as_deref().is_none_or(|text| digits_only(text, most))
    };
    if !fits(&counter, 15)
        || !fits(&interval, 4)
        || time.is_some_and(|text| text != "0")
    {
        return Err(unusable(
            "has a counter, time origin or time step this service cannot use \
             (each must be a plain value; the time origin 0)."
                .into(),
        ));
    }
    let period = interval.map_or(30, |text| text.parse().unwrap_or(0));
    if kind == "totp" && !(15..=300).contains(&period) {
        return Err(unusable(format!(
            "steps every {period} seconds; a TOTP token here steps every 15 \
             to 300."
        )));
    }
    let seed = Seed {
        index,
        vendor: tree.text(device, &["Manufacturer"]),
        serial: serial.clone(),
        model: tree.text(device, &["Model"]),
        issue_no: tree.text(device, &["IssueNo"]),
        key_id: key_id.clone(),
        issuer: tree.text(key, &["Issuer"]),
        kind,
        digits,
        algorithm: hash,
        counter: counter.map_or(0, |text| text.parse().unwrap_or(0)),
        period,
        secret: Vec::new(),
    };
    Ok(Found { seed, secret })
}

/// `secretOf()`: the plaintext, or the MAC checked and then the value
/// opened. CBC without a MAC is refused (section 6.1.1's MUST).
fn secret_of(
    one: &Found,
    key: &[u8],
    mac: Option<(&str, &[u8])>,
) -> Result<Vec<u8>, Refusal> {
    let nth = one.seed.index + 1;
    let bad = |why: String| {
        refusal(codes::STS_OATH_0027, format!("Key package {nth} {why}"))
    };
    let sealed = match &one.secret {
        Secret::Plain(bytes) if bytes.is_empty() => {
            return Err(bad("carries an empty secret.".into()))
        }
        Secret::Plain(bytes) => return Ok(bytes.clone()),
        Secret::Sealed(sealed) => sealed,
    };
    let Some(cipher) = Cipher::named(&sealed.algorithm) else {
        return Err(refusal(
            codes::STS_OATH_0023,
            format!(
                "The encryption algorithm {} is not one this service opens.",
                sealed.algorithm
            ),
        ));
    };
    let covered = sealed.mac.as_deref().zip(mac);
    if cipher.cbc && covered.is_none() {
        return Err(bad(format!(
            "is {}-encrypted with no ValueMAC under a MAC key, and RFC 6030 \
             section 6.1.1 requires one for a cipher with no integrity of \
             its own.",
            cipher.name
        )));
    }
    if let Some((presented, (uri, mac_key))) = covered {
        let stands = mac_verifies(uri, mac_key, &sealed.cipher, presented)
            .unwrap_or_else(|e| {
                tracing::debug!("oath: a seed's MAC: {e}");
                false
            });
        if !stands {
            return Err(refusal(
                codes::STS_OATH_0026,
                format!(
                    "The key or password is wrong, or the file was altered: \
                     the MAC of key package {nth} did not verify."
                ),
            ));
        }
    }
    match cipher.open(key, &sealed.cipher) {
        Ok(secret) if secret.is_empty() => {
            Err(bad("decrypted to an empty secret.".into()))
        }
        Ok(secret) => Ok(secret),
        Err(e) => {
            tracing::debug!("oath: a seed did not open: {e}");
            Err(bad(
                "did not decrypt: the key is wrong or the value is not \
                     an IV and whole blocks."
                    .into(),
            ))
        }
    }
}
