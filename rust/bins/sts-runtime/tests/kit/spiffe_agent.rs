// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AGENT'S SIDE OF SPIFFE's NODE ATTESTATION, for the runtime's tests:
//! keys and certificates of a test's own, an SSH host, and a TPM in
//! software. Written from the specifications with OpenSSL itself, and with
//! nothing of `sts-crypto` or `sts_spiffe::tpm`, so that a mistake there is
//! not repeated by the client that is to find it.

#![allow(clippy::unwrap_used)] // tests

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::encrypt::Decrypter;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::Signer;
use openssl::symm::{decrypt, Cipher};
use serde_json::{json, Value as Json};
use sts_pki::x509::extensions::default_extensions;
use sts_pki::x509::issue::{issue_certificate, IssuedCertificate};

pub type Key = PKey<Private>;

pub fn ed25519() -> Key {
    PKey::generate_ed25519().unwrap()
}

pub fn opened(pem: &str) -> Key {
    PKey::private_key_from_pem(pem.as_bytes()).unwrap()
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn un64(text: &Json) -> Vec<u8> {
    STANDARD.decode(text.as_str().unwrap()).unwrap()
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    hash(MessageDigest::sha256(), bytes).unwrap().to_vec()
}

pub fn sha1_hex(bytes: &[u8]) -> String {
    let digest = hash(MessageDigest::sha1(), bytes).unwrap();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn ec() -> Key {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

pub fn rsa() -> Key {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

/// ECDSA over SHA-256, as `r` and `s` of 32 bytes each.
pub fn ecdsa(key: &Key, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let ec = key.ec_key().unwrap();
    let made = EcdsaSig::sign(&sha256(message), &ec).unwrap();
    let wide = |n: &BigNumRef| n.to_vec_padded(32).unwrap();
    (wide(made.r()), wide(made.s()))
}

pub fn signed(key: &Key, message: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(message).unwrap();
    signer.sign_to_vec().unwrap()
}

/// A certificate authority of the test's own, or a leaf of one.
pub struct Made {
    pub certificate: IssuedCertificate,
    pub key: Key,
}

pub fn private_pem(key: &Key) -> String {
    String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap()
}

pub fn issued(
    subject: &str,
    profile: &str,
    key: Key,
    by: Option<&Made>,
    names: Option<Json>,
) -> Made {
    let mut extensions = default_extensions(profile);
    if let Some(names) = names {
        extensions["subjectAltName"] = names;
    }
    let public = String::from_utf8(key.public_key_to_pem().unwrap()).unwrap();
    let certificate = issue_certificate(&json!({
        "subject": subject,
        "subjectPublicKey": public,
        "profile": profile,
        "extensions": extensions,
        "signatureAlg": if by.map_or(&key, |by| &by.key).rsa().is_ok() {
            "sha256-rsa"
        } else {
            "sha256-ecdsa"
        },
        "issuer": by.map(|by| json!({
            "certificatePem": by.certificate.pem,
            "privateKeyPem": private_pem(&by.key),
        })),
        "issuerPrivateKey": private_pem(by.map_or(&key, |by| &by.key)),
    }))
    .unwrap();
    Made { certificate, key }
}

pub fn root(name: &str) -> Made {
    issued(&format!("CN={name}"), "root-ca", ec(), None, None)
}

pub fn named(kind: &str, value: &str) -> Json {
    json!({ "present": true, "critical": false,
            "names": [{ "kind": kind, "value": value }] })
}

pub fn x509pop_answer(
    key: &Key,
    tamper: bool,
) -> impl FnOnce(Vec<u8>) -> Vec<u8> {
    let key = key.clone();
    move |challenge| {
        let asked: Json = serde_json::from_slice(&challenge).unwrap();
        let mine = [7u8; 32];
        let member = if key.ec_key().is_ok() {
            "ecdsa_signature"
        } else {
            "rsa_signature"
        };
        let both = [un64(&asked[member]["nonce"]), mine.to_vec()].concat();
        let sent = b64(&if tamper { [8u8; 32] } else { mine });
        let answer = if member == "ecdsa_signature" {
            let (r, s) = ecdsa(&key, &both);
            json!({ "nonce": sent, "r": b64(&r), "s": b64(&s) })
        } else {
            let mut signer =
                Signer::new(MessageDigest::sha256(), &key).unwrap();
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            signer.update(&both).unwrap();
            let made = signer.sign_to_vec().unwrap();
            json!({ "nonce": sent, "signature": b64(&made) })
        };
        json!({ member: answer }).to_string().into_bytes()
    }
}

pub fn ssh(bytes: &[u8]) -> Vec<u8> {
    let size = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    [&size, bytes].concat()
}

pub fn mpint(bytes: &[u8]) -> Vec<u8> {
    let from = bytes.iter().position(|b| *b != 0).unwrap();
    let least = &bytes[from..];
    if least[0] & 0x80 == 0 {
        ssh(least)
    } else {
        ssh(&[&[0], least].concat())
    }
}

/// The public key of an authority, as `authorized_keys` holds it.
pub fn ssh_authority(key: &Key) -> Vec<u8> {
    let (x, y) = point(key);
    let point = [vec![4], x, y].concat();
    [ssh(b"ecdsa-sha2-nistp256"), ssh(b"nistp256"), ssh(&point)].concat()
}

/// An OpenSSH host certificate for `node1.example.org`.
pub fn host_certificate(host: &Key, authority: &Key) -> Vec<u8> {
    let now = chrono::Utc::now().timestamp().unsigned_abs();
    let nothing = ssh(b"");
    let body = [
        ssh(b"ssh-ed25519-cert-v01@openssh.com"),
        ssh(&[9; 32]),
        ssh(&host.raw_public_key().unwrap()),
        7u64.to_be_bytes().to_vec(),
        2u32.to_be_bytes().to_vec(),
        ssh(b"node1"),
        ssh(&ssh(b"node1.example.org")),
        (now - 60).to_be_bytes().to_vec(),
        (now + 3600).to_be_bytes().to_vec(),
        nothing.clone(),
        nothing.clone(),
        nothing,
        ssh(&ssh_authority(authority)),
    ]
    .concat();
    let (r, s) = ecdsa(authority, &body);
    let raw = [mpint(&r), mpint(&s)].concat();
    let signature = [ssh(b"ecdsa-sha2-nistp256"), ssh(&raw)].concat();
    [body, ssh(&signature)].concat()
}

pub fn sshpop_answer(host: &Key) -> impl FnOnce(Vec<u8>) -> Vec<u8> {
    let host = host.clone();
    move |challenge| {
        let asked: Json = serde_json::from_slice(&challenge).unwrap();
        let mine = [5u8; 32];
        let both = [un64(&asked["Nonce"]), mine.to_vec()].concat();
        let mut signer = Signer::new_without_digest(&host).unwrap();
        let made = signer.sign_oneshot_to_vec(&sha256(&both)).unwrap();
        json!({ "Nonce": b64(&mine), "Signature": {
            "Format": "ssh-ed25519", "Blob": b64(&made), "Rest": null,
        } })
        .to_string()
        .into_bytes()
    }
}

pub fn tpm2b(bytes: &[u8]) -> Vec<u8> {
    let size = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    [&size, bytes].concat()
}

pub fn words(all: &[u16]) -> Vec<u8> {
    all.iter().flat_map(|n| n.to_be_bytes()).collect()
}

pub fn point(key: &Key) -> (Vec<u8>, Vec<u8>) {
    let key = key.ec_key().unwrap();
    let mut context = BigNumContext::new().unwrap();
    let (mut x, mut y) = (BigNum::new().unwrap(), BigNum::new().unwrap());
    key.public_key()
        .affine_coordinates(key.group(), &mut x, &mut y, &mut context)
        .unwrap();
    (x.to_vec_padded(32).unwrap(), y.to_vec_padded(32).unwrap())
}

pub fn rsa_area(key: &Key, attributes: u32, schemes: &[u16]) -> Vec<u8> {
    let modulus = key.rsa().unwrap().n().to_vec();
    [
        words(&[0x0001, 0x000b]),
        attributes.to_be_bytes().to_vec(),
        tpm2b(b""),
        words(schemes),
        words(&[2048, 0, 0]),
        tpm2b(&modulus),
    ]
    .concat()
}

pub fn ecc_area(key: &Key) -> Vec<u8> {
    let (x, y) = point(key);
    [
        words(&[0x0023, 0x000b]),
        0x0004_0072_u32.to_be_bytes().to_vec(),
        tpm2b(b""),
        words(&[0x0010, 0x0018, 0x000b, 0x0003, 0x0010]),
        tpm2b(&x),
        tpm2b(&y),
    ]
    .concat()
}

pub fn name_of(area: &[u8]) -> Vec<u8> {
    [words(&[0x000b]), sha256(area)].concat()
}

pub fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    signed(&PKey::hmac(key).unwrap(), data)
}

/// One block of KDFa, which is all a key of at most 256 bits is.
pub fn kdfa(key: &[u8], label: &str, context: &[u8], bits: u32) -> Vec<u8> {
    let data = [
        &1u32.to_be_bytes()[..],
        label.as_bytes(),
        &[0],
        context,
        &bits.to_be_bytes(),
    ]
    .concat();
    hmac(key, &data)[..bits as usize / 8].to_vec()
}

pub struct Tpm {
    pub ek: Key,
    pub ak: Key,
    pub devid: Key,
    pub ek_area: Vec<u8>,
    pub ak_area: Vec<u8>,
    pub devid_area: Vec<u8>,
}

impl Tpm {
    pub fn new() -> Tpm {
        let (ek, ak, devid) = (rsa(), rsa(), ec());
        Tpm {
            // AES-128-CFB and no scheme; then RSASSA over SHA-256.
            ek_area: rsa_area(&ek, 0x0003_00b2, &[0x0006, 128, 0x0043, 0x0010]),
            ak_area: rsa_area(&ak, 0x0005_0072, &[0x0010, 0x0014, 0x000b]),
            devid_area: ecc_area(&devid),
            ek,
            ak,
            devid,
        }
    }

    /// TPM2_Certify of an object by the attestation key.
    pub fn certify(&self, area: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let attest = [
            0xff54_4347_u32.to_be_bytes().to_vec(),
            words(&[0x8017]),
            tpm2b(&name_of(&self.ak_area)),
            tpm2b(b""),
            vec![0; 17 + 8],
            tpm2b(&name_of(area)),
            tpm2b(&name_of(area)),
        ]
        .concat();
        let signature = tpm2b(&signed(&self.ak, &attest));
        (attest, [words(&[0x0014, 0x000b]), signature].concat())
    }

    /// TPM2_ActivateCredential.
    fn activate(&self, credential: &[u8], secret: &[u8]) -> Vec<u8> {
        let mut opener = Decrypter::new(&self.ek).unwrap();
        opener.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        opener.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
        opener.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        opener.set_rsa_oaep_label(b"IDENTITY\0").unwrap();
        let mut seed = vec![0; opener.decrypt_len(secret).unwrap()];
        let size = opener.decrypt(secret, &mut seed).unwrap();
        seed.truncate(size);
        let name = name_of(&self.ak_area);
        let (integrity, sealed) = credential[2..].split_at(32);
        let mac = kdfa(&seed, "INTEGRITY", b"", 256);
        assert_eq!(hmac(&mac, &[sealed, &name].concat()), integrity);
        let key = kdfa(&seed, "STORAGE", &name, 128);
        let cipher = Cipher::aes_128_cfb128();
        let opened = decrypt(cipher, &key, Some(&[0; 16]), sealed).unwrap();
        opened[2..].to_vec()
    }

    pub fn answers(&self, challenge: &[u8], good: bool) -> Vec<u8> {
        let asked: Json = serde_json::from_slice(challenge).unwrap();
        let sealed = &asked["CredActivation"];
        let mut secret = self
            .activate(&un64(&sealed["Credential"]), &un64(&sealed["Secret"]));
        if !good {
            secret[0] ^= 1;
        }
        let proof = signed(&self.devid, &un64(&asked["DevID"]));
        json!({ "DevID": b64(&proof), "CredActivation": b64(&secret) })
            .to_string()
            .into_bytes()
    }
}
