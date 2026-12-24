// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RFC 6030's seed files, read (`tests/pskc.js`): its own Figures 2 to 7
//! with their published key and password, and what is refused. The figures
//! are the RFC's test vectors and carry no secret of anybody's.

#![allow(clippy::unwrap_used)]

use sts_core::errors::{codes, ErrorCode};
use sts_credentials::pskc::{Given, Protection, Seed, Seeds};

const FIG2: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0"
    Id="exampleID1"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
    <KeyPackage>
        <Key Id="12345678"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer-A</Issuer>
            <Data>
                <Secret>
                    <PlainValue>MTIzNA==
                    </PlainValue>
                </Secret>
            </Data>
        </Key>
    </KeyPackage>
</KeyContainer>"##;

const FIG3: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0"
    Id="exampleID1"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
            <UserId>DC=example-bank,DC=net</UserId>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="12345678"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="8" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <Data>
                <Secret>
                    <PlainValue>MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=
                    </PlainValue>
                </Secret>
                <Counter>
                    <PlainValue>0</PlainValue>
                </Counter>
            </Data>
            <UserId>UID=jsmith,DC=example-bank,DC=net</UserId>
        </Key>
    </KeyPackage>
</KeyContainer>"##;

const FIG4: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0" Id="exampleID1"
     xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="12345678"
         Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="8" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <KeyProfileId>keyProfile1</KeyProfileId>
            <KeyReference>MasterKeyLabel
            </KeyReference>
            <Data>
                <Counter>
                    <PlainValue>0</PlainValue>
                </Counter>
            </Data>
            <Policy>
                <KeyUsage>OTP</KeyUsage>
            </Policy>
        </Key>
    </KeyPackage>
</KeyContainer>"##;

const FIG5: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer
    Version="1.0" Id="exampleID1"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="12345678"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="8" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <Data>
                <Secret>
                    <PlainValue>MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=
                    </PlainValue>
                </Secret>
                <Counter>
                    <PlainValue>0</PlainValue>
                </Counter>
            </Data>
            <Policy>
                <PINPolicy MinLength="4" MaxLength="4"
                    PINKeyId="123456781" PINEncoding="DECIMAL"
                    PINUsageMode="Local"/>
                <KeyUsage>OTP</KeyUsage>
            </Policy>
        </Key>
    </KeyPackage>
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="123456781"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:pin">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="4" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <Data>
                <Secret>
                    <PlainValue>MTIzNA==</PlainValue>
                </Secret>
            </Data>
        </Key>
    </KeyPackage>
</KeyContainer>"##;

const FIG6: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
    <EncryptionKey>
        <ds:KeyName>Pre-shared-key</ds:KeyName>
    </EncryptionKey>
    <MACMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1">
        <MACKey>
            <xenc:EncryptionMethod
            Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
            <xenc:CipherData>
                <xenc:CipherValue>
    ESIzRFVmd4iZABEiM0RVZgKn6WjLaTC1sbeBMSvIhRejN9vJa2BOlSaMrR7I5wSX
                </xenc:CipherValue>
            </xenc:CipherData>
        </MACKey>
    </MACMethod>
    <KeyPackage>
        <DeviceInfo>
            <Manufacturer>Manufacturer</Manufacturer>
            <SerialNo>987654321</SerialNo>
        </DeviceInfo>
        <CryptoModuleInfo>
            <Id>CM_ID_001</Id>
        </CryptoModuleInfo>
        <Key Id="12345678"
            Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
            <Issuer>Issuer</Issuer>
            <AlgorithmParameters>
                <ResponseFormat Length="8" Encoding="DECIMAL"/>
            </AlgorithmParameters>
            <Data>
                <Secret>
                    <EncryptedValue>
                        <xenc:EncryptionMethod
            Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
                        <xenc:CipherData>
                            <xenc:CipherValue>
    AAECAwQFBgcICQoLDA0OD+cIHItlB3Wra1DUpxVvOx2lef1VmNPCMl8jwZqIUqGv
                            </xenc:CipherValue>
                        </xenc:CipherData>
                    </EncryptedValue>
                    <ValueMAC>Su+NvtQfmvfJzF6bmQiJqoLRExc=
                    </ValueMAC>
                </Secret>
                <Counter>
                    <PlainValue>0</PlainValue>
                </Counter>
            </Data>
        </Key>
    </KeyPackage>
</KeyContainer>"##;

const FIG7: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<pskc:KeyContainer
  xmlns:pskc="urn:ietf:params:xml:ns:keyprov:pskc"
  xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
  xmlns:pkcs5=
  "http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5v2-0#"
  xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Version="1.0">
    <pskc:EncryptionKey>
        <xenc11:DerivedKey>
            <xenc11:KeyDerivationMethod
              Algorithm=
 "http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5v2-0#pbkdf2">
                <pkcs5:PBKDF2-params>
                    <Salt>
                        <Specified>Ej7/PEpyEpw=</Specified>
                    </Salt>
                    <IterationCount>1000</IterationCount>
                    <KeyLength>16</KeyLength>
                    <PRF/>
                </pkcs5:PBKDF2-params>
            </xenc11:KeyDerivationMethod>
            <xenc:ReferenceList>
                <xenc:DataReference URI="#ED"/>
            </xenc:ReferenceList>
            <xenc11:MasterKeyName>My Password 1</xenc11:MasterKeyName>
        </xenc11:DerivedKey>
    </pskc:EncryptionKey>
    <pskc:MACMethod
        Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1">
        <pskc:MACKey>
            <xenc:EncryptionMethod
            Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
            <xenc:CipherData>
                <xenc:CipherValue>
2GTTnLwM3I4e5IO5FkufoOEiOhNj91fhKRQBtBJYluUDsPOLTfUvoU2dStyOwYZx
                </xenc:CipherValue>
            </xenc:CipherData>
        </pskc:MACKey>
    </pskc:MACMethod>
    <pskc:KeyPackage>
        <pskc:DeviceInfo>
            <pskc:Manufacturer>TokenVendorAcme</pskc:Manufacturer>
            <pskc:SerialNo>987654321</pskc:SerialNo>
        </pskc:DeviceInfo>
        <pskc:CryptoModuleInfo>
            <pskc:Id>CM_ID_001</pskc:Id>
        </pskc:CryptoModuleInfo>
        <pskc:Key Algorithm=
        "urn:ietf:params:xml:ns:keyprov:pskc:hotp" Id="123456">
            <pskc:Issuer>Example-Issuer</pskc:Issuer>
            <pskc:AlgorithmParameters>
                <pskc:ResponseFormat Length="8" Encoding="DECIMAL"/>
            </pskc:AlgorithmParameters>
            <pskc:Data>
                <pskc:Secret>
                <pskc:EncryptedValue Id="ED">
                    <xenc:EncryptionMethod
                        Algorithm=
"http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
                        <xenc:CipherData>
                            <xenc:CipherValue>
      oTvo+S22nsmS2Z/RtcoF8Hfh+jzMe0RkiafpoDpnoZTjPYZu6V+A4aEn032yCr4f
                        </xenc:CipherValue>
                    </xenc:CipherData>
                    </pskc:EncryptedValue>
                    <pskc:ValueMAC>LP6xMvjtypbfT9PdkJhBZ+D6O4w=
                    </pskc:ValueMAC>
                </pskc:Secret>
            </pskc:Data>
        </pskc:Key>
    </pskc:KeyPackage>
</pskc:KeyContainer>"##;

/// Section 6.1's pre-shared key and section 6.2's password.
const FIGURE6_KEY: &str = "12345678901234567890123456789012";
const FIGURE7_PASSWORD: &str = "qwerty";
/// RFC 4226's test key, which every figure's secret is.
const RFC4226_KEY: &[u8] = b"12345678901234567890";

fn open(
    source: &str,
    key: &str,
    password: &str,
) -> Result<Vec<Seed>, ErrorCode> {
    let given = Given {
        pre_shared_key: key,
        password,
    };
    Seeds::parse(source)
        .and_then(|seeds| seeds.open(given, false))
        .map_err(|no| no.code)
}

fn refused(source: &str, key: &str, password: &str) -> ErrorCode {
    open(source, key, password).err().unwrap()
}

#[test]
fn the_figures_of_rfc_6030_open_to_the_test_key_of_rfc_4226() {
    let plain = Seeds::parse(FIG3).unwrap();
    assert_eq!(plain.protection, Protection::None);
    let read = &open(FIG3, "", "").unwrap()[0];
    assert_eq!(read.secret, RFC4226_KEY);
    assert_eq!(
        (&*read.vendor, &*read.serial, &*read.key_id, &*read.issuer),
        ("Manufacturer", "987654321", "12345678", "Issuer")
    );

    assert_eq!(
        Seeds::parse(FIG6).unwrap().protection,
        Protection::PreShared
    );
    assert_eq!(open(FIG6, FIGURE6_KEY, "").unwrap()[0].secret, RFC4226_KEY);
    // The same key in base64.
    let base64 = "EjRWeJASNFZ4kBI0VniQEg==";
    assert_eq!(open(FIG6, base64, "").unwrap()[0].secret, RFC4226_KEY);

    assert_eq!(Seeds::parse(FIG7).unwrap().protection, Protection::Password);
    let derived = &open(FIG7, "", FIGURE7_PASSWORD).unwrap()[0];
    assert_eq!(derived.secret, RFC4226_KEY);
    assert_eq!(derived.vendor, "TokenVendorAcme");
}

#[test]
fn a_key_that_is_no_second_factor_is_skipped_with_its_reason() {
    for (source, keys, code) in [
        // No device serial to keep it by.
        (FIG2, 0, codes::STS_OATH_0028),
        // A key by reference carries no secret.
        (FIG4, 0, codes::STS_OATH_0022),
        // The PIN beside an HOTP key.
        (FIG5, 1, codes::STS_OATH_0022),
    ] {
        let seeds = Seeds::parse(source).unwrap();
        assert_eq!(seeds.skipped.len(), 1);
        assert_eq!(seeds.skipped[0].refusal.code, code);
        assert_eq!(open(source, "", "").unwrap().len(), keys);
    }
    let pq = FIG3
        .replace("<ResponseFormat", "<Suite>ML-DSA-65</Suite><ResponseFormat");
    let seeds = Seeds::parse(&pq).unwrap();
    assert_eq!(seeds.skipped[0].refusal.code, codes::STS_OATH_0022);
}

#[test]
fn a_wrong_key_or_an_altered_value_fails_its_mac() {
    let wrong = "00112233445566778899aabbccddeeff";
    assert_eq!(refused(FIG6, wrong, ""), codes::STS_OATH_0026);
    assert_eq!(refused(FIG7, "", "QWERTY"), codes::STS_OATH_0026);
    for (was, is) in [("Su+NvtQf", "Tu+NvtQf"), ("ZqIUqGv", "ZqIUqGw")] {
        let altered = FIG6.replace(was, is);
        assert_ne!(altered, FIG6);
        let code = refused(&altered, FIGURE6_KEY, "");
        assert_eq!(code, codes::STS_OATH_0026);
    }
    // Asked for, where it is not given or is of the wrong length.
    assert_eq!(refused(FIG6, "", ""), codes::STS_OATH_0025);
    assert_eq!(refused(FIG6, "abcd", ""), codes::STS_OATH_0025);
    assert_eq!(refused(FIG7, "", ""), codes::STS_OATH_0025);
    // A CBC value nothing vouches for.
    let start = FIG6.find("<ValueMAC>").unwrap();
    let end = FIG6.find("</ValueMAC>").unwrap() + "</ValueMAC>".len();
    let bare = format!("{}{}", &FIG6[..start], &FIG6[end..]);
    assert_eq!(refused(&bare, FIGURE6_KEY, ""), codes::STS_OATH_0027);
}

#[test]
fn what_is_not_a_seed_file_is_refused() {
    let declared = FIG3.replace(
        "<KeyContainer",
        r#"<!DOCTYPE KeyContainer [<!ENTITY x "y">]><KeyContainer"#,
    );
    let encrypted = FIG3.replace(
        "<KeyPackage>",
        r#"<EncryptionKey><ds:X509Data
            xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>
            </EncryptionKey><KeyPackage>"#,
    );
    let foreign = r#"<KeyContainer Version="1.0" xmlns="urn:example">
        <KeyPackage/></KeyContainer>"#;
    for (source, code) in [
        (declared.as_str(), codes::STS_OATH_0020),
        ("not xml at all <", codes::STS_OATH_0020),
        (foreign, codes::STS_OATH_0021),
        (encrypted.as_str(), codes::STS_OATH_0023),
    ] {
        assert_eq!(refused(source, "", ""), code);
    }
}

#[test]
fn a_file_in_the_clear_is_refused_where_the_mode_refuses_it() {
    let product = |source, key| {
        let given = Given {
            pre_shared_key: key,
            password: "",
        };
        Seeds::parse(source).unwrap().open(given, true)
    };
    let no = product(FIG3, "").err().unwrap();
    assert_eq!(no.code, codes::STS_OATH_0024);
    assert!(product(FIG6, FIGURE6_KEY).is_ok());
}
