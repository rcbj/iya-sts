// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The datasets this service reads, the formats each is read from and what
//! it downloads itself (`CATALOGUE`, `FORMATS` and `DOWNLOADS` of
//! `risk/risk_datasets.ts`). None is shipped: an administrator supplies
//! each under its provider's terms.

use sts_store::risk::RowKind;

/// What a dataset is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Geo,
    Asn,
    IpList,
    Fido,
    AndroidStatus,
}

impl Kind {
    // A name table: no span.
    // A hot path (every lookup): no span.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Geo => "geo",
            Kind::Asn => "asn",
            Kind::IpList => "iplist",
            Kind::Fido => "fido",
            Kind::AndroidStatus => "android-status",
        }
    }

    /// Which table holds its rows: the Android list's are beside the
    /// authenticators', each a key and its status.
    // A table lookup: no span.
    // A hot path (every lookup): no span.
    pub fn rows(self) -> RowKind {
        match self {
            Kind::Geo => RowKind::Geo,
            Kind::Asn => RowKind::Asn,
            Kind::IpList => RowKind::IpList,
            Kind::Fido | Kind::AndroidStatus => RowKind::Fido,
        }
    }

    /// The name the dataset's row carries.
    // A name table: no span.
    // A hot path (every lookup): no span.
    pub fn rows_name(self) -> &'static str {
        match self.rows() {
            RowKind::Geo => "geo",
            RowKind::Asn => "asn",
            RowKind::IpList => "iplist",
            RowKind::Fido => "fido",
        }
    }
}

/// When a dataset is too old to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stale {
    /// `risk.geoStaleAfterDays`.
    Geo,
    /// `risk.ipListStaleAfterHours`.
    IpList,
    /// Its own `nextUpdate` and `risk.mdsStaleGraceDays`.
    Fido,
    /// `devices.androidStatusStaleHours`.
    Android,
    Never,
}

/// A dataset this service reads.
#[derive(Debug)]
pub struct Dataset {
    pub id: &'static str,
    pub kind: Kind,
    pub title: &'static str,
    pub stale: Stale,
    pub formats: &'static [&'static str],
    /// Empty: the format's.
    pub provider: &'static str,
    /// An address list's category.
    pub category: &'static str,
    /// A list of each realm's own.
    pub per_realm: bool,
    pub what: &'static str,
}

pub const ANDROID_STATUS: &str = "android.attestation-status";
pub const MDS: &str = "fido.mds3";

/// In the order Node lists them.
pub static DATASETS: [Dataset; 9] = [
    Dataset {
        id: "geo.city",
        kind: Kind::Geo,
        title: "Geolocation (city)",
        stale: Stale::Geo,
        formats: &["dbip-city-csv"],
        provider: "",
        category: "",
        per_realm: false,
        what: "Country, region and city of an address, with coordinates. \
               The city and coordinates are often wrong by tens of \
               kilometres; the country is dependable.",
    },
    Dataset {
        id: "geo.country",
        kind: Kind::Geo,
        title: "Geolocation (country)",
        stale: Stale::Geo,
        formats: &["dbip-country-csv", "ipinfo-lite-csv"],
        provider: "",
        category: "",
        per_realm: false,
        what: "The country of an address. Used where no city dataset is \
               active.",
    },
    Dataset {
        id: "asn",
        kind: Kind::Asn,
        title: "Network (ASN)",
        stale: Stale::Geo,
        formats: &["dbip-asn-csv", "ipinfo-lite-csv"],
        provider: "",
        category: "",
        per_realm: false,
        what: "The autonomous system an address is announced by, and who \
               runs it — the signal that stays true behind a VPN or a \
               mobile network when the city does not.",
    },
    Dataset {
        id: "iplist.tor-exit",
        kind: Kind::IpList,
        title: "Tor exit nodes",
        stale: Stale::IpList,
        formats: &["ip-list"],
        provider: "tor-project",
        category: "tor-exit",
        per_realm: false,
        what: "Addresses the Tor Project publishes as exits. Worth little a \
               few hours after it was published.",
    },
    Dataset {
        id: "iplist.reputation",
        kind: Kind::IpList,
        title: "IP reputation",
        stale: Stale::IpList,
        formats: &["ip-list"],
        provider: "firehol",
        category: "reputation",
        per_realm: false,
        what: "A curated reputation list (FireHOL level 1, say). A score \
               input and never a deny list: these lists are built from many \
               sources of uneven quality. Never counted for a private, \
               loopback, link-local or reserved address: FireHOL's level 1 \
               lists the bogons.",
    },
    Dataset {
        id: "iplist.operator-deny",
        kind: Kind::IpList,
        title: "Operator deny list",
        stale: Stale::Never,
        formats: &["ip-list"],
        provider: "operator",
        category: "operator-deny",
        per_realm: true,
        what: "Networks this realm's operator says are hostile.",
    },
    Dataset {
        id: "iplist.operator-allow",
        kind: Kind::IpList,
        title: "Operator allow list",
        stale: Stale::Never,
        formats: &["ip-list"],
        provider: "operator",
        category: "operator-allow",
        per_realm: true,
        what: "Networks this realm's operator vouches for — a corporate \
               egress, a VPN concentrator.",
    },
    Dataset {
        id: MDS,
        kind: Kind::Fido,
        title: "FIDO authenticator metadata (MDS3)",
        stale: Stale::Fido,
        formats: &["fido-mds3-jwt"],
        provider: "fido-mds3",
        category: "",
        per_realm: false,
        what: "Every FIDO-certified authenticator model and its status \
               reports. A security key whose model the metadata reports \
               REVOKED or compromised is a risk signal; the rest is shown, \
               not scored.",
    },
    Dataset {
        id: ANDROID_STATUS,
        kind: Kind::AndroidStatus,
        title: "Android key attestation status (Google)",
        stale: Stale::Android,
        formats: &["android-attestation-status-json"],
        provider: "google-android-attestation",
        category: "",
        per_realm: false,
        what: "The Android attestation certificates Google has revoked or \
               suspended — a leaked batch key, a compromised intermediate. \
               An Android chain naming one is not attested.",
    },
];

// A table lookup: no span.
// A hot path (every lookup): no span.
pub fn dataset(id: &str) -> Option<&'static Dataset> {
    DATASETS.iter().find(|d| d.id == id)
}

/// A form a dataset's file is in.
#[derive(Debug)]
pub struct Format {
    pub id: &'static str,
    /// Empty: whoever the dataset or the upload names.
    pub provider: &'static str,
    pub what: &'static str,
}

pub static FORMATS: [Format; 7] = [
    Format {
        id: "dbip-city-csv",
        provider: "dbip-lite",
        what: "DB-IP Lite \"IP to City\": start, end, continent, country, \
               region, city, latitude, longitude; no header.",
    },
    Format {
        id: "dbip-country-csv",
        provider: "dbip-lite",
        what: "DB-IP Lite \"IP to Country\": start, end, country; no header.",
    },
    Format {
        id: "dbip-asn-csv",
        provider: "dbip-lite",
        what: "DB-IP Lite \"IP to ASN\": start, end, ASN, organisation; no \
               header.",
    },
    Format {
        id: "ipinfo-lite-csv",
        provider: "ipinfo-lite",
        what: "IPinfo Lite, with its header row: network, country, \
               country_code, continent, continent_code, asn, as_name, \
               as_domain.",
    },
    Format {
        id: "fido-mds3-jwt",
        provider: "fido-mds3",
        what: "The MDS3 BLOB exactly as FIDO publishes it: one signed JWT, \
               whose x5c chain must end at the FIDO root.",
    },
    Format {
        id: "android-attestation-status-json",
        provider: "google-android-attestation",
        what: "Google's attestation status list as it publishes it: a JSON \
               object whose `entries` are keyed by a certificate's serial \
               number in lower-case hexadecimal, each with a `status` \
               (REVOKED or SUSPENDED) and a `reason`.",
    },
    Format {
        id: "ip-list",
        provider: "",
        what: "One address, CIDR block or \"first - last\" range per line; \
               text after # or ; is a comment. The Tor Project's exit list \
               and FireHOL's netsets are both in this form.",
    },
];

// A table lookup: no span.
// A hot path (every lookup): no span.
pub fn format(id: &str) -> Option<&'static Format> {
    FORMATS.iter().find(|f| f.id == id)
}

/// A dataset this service downloads itself, from the address a setting
/// names.
#[derive(Debug)]
pub struct Download {
    pub dataset: &'static str,
    /// The setting that holds the address.
    pub setting: &'static str,
    /// The setting that holds the most bytes it may be.
    pub cap: &'static str,
    pub accept: &'static str,
    pub trim: bool,
}

pub static DOWNLOADS: [Download; 2] = [
    Download {
        dataset: ANDROID_STATUS,
        setting: "devices.androidStatusUrl",
        cap: "devices.androidStatusMaxBytes",
        accept: "application/json",
        trim: false,
    },
    Download {
        dataset: MDS,
        setting: "risk.mdsUrl",
        cap: "risk.mdsMaxBytes",
        accept: "application/jwt, application/octet-stream, */*",
        trim: true,
    },
];

// A table lookup: no span.
// A hot path (every lookup): no span.
pub fn download(dataset: &str) -> Option<&'static Download> {
    DOWNLOADS.iter().find(|d| d.dataset == dataset)
}
