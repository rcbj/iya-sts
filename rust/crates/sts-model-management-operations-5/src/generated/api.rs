// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// The recovery-code mechanism's settings, and what a code is
pub mod get_backup_codes_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/backup-codes";
    pub const OPERATION_ID: &str = "getBackupCodesSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LinksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub length: Option<f64>,
        #[serde(rename = "groupSize", default, skip_serializing_if = "Option::is_none")]
        pub group_size: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alphabet: Option<String>,
        #[serde(rename = "alphabetSize", default, skip_serializing_if = "Option::is_none")]
        pub alphabet_size: Option<f64>,
        #[serde(rename = "bitsPerCode", default, skip_serializing_if = "Option::is_none")]
        pub bits_per_code: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub comparison: Option<String>,
        #[serde(rename = "atRest", default, skip_serializing_if = "Option::is_none")]
        pub at_rest: Option<String>,
        #[serde(rename = "comparisonOfAHash", default, skip_serializing_if = "Option::is_none")]
        pub comparison_of_a_hash: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<Vec<Answer200LinksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue>,
        #[serde(rename = "leadHtml", default, skip_serializing_if = "Option::is_none")]
        pub lead_html: Option<String>,
        #[serde(rename = "alsoHtml", default, skip_serializing_if = "Option::is_none")]
        pub also_html: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<Answer200Status>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Where the realm's people signed in from
pub mod get_geolocation {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/geolocation";
    pub const OPERATION_ID: &str = "getGeolocation";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryWindow {
        #[serde(rename = "live")]
        Live,
        #[serde(rename = "24h")]
        V24h,
        #[serde(rename = "7d")]
        V7d,
        #[serde(rename = "30d")]
        V30d,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryContinent {
        #[serde(rename = "africa")]
        Africa,
        #[serde(rename = "antarctica")]
        Antarctica,
        #[serde(rename = "asia")]
        Asia,
        #[serde(rename = "europe")]
        Europe,
        #[serde(rename = "north-america")]
        NorthAmerica,
        #[serde(rename = "oceania")]
        Oceania,
        #[serde(rename = "south-america")]
        SouthAmerica,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub window: Option<QueryWindow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continent: Option<QueryContinent>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub country: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Continent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Country {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iso: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Total {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200World {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ContinentsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CountriesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iso: Option<String>,
        #[serde(rename = "onMap", default, skip_serializing_if = "Option::is_none")]
        pub on_map: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub continent: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Unknown {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CitiesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub city: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subdivision: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub latitude: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub longitude: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<f64>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none")]
        pub sign_ins: Option<f64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CountryOnly {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub people: Option<Option<f64>>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sign_ins: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suppressed: Option<bool>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Hidden {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cities: Option<f64>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none")]
        pub sign_ins: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DatasetsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dataset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Outlines {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub upstream: Option<String>,
        #[serde(rename = "generatedBy", default, skip_serializing_if = "Option::is_none")]
        pub generated_by: Option<String>,
        #[serde(rename = "inputSha256", default, skip_serializing_if = "Option::is_none")]
        pub input_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub license: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DrawingPicture {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub svg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub width: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub height: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DrawingLegendItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub colour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub to: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DrawingMapLabelsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lon: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lat: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DrawingMapCitiesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lon: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lat: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
    }

    /// The map as data, which the console projects and draws over Natural Earth's
    /// outlines (`/admin/geo-outlines.json`) with the code that draws `picture`
    /// here (#444): the level, the continent's slug or the country's code, each
    /// counted country's step on the scale and what it says, the labels and the
    /// cities, each where it is.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DrawingMap {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iso: Option<String>,
        /// Each counted country by ISO 3166-1 code: its step on the scale (1 to 5)
        /// and its tooltip.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub areas: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub labels: Option<Vec<Answer200DrawingMapLabelsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cities: Option<Vec<Answer200DrawingMapCitiesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Drawing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub picture: Option<Answer200DrawingPicture>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub legend: Option<Vec<Answer200DrawingLegendItem>>,
        /// The map as data, which the console projects and draws over Natural
        /// Earth's outlines (`/admin/geo-outlines.json`) with the code that draws
        /// `picture` here (#444): the level, the continent's slug or the country's
        /// code, each counted country's step on the scale and what it says, the
        /// labels and the cities, each where it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub map: Option<Answer200DrawingMap>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub window: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub windows: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continent: Option<Answer200Continent>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub country: Option<Answer200Country>,
        #[serde(rename = "minimumCount", default, skip_serializing_if = "Option::is_none")]
        pub minimum_count: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<f64>,
        #[serde(rename = "liveSessions", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub live_sessions: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<Answer200Total>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub world: Option<Answer200World>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub continents: Option<Vec<Answer200ContinentsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub countries: Option<Vec<Answer200CountriesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unknown: Option<Answer200Unknown>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cities: Option<Vec<Answer200CitiesItem>>,
        #[serde(rename = "countryOnly", default, skip_serializing_if = "Option::is_none")]
        pub country_only: Option<Answer200CountryOnly>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hidden: Option<Answer200Hidden>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub datasets: Option<Vec<Answer200DatasetsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributions: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesDataset>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outlines: Option<Answer200Outlines>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub drawing: Option<Answer200Drawing>,
        #[serde(rename = "noDataColour", default, skip_serializing_if = "Option::is_none")]
        pub no_data_colour: Option<String>,
    }
}

/// The RISC account register: what state each account is in and how many events
/// of which type have been sent about it
pub mod get_risc {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/risc";
    pub const OPERATION_ID: &str = "getRisc";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::Risc;
}

/// The RISC account register, searched and paged — or one account with
/// everything that has been said about it
pub mod get_risc_accounts {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/risc/accounts";
    pub const OPERATION_ID: &str = "getRiscAccounts";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acctq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account: Option<String>,
        #[serde(rename = "accountsPage", default, skip_serializing_if = "Option::is_none")]
        pub accounts_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rappq: Option<String>,
        #[serde(rename = "rapplicationsPage", default, skip_serializing_if = "Option::is_none")]
        pub rapplications_page: Option<i64>,
        #[serde(rename = "streamsPage", default, skip_serializing_if = "Option::is_none")]
        pub streams_page: Option<i64>,
        #[serde(rename = "eventsPage", default, skip_serializing_if = "Option::is_none")]
        pub events_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::Risc;
}

/// Drop every row in the RISC account register
pub mod clear_risc_accounts {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risc/clear";
    pub const OPERATION_ID: &str = "clearRiscAccounts";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
    }
}

/// Send one RISC event about one account
pub mod emit_risc_event {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risc/emit";
    pub const OPERATION_ID: &str = "emitRiscEvent";

    /// In product mode `identifier-changed` and `identifier-recycled` need an
    /// account whose directory entry holds a mail address or a phone number to
    /// compose their subject from; none is invented, and the event is refused
    /// (STS-SSF-0028).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The account it is about, from GET /admin-api/risc. A name no row carries
        /// is accepted and opens one.
        pub account_id: String,
        /// The event type: a short name such as `account-disabled`, or the whole
        /// URI. One of RISC's fourteen event types, by short name or full URI.
        #[serde(rename = "type")]
        pub type_: String,
        /// The event-specific members, as JSON. Empty for a conforming specimen of
        /// the type, which is what eleven of the fourteen always are. Note the
        /// HYPHEN in `identifier-changed`'s `new-value`: it is the only hyphenated
        /// member name in any of the three vocabularies, and `new_value` is carried
        /// and silently ignored by a receiver. When non-blank it must be JSON text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payload: Option<String>,
        /// Why, for a log. Sent as an object keyed by `risc.reasonLanguage`. It
        /// reaches the wire for ONE of the fourteen types — RISC gives the reason
        /// members to `credential-compromise` and to nothing else — and is dropped
        /// by the catalogue on any other, rather than being sent as a member the
        /// specification does not define.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason_admin: Option<String>,
        /// The same, in words meant for the person. Same one type.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason_user: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors111;
}

/// Put one account's RISC state back to where it started
pub mod reset_risc_account {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risc/reset-account";
    pub const OPERATION_ID: &str = "resetRiscAccount";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The account.
        pub account_id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
    }
}

/// The risk datasets, a lookup, and the refused passwords
pub mod get_risk {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/risk";
    pub const OPERATION_ID: &str = "getRisk";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticator: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "assessmentsPage", default, skip_serializing_if = "Option::is_none")]
        pub assessments_page: Option<i64>,
        #[serde(rename = "subjectsPage", default, skip_serializing_if = "Option::is_none")]
        pub subjects_page: Option<i64>,
        #[serde(rename = "failuresPage", default, skip_serializing_if = "Option::is_none")]
        pub failures_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Store {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DatasetsItemVersionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dataset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub licence: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub attribution: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(rename = "sourceUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub source_uri: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sha256: Option<Option<String>>,
        #[serde(rename = "byteCount", default, skip_serializing_if = "Option::is_none")]
        pub byte_count: Option<f64>,
        #[serde(rename = "rowCount", default, skip_serializing_if = "Option::is_none")]
        pub row_count: Option<f64>,
        /// What was recorded of this version as it loaded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub parameters: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub verification: Option<Option<String>>,
        #[serde(rename = "publishedAt", default, skip_serializing_if = "Option::is_none")]
        pub published_at: Option<f64>,
        #[serde(rename = "nextUpdateAt", default, skip_serializing_if = "Option::is_none")]
        pub next_update_at: Option<f64>,
        #[serde(rename = "fetchedAt", default, skip_serializing_if = "Option::is_none")]
        pub fetched_at: Option<f64>,
        #[serde(rename = "loadedAt", default, skip_serializing_if = "Option::is_none")]
        pub loaded_at: Option<f64>,
        #[serde(rename = "activatedAt", default, skip_serializing_if = "Option::is_none")]
        pub activated_at: Option<f64>,
        #[serde(rename = "supersededAt", default, skip_serializing_if = "Option::is_none")]
        pub superseded_at: Option<f64>,
        #[serde(rename = "rowsDeletedAt", default, skip_serializing_if = "Option::is_none")]
        pub rows_deleted_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub refusal: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub origin: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reloadable: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DatasetsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dataset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub formats: Option<Vec<String>>,
        #[serde(rename = "perRealm", default, skip_serializing_if = "Option::is_none")]
        pub per_realm: Option<bool>,
        #[serde(rename = "staleAfterMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub stale_after_ms: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "activeVersion", default, skip_serializing_if = "Option::is_none")]
        pub active_version: Option<String>,
        #[serde(rename = "previousVersion", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub previous_version: Option<Option<String>>,
        #[serde(rename = "publishedAt", default, skip_serializing_if = "Option::is_none")]
        pub published_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub provider: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub attribution: Option<Option<String>>,
        #[serde(rename = "attributionUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub attribution_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub versions: Option<Vec<Answer200DatasetsItemVersionsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FormatsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProvidersItemAccepted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(rename = "termsDigest", default, skip_serializing_if = "Option::is_none")]
        pub terms_digest: Option<String>,
        #[serde(rename = "termsText", default, skip_serializing_if = "Option::is_none")]
        pub terms_text: Option<String>,
        #[serde(rename = "acceptedBy", default, skip_serializing_if = "Option::is_none")]
        pub accepted_by: Option<String>,
        #[serde(rename = "acceptedVia", default, skip_serializing_if = "Option::is_none")]
        pub accepted_via: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deployment: Option<String>,
        #[serde(rename = "pageDigest", default, skip_serializing_if = "Option::is_none")]
        pub page_digest: Option<String>,
        #[serde(rename = "acceptedAt", default, skip_serializing_if = "Option::is_none")]
        pub accepted_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProvidersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub licence: Option<Option<String>>,
        #[serde(rename = "licenceName", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub licence_name: Option<Option<String>>,
        #[serde(rename = "licenceUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub licence_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub attribution: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub terms: Option<Option<String>>,
        #[serde(rename = "termsUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub terms_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub supported: Option<bool>,
        #[serde(rename = "noAcceptance", default, skip_serializing_if = "Option::is_none")]
        pub no_acceptance: Option<bool>,
        #[serde(rename = "termsDigest", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub terms_digest: Option<Option<String>>,
        #[serde(rename = "needsAcceptance", default, skip_serializing_if = "Option::is_none")]
        pub needs_acceptance: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<Answer200ProvidersItemAccepted>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub changed: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LookupListsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dataset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub category: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Lookup {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub prefix: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub geo: Option<sts_model_management_components_1::ChoiceOf32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asn: Option<sts_model_management_components_1::ChoiceOf32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lists: Option<Vec<Answer200LookupListsItem>>,
        /// The version of each dataset this was read from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub datasets: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributions: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesDataset>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthenticatorLookupModelStatusReportsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(rename = "effectiveDate", default, skip_serializing_if = "Option::is_none")]
        pub effective_date: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub comment: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthenticatorLookupModel {
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub description: Option<Option<String>>,
        #[serde(rename = "protocolFamily", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub protocol_family: Option<Option<String>>,
        #[serde(rename = "certificationLevel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub certification_level: Option<Option<String>>,
        #[serde(rename = "latestStatus", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub latest_status: Option<Option<String>>,
        #[serde(rename = "latestStatusAt", default, skip_serializing_if = "Option::is_none")]
        pub latest_status_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compromised: Option<bool>,
        #[serde(rename = "statusReports", default, skip_serializing_if = "Option::is_none")]
        pub status_reports: Option<Vec<Answer200AuthenticatorLookupModelStatusReportsItem>>,
        /// The FIDO Alliance's MDS3 metadata statement, kept as the BLOB carried
        /// it: its shape is the FIDO Metadata Statement specification's, and which
        /// of its optional members a statement has is the vendor's.
        #[serde(rename = "metadataStatement", default, skip_serializing_if = "Option::is_none")]
        pub metadata_statement: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthenticatorLookup {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub input: Option<String>,
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model: Option<Answer200AuthenticatorLookupModel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributions: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesDataset>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssessmentsRowsItemSignalsItemTerms {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<f64>,
        #[serde(rename = "signIns", default, skip_serializing_if = "Option::is_none")]
        pub sign_ins: Option<f64>,
        #[serde(rename = "userSignIns", default, skip_serializing_if = "Option::is_none")]
        pub user_sign_ins: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssessmentsRowsItemSignalsItemDevice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub via: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub own: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssessmentsRowsItemSignalsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub score: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub factor: Option<Option<f64>>,
        /// Per level of the model.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub factors: Option<Option<serde_json::Map<String, serde_json::Value>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub terms: Option<Answer200AssessmentsRowsItemSignalsItemTerms>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub evidence: Option<Option<String>>,
        #[serde(rename = "knownContext", default, skip_serializing_if = "Option::is_none")]
        pub known_context: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unknown: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub capped: Option<String>,
        #[serde(rename = "listsSetAside", default, skip_serializing_if = "Option::is_none")]
        pub lists_set_aside: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<Answer200AssessmentsRowsItemSignalsItemDevice>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssessmentsRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub phase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub door: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub username: Option<Option<String>>,
        #[serde(rename = "userHref", default, skip_serializing_if = "Option::is_none")]
        pub user_href: Option<String>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub session_id: Option<Option<String>>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_id: Option<Option<String>>,
        #[serde(rename = "addressPrefix", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub address_prefix: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asn: Option<f64>,
        #[serde(rename = "asOrg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub as_org: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub country: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subdivision: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub city: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub latitude: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub longitude: Option<Option<f64>>,
        #[serde(rename = "accuracyKm", default, skip_serializing_if = "Option::is_none")]
        pub accuracy_km: Option<f64>,
        #[serde(rename = "ipLists", default, skip_serializing_if = "Option::is_none")]
        pub ip_lists: Option<Vec<String>>,
        #[serde(rename = "uaHash", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ua_hash: Option<Option<String>>,
        #[serde(rename = "uaFamily", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ua_family: Option<Option<String>>,
        #[serde(rename = "uaOs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ua_os: Option<Option<String>>,
        #[serde(rename = "uaPlatform", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ua_platform: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub bot: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ja4: Option<Option<String>>,
        #[serde(rename = "credentialKind", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub credential_kind: Option<Option<String>>,
        #[serde(rename = "credentialHash", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub credential_hash: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub aaguid: Option<Option<String>>,
        #[serde(rename = "authenticatorCert", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub authenticator_cert: Option<Option<String>>,
        #[serde(rename = "backupEligible", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub backup_eligible: Option<Option<bool>>,
        #[serde(rename = "backupState", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub backup_state: Option<Option<bool>>,
        /// The version of each dataset read, and `stale` and `attributions` beside
        /// them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub datasets: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Vec<Answer200AssessmentsRowsItemSignalsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub score: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        /// True when the TLS stack is the only rise.
        #[serde(rename = "tlsOnly", default, skip_serializing_if = "Option::is_none")]
        pub tls_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub decision: Option<Option<String>>,
        #[serde(rename = "policyId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub feedback: Option<Option<String>>,
        #[serde(rename = "feedbackAt", default, skip_serializing_if = "Option::is_none")]
        pub feedback_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Assessments {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200AssessmentsRowsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SubjectsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub username: Option<Option<String>>,
        #[serde(rename = "userHref", default, skip_serializing_if = "Option::is_none")]
        pub user_href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub score: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(rename = "previousLevel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub previous_level: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
        #[serde(rename = "lastAssessment", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_assessment: Option<Option<String>>,
        #[serde(rename = "crossedAt", default, skip_serializing_if = "Option::is_none")]
        pub crossed_at: Option<f64>,
        #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<f64>,
        /// Each reaction taken, and the assessment that took it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub feedback: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SignalsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FailuresStore {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recording: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FailuresRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub door: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub username: Option<Option<String>>,
        #[serde(rename = "userHref", default, skip_serializing_if = "Option::is_none")]
        pub user_href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub prefix: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asn: Option<f64>,
        #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub error_code: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Failures {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<Answer200FailuresStore>,
        #[serde(rename = "windowDays", default, skip_serializing_if = "Option::is_none")]
        pub window_days: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offset: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200FailuresRowsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(rename = "realmOnly", default, skip_serializing_if = "Option::is_none")]
        pub realm_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<Answer200Store>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub directory: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub datasets: Option<Vec<Answer200DatasetsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub formats: Option<Vec<Answer200FormatsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub providers: Option<Vec<Answer200ProvidersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acceptances: Option<Vec<sts_model_management_components_4::WithIdProviderTermsDigest>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributions: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesDataset>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redistribution: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lookup: Option<Answer200Lookup>,
        #[serde(rename = "authenticatorLookup", default, skip_serializing_if = "Option::is_none")]
        pub authenticator_lookup: Option<Answer200AuthenticatorLookup>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessments: Option<Answer200Assessments>,
        #[serde(rename = "assessmentsPaging", default, skip_serializing_if = "Option::is_none")]
        pub assessments_paging: Option<sts_model_management_components_2::PageHowManyQueryParameter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subjects: Option<Vec<Answer200SubjectsItem>>,
        #[serde(rename = "subjectsPaging", default, skip_serializing_if = "Option::is_none")]
        pub subjects_paging: Option<sts_model_management_components_2::PageHowManyQueryParameter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Vec<Answer200SignalsItem>>,
        #[serde(rename = "assessmentsInDatabase", default, skip_serializing_if = "Option::is_none")]
        pub assessments_in_database: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failures: Option<Answer200Failures>,
        #[serde(rename = "failuresPaging", default, skip_serializing_if = "Option::is_none")]
        pub failures_paging: Option<sts_model_management_components_2::PageHowManyQueryParameter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsPageDrawsDescribedSame>,
    }
}

/// Accept a dataset provider's current terms
pub mod accept_risk_provider_terms {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/accept-terms";
    pub const OPERATION_ID: &str = "acceptRiskProviderTerms";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProvider {
        #[serde(rename = "dbip-lite")]
        DbipLite,
        #[serde(rename = "ipinfo-lite")]
        IpinfoLite,
        #[serde(rename = "tor-project")]
        TorProject,
        #[serde(rename = "firehol")]
        Firehol,
        #[serde(rename = "operator")]
        Operator,
        #[serde(rename = "fido-mds3")]
        FidoMds3,
        #[serde(rename = "google-android-attestation")]
        GoogleAndroidAttestation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub provider: BodyProvider,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Make a loaded version of a dataset the active one
pub mod activate_risk_dataset {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/activate";
    pub const OPERATION_ID: &str = "activateRiskDataset";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub dataset: BodyDataset,
        pub version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Remove a version: delete its rows
pub mod delete_risk_dataset_version {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/delete";
    pub const OPERATION_ID: &str = "deleteRiskDatasetVersion";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub dataset: BodyDataset,
        pub version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Import one version of a risk dataset, and activate it
pub mod import_risk_dataset {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/import";
    pub const OPERATION_ID: &str = "importRiskDataset";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyFormat {
        #[serde(rename = "dbip-city-csv")]
        DbipCityCsv,
        #[serde(rename = "dbip-country-csv")]
        DbipCountryCsv,
        #[serde(rename = "dbip-asn-csv")]
        DbipAsnCsv,
        #[serde(rename = "ipinfo-lite-csv")]
        IpinfoLiteCsv,
        #[serde(rename = "fido-mds3-jwt")]
        FidoMds3Jwt,
        #[serde(rename = "android-attestation-status-json")]
        AndroidAttestationStatusJson,
        #[serde(rename = "ip-list")]
        IpList,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProvider {
        #[serde(rename = "dbip-lite")]
        DbipLite,
        #[serde(rename = "ipinfo-lite")]
        IpinfoLite,
        #[serde(rename = "tor-project")]
        TorProject,
        #[serde(rename = "firehol")]
        Firehol,
        #[serde(rename = "operator")]
        Operator,
        #[serde(rename = "fido-mds3")]
        FidoMds3,
        #[serde(rename = "google-android-attestation")]
        GoogleAndroidAttestation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub dataset: BodyDataset,
        pub format: BodyFormat,
        pub content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        /// An ISO 8601 date.
        #[serde(rename = "publishedAt", default, skip_serializing_if = "Option::is_none")]
        pub published_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<BodyProvider>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub licence: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribution: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activate: Option<bool>,
        /// Accept the provider's current terms as part of this import. Without it,
        /// an import of a provider whose terms nobody has accepted is refused.
        #[serde(rename = "acceptTerms", default, skip_serializing_if = "Option::is_none")]
        pub accept_terms: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// The risk scoring system measured
pub mod get_risk_metrics {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/risk/metrics";
    pub const OPERATION_ID: &str = "getRiskMetrics";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryWindow {
        #[serde(rename = "1h")]
        V1h,
        #[serde(rename = "24h")]
        V24h,
        #[serde(rename = "7d")]
        V7d,
        #[serde(rename = "30d")]
        V30d,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub window: Option<QueryWindow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Thresholds {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub medium: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub high: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssessmentsFeedback {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub confirmed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub denied: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Assessments {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subjects: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bots: Option<f64>,
        #[serde(rename = "meanScore", default, skip_serializing_if = "Option::is_none")]
        pub mean_score: Option<f64>,
        #[serde(rename = "maxScore", default, skip_serializing_if = "Option::is_none")]
        pub max_score: Option<f64>,
        #[serde(rename = "byLevel", default, skip_serializing_if = "Option::is_none")]
        pub by_level: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byDoor", default, skip_serializing_if = "Option::is_none")]
        pub by_door: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byDecision", default, skip_serializing_if = "Option::is_none")]
        pub by_decision: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byPhase", default, skip_serializing_if = "Option::is_none")]
        pub by_phase: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byCountry", default, skip_serializing_if = "Option::is_none")]
        pub by_country: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byBand", default, skip_serializing_if = "Option::is_none")]
        pub by_band: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "bySignal", default, skip_serializing_if = "Option::is_none")]
        pub by_signal: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "bySignalLevel", default, skip_serializing_if = "Option::is_none")]
        pub by_signal_level: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "bySignalFeedback", default, skip_serializing_if = "Option::is_none")]
        pub by_signal_feedback: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "scoreQuantiles", default, skip_serializing_if = "Option::is_none")]
        pub score_quantiles: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub feedback: Option<Answer200AssessmentsFeedback>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub series: Option<Vec<serde_json::Map<String, serde_json::Value>>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CalibrationMinimums {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessments: Option<f64>,
        #[serde(rename = "answersPerSignal", default, skip_serializing_if = "Option::is_none")]
        pub answers_per_signal: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CalibrationThresholdsMedium {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub current: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub share: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub suggested: Option<Option<f64>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CalibrationThresholdsHigh {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub current: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub share: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub suggested: Option<Option<f64>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CalibrationThresholds {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub medium: Option<Answer200CalibrationThresholdsMedium>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub high: Option<Answer200CalibrationThresholdsHigh>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CalibrationSignalsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<f64>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fired: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub high: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub answered: Option<f64>,
        #[serde(rename = "notMe", default, skip_serializing_if = "Option::is_none")]
        pub not_me: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub suggested: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub advice: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Calibration {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessments: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub answered: Option<f64>,
        #[serde(rename = "notMeRate", default, skip_serializing_if = "Option::is_none")]
        pub not_me_rate: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub minimums: Option<Answer200CalibrationMinimums>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thresholds: Option<Answer200CalibrationThresholds>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Vec<Answer200CalibrationSignalsItem>>,
        #[serde(rename = "invalidFactors", default, skip_serializing_if = "Option::is_none")]
        pub invalid_factors: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SignalsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<f64>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fired: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProcessDurationMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub samples: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mean: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub p50: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub p95: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub p99: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProcessReactions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub taken: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub observed: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failed: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProcessRescore {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub runs: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sessions: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub raised: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProcessBreachedPasswords {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub screened: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub breached: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unanswered: Option<f64>,
        #[serde(rename = "fromCache", default, skip_serializing_if = "Option::is_none")]
        pub from_cache: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Process {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failed: Option<f64>,
        #[serde(rename = "durationMs", default, skip_serializing_if = "Option::is_none")]
        pub duration_ms: Option<Answer200ProcessDurationMs>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reactions: Option<Answer200ProcessReactions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rescore: Option<Answer200ProcessRescore>,
        #[serde(rename = "breachedPasswords", default, skip_serializing_if = "Option::is_none")]
        pub breached_passwords: Option<Answer200ProcessBreachedPasswords>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub window: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub windows: Option<Vec<String>>,
        #[serde(rename = "realmOnly", default, skip_serializing_if = "Option::is_none")]
        pub realm_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bands: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(rename = "windowMs", default, skip_serializing_if = "Option::is_none")]
        pub window_ms: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<f64>,
        #[serde(rename = "bucketMs", default, skip_serializing_if = "Option::is_none")]
        pub bucket_ms: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thresholds: Option<Answer200Thresholds>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessments: Option<Answer200Assessments>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub calibration: Option<Answer200Calibration>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub standings: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Vec<Answer200SignalsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub process: Option<Answer200Process>,
    }
}

/// Download a removed version again, and load it
pub mod reload_risk_dataset_version {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/reload";
    pub const OPERATION_ID: &str = "reloadRiskDatasetVersion";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub dataset: BodyDataset,
        pub version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Make the previous version of a dataset active again
pub mod rollback_risk_dataset {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/rollback";
    pub const OPERATION_ID: &str = "rollbackRiskDataset";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub dataset: BodyDataset,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Upload a risk dataset file, and import it
pub mod upload_risk_dataset {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/risk/upload";
    pub const OPERATION_ID: &str = "uploadRiskDataset";

    /// The body is not JSON (an upload): its bytes.
    pub type Body = Vec<u8>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryDataset {
        #[serde(rename = "geo.city")]
        GeoCity,
        #[serde(rename = "geo.country")]
        GeoCountry,
        #[serde(rename = "asn")]
        Asn,
        #[serde(rename = "iplist.tor-exit")]
        IplistTorExit,
        #[serde(rename = "iplist.reputation")]
        IplistReputation,
        #[serde(rename = "iplist.operator-deny")]
        IplistOperatorDeny,
        #[serde(rename = "iplist.operator-allow")]
        IplistOperatorAllow,
        #[serde(rename = "fido.mds3")]
        FidoMds3,
        #[serde(rename = "android.attestation-status")]
        AndroidAttestationStatus,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFormat {
        #[serde(rename = "dbip-city-csv")]
        DbipCityCsv,
        #[serde(rename = "dbip-country-csv")]
        DbipCountryCsv,
        #[serde(rename = "dbip-asn-csv")]
        DbipAsnCsv,
        #[serde(rename = "ipinfo-lite-csv")]
        IpinfoLiteCsv,
        #[serde(rename = "fido-mds3-jwt")]
        FidoMds3Jwt,
        #[serde(rename = "android-attestation-status-json")]
        AndroidAttestationStatusJson,
        #[serde(rename = "ip-list")]
        IpList,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryProvider {
        #[serde(rename = "dbip-lite")]
        DbipLite,
        #[serde(rename = "ipinfo-lite")]
        IpinfoLite,
        #[serde(rename = "tor-project")]
        TorProject,
        #[serde(rename = "firehol")]
        Firehol,
        #[serde(rename = "operator")]
        Operator,
        #[serde(rename = "fido-mds3")]
        FidoMds3,
        #[serde(rename = "google-android-attestation")]
        GoogleAndroidAttestation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryActivate {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryAcceptTerms {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
        #[serde(rename = "on")]
        On,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryOverrideSignature {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
        #[serde(rename = "on")]
        On,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub dataset: QueryDataset,
        pub format: QueryFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sha256: Option<String>,
        #[serde(rename = "publishedAt", default, skip_serializing_if = "Option::is_none")]
        pub published_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<QueryProvider>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub licence: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribution: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activate: Option<QueryActivate>,
        #[serde(rename = "acceptTerms", default, skip_serializing_if = "Option::is_none")]
        pub accept_terms: Option<QueryAcceptTerms>,
        #[serde(rename = "overrideSignature", default, skip_serializing_if = "Option::is_none")]
        pub override_signature: Option<QueryOverrideSignature>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors8;

    pub type Answer202 = sts_model_management_components_4::WithOkMessageErrors8;
}

/// Who holds a role, and what requires one
pub mod get_roles {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/roles";
    pub const OPERATION_ID: &str = "getRoles";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(rename = "rolesPage", default, skip_serializing_if = "Option::is_none")]
        pub roles_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "requiringPage", default, skip_serializing_if = "Option::is_none")]
        pub requiring_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200DefaultRequired {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Policy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub entry: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub enabled: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub effect: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<bool>,
        #[serde(rename = "readsRisk", default, skip_serializing_if = "Option::is_none")]
        pub reads_risk: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub template: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200BuiltInItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PermissionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub gated: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RequiringItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unknown: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub configured: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requiring: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unsatisfiable: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MemberKindsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationChoicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RoleMembershipMode {
        #[serde(rename = "static")]
        Static,
        #[serde(rename = "dynamic-selectable")]
        DynamicSelectable,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RoleSelection {
        #[serde(rename = "optional")]
        Optional,
        #[serde(rename = "required")]
        Required,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RoleOwnersV2Item {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200RoleOwners {
        V1(Vec<String>),
        V2(Vec<Answer200RoleOwnersV2Item>),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RoleRequiredByItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RoleEntry {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub origin: Option<String>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "modifiedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub modified_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub operational: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RoleOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub marked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protected: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasons: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Role {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "localName", default, skip_serializing_if = "Option::is_none")]
        pub local_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(rename = "displayName", default, skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub console: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub native: Option<bool>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<bool>,
        #[serde(rename = "memberTypes", default, skip_serializing_if = "Option::is_none")]
        pub member_types: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<String>>,
        #[serde(rename = "conferredBy", default, skip_serializing_if = "Option::is_none")]
        pub conferred_by: Option<Vec<String>>,
        #[serde(rename = "ownerProtected", default, skip_serializing_if = "Option::is_none")]
        pub owner_protected: Option<bool>,
        #[serde(rename = "membershipMode", default, skip_serializing_if = "Option::is_none")]
        pub membership_mode: Option<Answer200RoleMembershipMode>,
        #[serde(rename = "eligibilityPolicy", default, skip_serializing_if = "Option::is_none")]
        pub eligibility_policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selection: Option<Answer200RoleSelection>,
        #[serde(rename = "exclusiveGroup", default, skip_serializing_if = "Option::is_none")]
        pub exclusive_group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<Answer200RoleOwners>,
        #[serde(rename = "requiredBy", default, skip_serializing_if = "Option::is_none")]
        pub required_by: Option<Vec<Answer200RoleRequiredByItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub entry: Option<Answer200RoleEntry>,
        #[serde(rename = "maxOwners", default, skip_serializing_if = "Option::is_none")]
        pub max_owners: Option<f64>,
        #[serde(rename = "holderCount", default, skip_serializing_if = "Option::is_none")]
        pub holder_count: Option<f64>,
        #[serde(rename = "canWrite", default, skip_serializing_if = "Option::is_none")]
        pub can_write: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ownership: Option<Answer200RoleOwnership>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub container: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub storable: Option<bool>,
        #[serde(rename = "defaultRequired", default, skip_serializing_if = "Option::is_none")]
        pub default_required: Option<Answer200DefaultRequired>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<bool>,
        #[serde(rename = "claimName", default, skip_serializing_if = "Option::is_none")]
        pub claim_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub gated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200Policy>,
        #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
        pub built_in: Option<Vec<Answer200BuiltInItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<sts_model_management_components_3::WithDescriptionOkMessage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<Answer200PermissionsItem>>,
        #[serde(rename = "permissionIds", default, skip_serializing_if = "Option::is_none")]
        pub permission_ids: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requiring: Option<Vec<Answer200RequiringItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(rename = "requiringPaging", default, skip_serializing_if = "Option::is_none")]
        pub requiring_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shown: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub query: Option<Answer200Query>,
        #[serde(rename = "memberKinds", default, skip_serializing_if = "Option::is_none")]
        pub member_kinds: Option<Vec<Answer200MemberKindsItem>>,
        #[serde(rename = "issuanceKinds", default, skip_serializing_if = "Option::is_none")]
        pub issuance_kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue>,
        #[serde(rename = "shownRoles", default, skip_serializing_if = "Option::is_none")]
        pub shown_roles: Option<sts_model_management_components_3::WithDescriptionOkMessage>,
        #[serde(rename = "applicationChoices", default, skip_serializing_if = "Option::is_none")]
        pub application_choices: Option<Vec<Answer200ApplicationChoicesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<Answer200Role>,
    }
}

/// Let a client confer a role on everybody signing in through it
pub mod add_role_conferring_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/add-conferring-client";
    pub const OPERATION_ID: &str = "addRoleConferringClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The client_id of the application that confers it.
        pub client: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
    }

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Give somebody a role
pub mod add_role_member {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/add-member";
    pub const OPERATION_ID: &str = "addRoleMember";

    /// Which of the three lists the member goes in.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role being given.
        pub role: String,
        /// Which of the three lists the member goes in.
        pub kind: BodyKind,
        /// The person, group or application. Named `member` rather than `name` on
        /// purpose: `role` is the role's own name, and a body that confused the two
        /// would succeed and create something plausible.
        pub member: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors138;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Add one owner to a role
pub mod add_role_owner {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/add-owner";
    pub const OPERATION_ID: &str = "addRoleOwner";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The person or group to add.
        pub owner: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors140;
}

/// Let a role authorize a permission
pub mod add_role_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/add-permission";
    pub const OPERATION_ID: &str = "addRolePermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The permission identifier, base + name.
        pub permission: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors139;
}

/// Make a role
pub mod create_role {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/create-role";
    pub const OPERATION_ID: &str = "createRole";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMemberTypesItem {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "application")]
        Application,
    }

    /// How the role is held (#1072): `static`, the default, is membership as roles
    /// always had it; `dynamic-selectable` is a role with no members, offered at
    /// sign-in to each person its eligibility policy permits and held for that
    /// sign-in only if chosen. A console or native role cannot be dynamic.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMembershipMode {
        #[serde(rename = "static")]
        Static,
        #[serde(rename = "dynamic-selectable")]
        DynamicSelectable,
    }

    /// For a dynamic role (#1072): `optional`, the default, or `required`: a
    /// required role a person is eligible for is offered even when the sign-in
    /// page's box is unticked, and one must be chosen.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySelection {
        #[serde(rename = "optional")]
        Optional,
        #[serde(rename = "required")]
        Required,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role's name.
        pub role: String,
        /// What it is for, for the next person.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// The ONE application this role belongs to (#310), by its identifier. The
        /// role is registered as `<role>@<application>` — two applications may each
        /// have a `reader` — and a token or assertion for that application carries
        /// it as `<role>`, no other application's at all. Omit it for a realm-wide
        /// role, whose name may not contain `@`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        /// A name for people to read (#93). The role's name is still what a token
        /// carries; this is its label. Optional.
        #[serde(rename = "displayName", default, skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        /// Who may hold it (#93): `user` (people, directly or through a group) and
        /// `application` (an application as itself). Empty is both. A member of an
        /// excluded kind is refused, already held or added later; the two console
        /// roles cannot be restricted. Omitted, both.
        #[serde(rename = "memberTypes", default, skip_serializing_if = "Option::is_none")]
        pub member_types: Option<Vec<BodyMemberTypesItem>>,
        /// How the role is held (#1072): `static`, the default, is membership as
        /// roles always had it; `dynamic-selectable` is a role with no members,
        /// offered at sign-in to each person its eligibility policy permits and
        /// held for that sign-in only if chosen. A console or native role cannot be
        /// dynamic.
        #[serde(rename = "membershipMode", default, skip_serializing_if = "Option::is_none")]
        pub membership_mode: Option<BodyMembershipMode>,
        /// For a dynamic role (#1072): `optional`, the default, or `required`: a
        /// required role a person is eligible for is offered even when the sign-in
        /// page's box is unticked, and one must be chosen.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selection: Option<BodySelection>,
        /// For a dynamic role (#1072): a name shared by roles of which a sign-in
        /// may choose at most one. Omitted, none.
        #[serde(rename = "exclusiveGroup", default, skip_serializing_if = "Option::is_none")]
        pub exclusive_group: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }
}

/// Remove a role
pub mod delete_role {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/delete-role";
    pub const OPERATION_ID: &str = "deleteRole";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role to remove.
        pub role: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors137;
}

/// Change what a role says it is for, and who may hold it
pub mod describe_role {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/describe-role";
    pub const OPERATION_ID: &str = "describeRole";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMemberTypesItem {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The new description. An empty string clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A name for people to read (#93). The role's name is still what a token
        /// carries; this is its label. Omitted, it is kept; an empty string clears
        /// it.
        #[serde(rename = "displayName", default, skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        /// Who may hold it (#93): `user` (people, directly or through a group) and
        /// `application` (an application as itself). Empty is both. A member of an
        /// excluded kind is refused, already held or added later; the two console
        /// roles cannot be restricted. Omitted, they are kept.
        #[serde(rename = "memberTypes", default, skip_serializing_if = "Option::is_none")]
        pub member_types: Option<Vec<BodyMemberTypesItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }
}

/// Is this person eligible for this dynamic role?
pub mod test_role_eligibility {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/roles/eligibility";
    pub const OPERATION_ID: &str = "testRoleEligibility";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub amr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StatusMissing {
        #[serde(rename = "attributeId")]
        pub attribute_id: String,
        pub category: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Status {
        pub code: String,
        pub message: String,
        pub missing: Option<Answer200StatusMissing>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Asked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stage: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub acr: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub amr: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub answered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub application: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub eligible: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub code: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub decision: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy: Option<Option<String>>,
        #[serde(rename = "policyId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_id: Option<Option<String>>,
        /// The XACML response's Status: its code and message, and the attribute a
        /// MustBePresent designator found missing, where there was one.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub status: Option<Option<Answer200Status>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applicable: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<Answer200Asked>,
    }
}

/// What a role may be created with, and which of it is required
pub mod get_new_role_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/roles/new";
    pub const OPERATION_ID: &str = "getNewRoleForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewRoleForm;
}

/// Would this be issued?
pub mod preview_role_issuance {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/roles/preview";
    pub const OPERATION_ID: &str = "previewRoleIssuance";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QuerySubjectKind {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryKind {
        #[serde(rename = "start-session")]
        StartSession,
        #[serde(rename = "issue-access-token")]
        IssueAccessToken,
        #[serde(rename = "issue-id-token")]
        IssueIdToken,
        #[serde(rename = "issue-refresh-token")]
        IssueRefreshToken,
        #[serde(rename = "issue-authorization-code")]
        IssueAuthorizationCode,
        #[serde(rename = "issue-saml-assertion")]
        IssueSamlAssertion,
        #[serde(rename = "issue-wsfed-token")]
        IssueWsfedToken,
        #[serde(rename = "issue-wstrust-token")]
        IssueWstrustToken,
        #[serde(rename = "issue-kerberos-ticket")]
        IssueKerberosTicket,
        #[serde(rename = "issue-certificate")]
        IssueCertificate,
        #[serde(rename = "create-account")]
        CreateAccount,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "subjectKind", default, skip_serializing_if = "Option::is_none")]
        pub subject_kind: Option<QuerySubjectKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<QueryKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Asked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "subjectKind", default, skip_serializing_if = "Option::is_none")]
        pub subject_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
    }

    /// The status code (XACML 3.0 section B.8).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200StatusCode {
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:status:ok")]
        UrnOasisNamesTcXacml10StatusOk,
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute")]
        UrnOasisNamesTcXacml10StatusMissingAttribute,
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:status:syntax-error")]
        UrnOasisNamesTcXacml10StatusSyntaxError,
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:status:processing-error")]
        UrnOasisNamesTcXacml10StatusProcessingError,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Status {
        /// The status code (XACML 3.0 section B.8).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<Answer200StatusCode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        /// An XACML StatusDetail (XACML 3.0 section 5.59) as the PDP attached it:
        /// what the failure that ended the evaluation carried, whose shape is that
        /// failure's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Risk {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub observed: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Device {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refusal: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProtocolRefused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub declared: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub families: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Mechanism {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub satisfied: Option<Vec<String>>,
        #[serde(rename = "secondFactor", default, skip_serializing_if = "Option::is_none")]
        pub second_factor: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ScopesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decision: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Transfer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verdict: Option<String>,
        #[serde(rename = "decidedBy", default, skip_serializing_if = "Option::is_none")]
        pub decided_by: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Passkey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verdict: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(rename = "decidedBy", default, skip_serializing_if = "Option::is_none")]
        pub decided_by: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub answered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub available: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<Answer200Asked>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decision: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        /// The XACML response's `Status` element as this service's PDP wrote it
        /// (XACML 3.0 section 5.57), on a refusal: its code, its message, and its
        /// detail.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub status: Option<Option<Answer200Status>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub risk: Option<Answer200Risk>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<Answer200Device>,
        #[serde(rename = "protocolRefused", default, skip_serializing_if = "Option::is_none")]
        pub protocol_refused: Option<Answer200ProtocolRefused>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanism: Option<Answer200Mechanism>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<Answer200ScopesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transfer: Option<Answer200Transfer>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub passkey: Option<Answer200Passkey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deferred: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exchange: Option<sts_model_management_components_2::ExchangePerRightVerdictRole>,
        #[serde(rename = "gnapRights", default, skip_serializing_if = "Option::is_none")]
        pub gnap_rights: Option<Vec<sts_model_management_components_2::ExchangePerRightVerdictRole>>,
    }
}

/// Stop a client conferring a role
pub mod remove_role_conferring_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/remove-conferring-client";
    pub const OPERATION_ID: &str = "removeRoleConferringClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role. A role created in this realm, not one of the built-in roles
        /// (EVERYBODY, ALL_AUTHENTICATED_USERS, ALL_UNAUTHENTICATED_USERS,
        /// ALL_APPLICATIONS, ...), which no client can confer.
        pub role: String,
        /// The client_id to take off.
        pub client: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
    }
}

/// Take a role away
pub mod remove_role_member {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/remove-member";
    pub const OPERATION_ID: &str = "removeRoleMember";

    /// Which list to remove it from.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role being taken away.
        pub role: String,
        /// Which list to remove it from.
        pub kind: BodyKind,
        /// The person, group or application.
        pub member: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors138;
}

/// Take one owner off a role
pub mod remove_role_owner {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/remove-owner";
    pub const OPERATION_ID: &str = "removeRoleOwner";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The owner's DN.
        pub owner: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors140;
}

/// Stop a role authorizing a permission
pub mod remove_role_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/remove-permission";
    pub const OPERATION_ID: &str = "removeRolePermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// The permission identifier.
        pub permission: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors139;
}

/// Set a dynamic role's eligibility policy
pub mod set_role_eligibility_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/set-eligibility-policy";
    pub const OPERATION_ID: &str = "setRoleEligibilityPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The dynamic role.
        pub role: String,
        /// The policy as XACML 3.0 XML.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
        /// The policy as ALFA, compiled to XACML XML before it is stored.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alfa: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::RoleEligibilityPolicyAnswer;
}

/// Make a role static or dynamic selectable
pub mod set_role_membership_mode {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/set-membership-mode";
    pub const OPERATION_ID: &str = "setRoleMembershipMode";

    /// `static` or `dynamic-selectable`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMode {
        #[serde(rename = "static")]
        Static,
        #[serde(rename = "dynamic-selectable")]
        DynamicSelectable,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// `static` or `dynamic-selectable`.
        pub mode: BodyMode,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::RoleDynamicAnswer;
}

/// Set how a dynamic role is chosen
pub mod set_role_selection {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/roles/set-selection";
    pub const OPERATION_ID: &str = "setRoleSelection";

    /// `optional` or `required`. Omitted, kept.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySelection {
        #[serde(rename = "optional")]
        Optional,
        #[serde(rename = "required")]
        Required,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The role.
        pub role: String,
        /// `optional` or `required`. Omitted, kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selection: Option<BodySelection>,
        /// The exclusive group's name; empty clears it. Omitted, kept.
        #[serde(rename = "exclusiveGroup", default, skip_serializing_if = "Option::is_none")]
        pub exclusive_group: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::RoleDynamicAnswer;
}

/// How long an issued assertion is valid, and the clock skew written into it
pub mod get_saml_assertions {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/saml-assertions";
    pub const OPERATION_ID: &str = "getSamlAssertions";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Assertions {
        #[serde(rename = "saml2LifetimeMin", default, skip_serializing_if = "Option::is_none")]
        pub saml2_lifetime_min: Option<f64>,
        #[serde(rename = "saml11LifetimeMin", default, skip_serializing_if = "Option::is_none")]
        pub saml11_lifetime_min: Option<f64>,
        #[serde(rename = "clockSkewS", default, skip_serializing_if = "Option::is_none")]
        pub clock_skew_s: Option<f64>,
        #[serde(rename = "saml2WindowS", default, skip_serializing_if = "Option::is_none")]
        pub saml2_window_s: Option<f64>,
        #[serde(rename = "saml11WindowS", default, skip_serializing_if = "Option::is_none")]
        pub saml11_window_s: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PerApplicationItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssertionsIssuedByKindItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub valid: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<f64>,
        #[serde(rename = "noExpiry", default, skip_serializing_if = "Option::is_none")]
        pub no_expiry: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AssertionsIssued {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub forgotten: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cap: Option<f64>,
        #[serde(rename = "byKind", default, skip_serializing_if = "Option::is_none")]
        pub by_kind: Option<Vec<Answer200AssertionsIssuedByKindItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Context {
        #[serde(rename = "configFile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub config_file: Option<Option<String>>,
        #[serde(rename = "defaultsFile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub defaults_file: Option<Option<String>>,
        #[serde(rename = "persistsAppconfig", default, skip_serializing_if = "Option::is_none")]
        pub persists_appconfig: Option<bool>,
        #[serde(rename = "persistsRealms", default, skip_serializing_if = "Option::is_none")]
        pub persists_realms: Option<bool>,
        #[serde(rename = "persistenceMode", default, skip_serializing_if = "Option::is_none")]
        pub persistence_mode: Option<String>,
        #[serde(rename = "inRealm", default, skip_serializing_if = "Option::is_none")]
        pub in_realm: Option<bool>,
        #[serde(rename = "realmId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub realm_id: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unit: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kind: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assertions: Option<Answer200Assertions>,
        #[serde(rename = "perApplication", default, skip_serializing_if = "Option::is_none")]
        pub per_application: Option<Vec<Answer200PerApplicationItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::WithGroupSettingsConfigFile3>,
        #[serde(rename = "assertionsIssued", default, skip_serializing_if = "Option::is_none")]
        pub assertions_issued: Option<Answer200AssertionsIssued>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub now: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub context: Option<Answer200Context>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200RowsItem>>,
        /// Each setting in seconds, by key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub seconds: Option<serde_json::Map<String, serde_json::Value>>,
    }
}

/// Put the SAML assertion settings back
pub mod reset_saml_assertions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml-assertions/defaults";
    pub const OPERATION_ID: &str = "resetSamlAssertions";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors72;
}

/// Set one or more of the SAML assertion settings
pub mod set_saml_assertions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml-assertions/set";
    pub const OPERATION_ID: &str = "setSamlAssertions";

    /// Encryption algorithm
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySaml2EncryptionAlgorithm {
        #[serde(rename = "aes256-gcm")]
        Aes256Gcm,
        #[serde(rename = "aes128-gcm")]
        Aes128Gcm,
        #[serde(rename = "aes256-cbc")]
        Aes256Cbc,
        #[serde(rename = "aes128-cbc")]
        Aes128Cbc,
    }

    /// Key transport algorithm
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySaml2KeyTransportAlgorithm {
        #[serde(rename = "rsa-oaep-mgf1p")]
        RsaOaepMgf1p,
        #[serde(rename = "rsa-oaep")]
        RsaOaep,
        #[serde(rename = "rsa-1_5")]
        Rsa15,
    }

    /// One property per setting, named by its dot path, BUILT from the list this
    /// action refuses against rather than typed here — it named three of them for
    /// months while the action accepted sixteen. The lifetimes are in MINUTES and
    /// the skew and the artifact lifetimes are in SECONDS; each row of the GET
    /// carries its own unit and bounds.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Assertion lifetime (minutes)
        #[serde(rename = "saml2.assertionLifetimeMin", default, skip_serializing_if = "Option::is_none")]
        pub saml2_assertion_lifetime_min: Option<i64>,
        /// Sign the assertion
        #[serde(rename = "saml2.signAssertion", default, skip_serializing_if = "Option::is_none")]
        pub saml2_sign_assertion: Option<bool>,
        /// Sign the response
        #[serde(rename = "saml2.signResponse", default, skip_serializing_if = "Option::is_none")]
        pub saml2_sign_response: Option<bool>,
        /// Default NameID format
        #[serde(rename = "saml2.nameIdFormat", default, skip_serializing_if = "Option::is_none")]
        pub saml2_name_id_format: Option<String>,
        /// Artifact lifetime (seconds)
        #[serde(rename = "saml2.artifactTtlS", default, skip_serializing_if = "Option::is_none")]
        pub saml2_artifact_ttl_s: Option<i64>,
        /// Encrypt the assertion
        #[serde(rename = "saml2.encryptAssertion", default, skip_serializing_if = "Option::is_none")]
        pub saml2_encrypt_assertion: Option<bool>,
        /// Encryption algorithm
        #[serde(rename = "saml2.encryptionAlgorithm", default, skip_serializing_if = "Option::is_none")]
        pub saml2_encryption_algorithm: Option<BodySaml2EncryptionAlgorithm>,
        /// Key transport algorithm
        #[serde(rename = "saml2.keyTransportAlgorithm", default, skip_serializing_if = "Option::is_none")]
        pub saml2_key_transport_algorithm: Option<BodySaml2KeyTransportAlgorithm>,
        /// Encrypt the NameID in a LogoutRequest
        #[serde(rename = "saml2.encryptLogoutNameId", default, skip_serializing_if = "Option::is_none")]
        pub saml2_encrypt_logout_name_id: Option<bool>,
        /// Assertion lifetime (minutes)
        #[serde(rename = "saml11.assertionLifetimeMin", default, skip_serializing_if = "Option::is_none")]
        pub saml11_assertion_lifetime_min: Option<i64>,
        /// Sign the assertion
        #[serde(rename = "saml11.signAssertion", default, skip_serializing_if = "Option::is_none")]
        pub saml11_sign_assertion: Option<bool>,
        /// Sign the response
        #[serde(rename = "saml11.signResponse", default, skip_serializing_if = "Option::is_none")]
        pub saml11_sign_response: Option<bool>,
        /// Default NameIdentifier format
        #[serde(rename = "saml11.nameIdFormat", default, skip_serializing_if = "Option::is_none")]
        pub saml11_name_id_format: Option<String>,
        /// Artifact lifetime (seconds)
        #[serde(rename = "saml11.artifactTtlS", default, skip_serializing_if = "Option::is_none")]
        pub saml11_artifact_ttl_s: Option<i64>,
        /// Assertion lifetime (minutes)
        #[serde(rename = "wsfed.assertionLifetimeMin", default, skip_serializing_if = "Option::is_none")]
        pub wsfed_assertion_lifetime_min: Option<i64>,
        /// Assertion clock skew (s)
        #[serde(rename = "saml.clockSkewS", default, skip_serializing_if = "Option::is_none")]
        pub saml_clock_skew_s: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors72;
}

/// The SAML applications a sign-in may be started here for, with each one's
/// link
pub mod get_saml_idp_initiated_applications {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/saml-idp-initiated";
    pub const OPERATION_ID: &str = "getSamlIdpInitiatedApplications";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "idpInitiatedPage", default, skip_serializing_if = "Option::is_none")]
        pub idp_initiated_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IdpInitiatedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(rename = "launchUrl", default, skip_serializing_if = "Option::is_none")]
        pub launch_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub endpoint: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmSwitchesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(rename = "idpInitiated", default, skip_serializing_if = "Option::is_none")]
        pub idp_initiated: Option<Vec<Answer200IdpInitiatedItem>>,
        #[serde(rename = "idpInitiatedPaging", default, skip_serializing_if = "Option::is_none")]
        pub idp_initiated_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(rename = "realmSwitches", default, skip_serializing_if = "Option::is_none")]
        pub realm_switches: Option<Vec<Answer200RealmSwitchesItem>>,
    }
}

/// Every SAML 1.1 relying party, and the endpoints each is configured from
pub mod get_saml11_relying_parties {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/saml11";
    pub const OPERATION_ID: &str = "getSaml11RelyingParties";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RelyingPartiesItem {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sessions: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<f64>,
        #[serde(rename = "firstSeen", default, skip_serializing_if = "Option::is_none")]
        pub first_seen: Option<String>,
        #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
        pub last_seen: Option<String>,
        #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
        pub assertion_consumer_services: Option<Vec<String>>,
        #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
        pub name_id_formats: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub slug: Option<Option<String>>,
        #[serde(rename = "idpProviderId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub idp_provider_id: Option<Option<String>>,
        #[serde(rename = "metadataUrl", default, skip_serializing_if = "Option::is_none")]
        pub metadata_url: Option<String>,
        #[serde(rename = "ssoUrl", default, skip_serializing_if = "Option::is_none")]
        pub sso_url: Option<String>,
        #[serde(rename = "responderUrl", default, skip_serializing_if = "Option::is_none")]
        pub responder_url: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(rename = "relyingParties", default, skip_serializing_if = "Option::is_none")]
        pub relying_parties: Option<Vec<Answer200RelyingPartiesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage3>,
        #[serde(rename = "unscopedMetadata", default, skip_serializing_if = "Option::is_none")]
        pub unscoped_metadata: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_4::WithPageGroupsSettingCount2>,
        #[serde(rename = "artifactsAwaitingResolution", default, skip_serializing_if = "Option::is_none")]
        pub artifacts_awaiting_resolution: Option<f64>,
        #[serde(rename = "assertionsHeldByReference", default, skip_serializing_if = "Option::is_none")]
        pub assertions_held_by_reference: Option<f64>,
        #[serde(rename = "flowsHeldForSignIn", default, skip_serializing_if = "Option::is_none")]
        pub flows_held_for_sign_in: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
        #[serde(rename = "identifierLooksGuessed", default, skip_serializing_if = "Option::is_none")]
        pub identifier_looks_guessed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<f64>,
        #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
        pub assertion_consumer_services: Option<Vec<String>>,
        #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
        pub name_id_formats: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub slug: Option<Option<String>>,
        #[serde(rename = "idpProviderId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub idp_provider_id: Option<Option<String>>,
        #[serde(rename = "metadataUrl", default, skip_serializing_if = "Option::is_none")]
        pub metadata_url: Option<String>,
        #[serde(rename = "ssoUrl", default, skip_serializing_if = "Option::is_none")]
        pub sso_url: Option<String>,
        #[serde(rename = "responderUrl", default, skip_serializing_if = "Option::is_none")]
        pub responder_url: Option<String>,
    }
}

/// Register a relying party and its assertion consumer
pub mod register_saml11_relying_party {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml11/register";
    pub const OPERATION_ID: &str = "registerSaml11RelyingParty";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The relying party's identifier.
        pub rp: String,
        /// The assertion consumer service URL registered on the relying party.
        pub shire: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Every SAML 2.0 service provider, and the endpoints each is configured from
pub mod get_saml2_service_providers {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/saml2";
    pub const OPERATION_ID: &str = "getSaml2ServiceProviders";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "mdqRefusedPage", default, skip_serializing_if = "Option::is_none")]
        pub mdq_refused_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ServiceProvidersItem {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sessions: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<f64>,
        #[serde(rename = "firstSeen", default, skip_serializing_if = "Option::is_none")]
        pub first_seen: Option<String>,
        #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
        pub last_seen: Option<String>,
        #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
        pub assertion_consumer_services: Option<Vec<String>>,
        #[serde(rename = "singleLogoutServices", default, skip_serializing_if = "Option::is_none")]
        pub single_logout_services: Option<Vec<String>>,
        #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
        pub name_id_formats: Option<Vec<String>>,
        #[serde(rename = "responseBindings", default, skip_serializing_if = "Option::is_none")]
        pub response_bindings: Option<Vec<String>>,
        #[serde(rename = "lastRequestSigned", default, skip_serializing_if = "Option::is_none")]
        pub last_request_signed: Option<bool>,
        #[serde(rename = "lastRequestVerification", default, skip_serializing_if = "Option::is_none")]
        pub last_request_verification: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub slug: Option<Option<String>>,
        #[serde(rename = "idpEntityId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub idp_entity_id: Option<Option<String>>,
        #[serde(rename = "metadataUrl", default, skip_serializing_if = "Option::is_none")]
        pub metadata_url: Option<String>,
        #[serde(rename = "ssoUrl", default, skip_serializing_if = "Option::is_none")]
        pub sso_url: Option<String>,
        #[serde(rename = "sloUrl", default, skip_serializing_if = "Option::is_none")]
        pub slo_url: Option<String>,
        #[serde(rename = "arsUrl", default, skip_serializing_if = "Option::is_none")]
        pub ars_url: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MdqRefusedItem {
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub first_at: Option<Option<String>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200XmlRsaGrandfatheredKeysItemPartnersItemKind {
        #[serde(rename = "application")]
        Application,
        #[serde(rename = "federation")]
        Federation,
        #[serde(rename = "anchor")]
        Anchor,
        #[serde(rename = "person")]
        Person,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200XmlRsaGrandfatheredKeysItemPartnersItem {
        pub kind: Answer200XmlRsaGrandfatheredKeysItemPartnersItemKind,
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200XmlRsaGrandfatheredKeysItem {
        pub thumbprint: String,
        pub bits: f64,
        pub partners: Vec<Answer200XmlRsaGrandfatheredKeysItemPartnersItem>,
        #[serde(rename = "exemptValue")]
        pub exempt_value: String,
    }

    /// The RSA keys under saml.xmlSignatureMinRsaBits that were registered in this
    /// realm before 1.2.0 and keep verifying XML signatures through 1.2.x (#2404):
    /// when they were recorded (empty until the upgrade step ran), whether
    /// saml.xmlSignatureRsaHonourGrandfathered is on, and each configured key (an
    /// application, a federation relationship or a SAML metadata trust anchor) with
    /// the partners that registered it and `exemptValue`, the entry to add to
    /// saml.xmlSignatureRsaExemptKeys to keep it after 1.2.x; `people` counts the
    /// people whose stored certificates were grandfathered in this cell, who are
    /// not named here.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200XmlRsaGrandfathered {
        #[serde(rename = "recordedAt")]
        pub recorded_at: String,
        pub honoured: bool,
        pub keys: Vec<Answer200XmlRsaGrandfatheredKeysItem>,
        pub people: f64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LastRequestVerification {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub binding: Option<String>,
        #[serde(rename = "signatureMethod", default, skip_serializing_if = "Option::is_none")]
        pub signature_method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub weak: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SignedRequestsRequired {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MetadataRefresh {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub last_attempt_at: Option<String>,
        #[serde(rename = "lastSuccessAt", default, skip_serializing_if = "Option::is_none")]
        pub last_success_at: Option<String>,
        #[serde(rename = "failingSince", default, skip_serializing_if = "Option::is_none")]
        pub failing_since: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failures: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MetadataAssertionConsumerServicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub index: Option<String>,
        #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub is_default: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub binding: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub location: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MetadataSingleLogoutServicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub binding: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub location: Option<String>,
        #[serde(rename = "responseLocation", default, skip_serializing_if = "Option::is_none")]
        pub response_location: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Metadata {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "stateWhy", default, skip_serializing_if = "Option::is_none")]
        pub state_why: Option<String>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<String>,
        #[serde(rename = "staleAt", default, skip_serializing_if = "Option::is_none")]
        pub stale_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refreshable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh: Option<Answer200MetadataRefresh>,
        #[serde(rename = "refresherEnabled", default, skip_serializing_if = "Option::is_none")]
        pub refresher_enabled: Option<bool>,
        #[serde(rename = "refresherRunning", default, skip_serializing_if = "Option::is_none")]
        pub refresher_running: Option<bool>,
        #[serde(rename = "trustAnchors", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors: Option<f64>,
        #[serde(rename = "trustAnchorProblems", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchor_problems: Option<Vec<String>>,
        #[serde(rename = "mdqUrl", default, skip_serializing_if = "Option::is_none")]
        pub mdq_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub consumed: Option<bool>,
        #[serde(rename = "consumedAt", default, skip_serializing_if = "Option::is_none")]
        pub consumed_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub how: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signature: Option<String>,
        #[serde(rename = "signingCertificateConfigured", default, skip_serializing_if = "Option::is_none")]
        pub signing_certificate_configured: Option<bool>,
        #[serde(rename = "validUntil", default, skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(rename = "cacheDuration", default, skip_serializing_if = "Option::is_none")]
        pub cache_duration: Option<String>,
        #[serde(rename = "authnRequestsSigned", default, skip_serializing_if = "Option::is_none")]
        pub authn_requests_signed: Option<bool>,
        #[serde(rename = "wantAssertionsSigned", default, skip_serializing_if = "Option::is_none")]
        pub want_assertions_signed: Option<bool>,
        #[serde(rename = "wantAssertionsEncrypted", default, skip_serializing_if = "Option::is_none")]
        pub want_assertions_encrypted: Option<bool>,
        #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
        pub name_id_formats: Option<Vec<String>>,
        #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
        pub assertion_consumer_services: Option<Vec<Answer200MetadataAssertionConsumerServicesItem>>,
        #[serde(rename = "singleLogoutServices", default, skip_serializing_if = "Option::is_none")]
        pub single_logout_services: Option<Vec<Answer200MetadataSingleLogoutServicesItem>>,
        #[serde(rename = "encryptionCertificate", default, skip_serializing_if = "Option::is_none")]
        pub encryption_certificate: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(rename = "serviceProviders", default, skip_serializing_if = "Option::is_none")]
        pub service_providers: Option<Vec<Answer200ServiceProvidersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage3>,
        #[serde(rename = "unscopedMetadata", default, skip_serializing_if = "Option::is_none")]
        pub unscoped_metadata: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_4::WithPageGroupsSettingCount2>,
        #[serde(rename = "artifactsAwaitingResolution", default, skip_serializing_if = "Option::is_none")]
        pub artifacts_awaiting_resolution: Option<f64>,
        #[serde(rename = "requestsHeldForSignIn", default, skip_serializing_if = "Option::is_none")]
        pub requests_held_for_sign_in: Option<f64>,
        #[serde(rename = "mdqRefused", default, skip_serializing_if = "Option::is_none")]
        pub mdq_refused: Option<Vec<Answer200MdqRefusedItem>>,
        #[serde(rename = "mdqRefusedPaging", default, skip_serializing_if = "Option::is_none")]
        pub mdq_refused_paging: Option<sts_model_management_components_4::WithPagePagesPerPage3>,
        /// The RSA keys under saml.xmlSignatureMinRsaBits that were registered in
        /// this realm before 1.2.0 and keep verifying XML signatures through 1.2.x
        /// (#2404): when they were recorded (empty until the upgrade step ran),
        /// whether saml.xmlSignatureRsaHonourGrandfathered is on, and each
        /// configured key (an application, a federation relationship or a SAML
        /// metadata trust anchor) with the partners that registered it and
        /// `exemptValue`, the entry to add to saml.xmlSignatureRsaExemptKeys to
        /// keep it after 1.2.x; `people` counts the people whose stored
        /// certificates were grandfathered in this cell, who are not named here.
        #[serde(rename = "xmlRsaGrandfathered", default, skip_serializing_if = "Option::is_none")]
        pub xml_rsa_grandfathered: Option<Answer200XmlRsaGrandfathered>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<f64>,
        #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
        pub assertion_consumer_services: Option<Vec<String>>,
        #[serde(rename = "singleLogoutServices", default, skip_serializing_if = "Option::is_none")]
        pub single_logout_services: Option<Vec<String>>,
        #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
        pub name_id_formats: Option<Vec<String>>,
        #[serde(rename = "responseBindings", default, skip_serializing_if = "Option::is_none")]
        pub response_bindings: Option<Vec<String>>,
        #[serde(rename = "lastRequestSigned", default, skip_serializing_if = "Option::is_none")]
        pub last_request_signed: Option<bool>,
        #[serde(rename = "lastRequestVerification", default, skip_serializing_if = "Option::is_none")]
        pub last_request_verification: Option<Answer200LastRequestVerification>,
        #[serde(rename = "signingCertificate", default, skip_serializing_if = "Option::is_none")]
        pub signing_certificate: Option<String>,
        #[serde(rename = "signingCertificates", default, skip_serializing_if = "Option::is_none")]
        pub signing_certificates: Option<Vec<String>>,
        #[serde(rename = "observedSigningCertificate", default, skip_serializing_if = "Option::is_none")]
        pub observed_signing_certificate: Option<String>,
        #[serde(rename = "signedRequestsRequired", default, skip_serializing_if = "Option::is_none")]
        pub signed_requests_required: Option<Answer200SignedRequestsRequired>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub metadata: Option<Answer200Metadata>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub slug: Option<Option<String>>,
        #[serde(rename = "idpEntityId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub idp_entity_id: Option<Option<String>>,
        #[serde(rename = "metadataUrl", default, skip_serializing_if = "Option::is_none")]
        pub metadata_url: Option<String>,
        #[serde(rename = "ssoUrl", default, skip_serializing_if = "Option::is_none")]
        pub sso_url: Option<String>,
        #[serde(rename = "sloUrl", default, skip_serializing_if = "Option::is_none")]
        pub slo_url: Option<String>,
        #[serde(rename = "arsUrl", default, skip_serializing_if = "Option::is_none")]
        pub ars_url: Option<String>,
    }
}

/// Trust the certificate a signed request carried
pub mod confirm_saml2_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/confirm-signing-certificate";
    pub const OPERATION_ID: &str = "confirmSaml2SigningCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Discard the certificate a signed request carried
pub mod discard_saml2_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/discard-signing-certificate";
    pub const OPERATION_ID: &str = "discardSaml2SigningCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Import a service provider from the MDQ responder
pub mod import_saml2_metadata_from_mdq {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/mdq-import";
    pub const OPERATION_ID: &str = "importSaml2MetadataFromMdq";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors83;
}

/// Fetch a service provider's metadata again, now
pub mod refresh_saml2_metadata {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/refresh-metadata";
    pub const OPERATION_ID: &str = "refreshSaml2Metadata";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors83;
}

/// Register a service provider by entityID
pub mod register_saml2_service_provider {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/register";
    pub const OPERATION_ID: &str = "registerSaml2ServiceProvider";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service provider's entityID.
        pub sp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Take a logout return address off a service provider
pub mod remove_saml2_logout_service {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/remove-logout-service";
    pub const OPERATION_ID: &str = "removeSaml2LogoutService";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
        /// The exact value to remove.
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Take one registered signing certificate off a service provider
pub mod remove_saml2_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/remove-signing-certificate";
    pub const OPERATION_ID: &str = "removeSaml2SigningCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
        /// The certificate to remove.
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Declare where this service provider's LogoutResponse goes
pub mod add_saml2_logout_service {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/set-logout-service";
    pub const OPERATION_ID: &str = "addSaml2LogoutService";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service provider's entityID.
        pub sp: String,
        /// An absolute URL.
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Require this service provider's metadata to be signed with one key
pub mod set_saml2_metadata_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/set-metadata-signing-certificate";
    pub const OPERATION_ID: &str = "setSaml2MetadataSigningCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
        /// Base64 DER or PEM; empty clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Replace the certificates this service provider's signatures are verified
/// against
pub mod set_saml2_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/set-signing-certificate";
    pub const OPERATION_ID: &str = "setSaml2SigningCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub sp: String,
        /// Base64 DER or PEM; empty clears the list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors82;
}

/// Consume a service provider's metadata document
pub mod upload_saml2_metadata {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/saml2/upload-metadata";
    pub const OPERATION_ID: &str = "uploadSaml2Metadata";

    /// The declared SAML family selected in the application configuration. When
    /// omitted, SAML 1.1 is selected only for an application declared for SAML 1.1
    /// alone.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyFamily {
        #[serde(rename = "saml2")]
        Saml2,
        #[serde(rename = "saml11")]
        Saml11,
    }

    /// An uploaded metadata file, decoded as text by the static console.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyFile {
        /// The uploaded file name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The uploaded metadata document.
        pub text: String,
    }

    /// The document must not be blank: `document` or `file.text` must hold the
    /// metadata XML (`document` is used when both are given and non-blank).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service provider's entityID — which the document must name.
        pub sp: String,
        /// The declared SAML family selected in the application configuration. When
        /// omitted, SAML 1.1 is selected only for an application declared for SAML
        /// 1.1 alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<BodyFamily>,
        /// The metadata document, as XML.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
        /// An uploaded metadata file, decoded as text by the static console.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub file: Option<BodyFile>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors83;
}

/// The SCEP server: endpoints, Issuing CA, RA certificate, profiles,
/// challenges, host names, certificates, settings
pub mod get_scep {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/scep";
    pub const OPERATION_ID: &str = "getScep";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "certificatesPage", default, skip_serializing_if = "Option::is_none")]
        pub certificates_page: Option<i64>,
        #[serde(rename = "credentialsPage", default, skip_serializing_if = "Option::is_none")]
        pub credentials_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Endpoints {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scep: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cgi: Option<String>,
        #[serde(rename = "getCaCaps", default, skip_serializing_if = "Option::is_none")]
        pub get_ca_caps: Option<String>,
        #[serde(rename = "getCaCert", default, skip_serializing_if = "Option::is_none")]
        pub get_ca_cert: Option<String>,
        #[serde(rename = "pkiOperation", default, skip_serializing_if = "Option::is_none")]
        pub pki_operation: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Algorithms {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub digests: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signatures: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<Vec<String>>,
        #[serde(rename = "keyTransports", default, skip_serializing_if = "Option::is_none")]
        pub key_transports: Option<Vec<String>>,
        #[serde(rename = "refusedDigests", default, skip_serializing_if = "Option::is_none")]
        pub refused_digests: Option<Vec<String>>,
        #[serde(rename = "refusedCiphers", default, skip_serializing_if = "Option::is_none")]
        pub refused_ciphers: Option<Vec<String>>,
        #[serde(rename = "replySignature", default, skip_serializing_if = "Option::is_none")]
        pub reply_signature: Option<String>,
        #[serde(rename = "replyKeyTransport", default, skip_serializing_if = "Option::is_none")]
        pub reply_key_transport: Option<String>,
        #[serde(rename = "replyCipher", default, skip_serializing_if = "Option::is_none")]
        pub reply_cipher: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthorityIntermediate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthorityRoot {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Authority {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
        pub signature_alg: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
        pub certificate_pem: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediate: Option<Answer200AuthorityIntermediate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub root: Option<Answer200AuthorityRoot>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProfilesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub needs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RefusedProfilesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ChallengesRowsItemEntry {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ChallengesRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub entry: Option<Answer200ChallengesRowsItemEntry>,
        #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
        pub entry_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "createdBy", default, skip_serializing_if = "Option::is_none")]
        pub created_by: Option<String>,
        #[serde(rename = "usedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub used_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenges {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200ChallengesRowsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ExceptionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ModeRequirement {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub development: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub product: Option<String>,
        #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
        pub where_: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Mode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requirement: Option<Answer200ModeRequirement>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub specifications: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoints: Option<Answer200Endpoints>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub capabilities: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub operations: Option<Vec<String>>,
        #[serde(rename = "messageTypes", default, skip_serializing_if = "Option::is_none")]
        pub message_types: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithms: Option<Answer200Algorithms>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authority: Option<Answer200Authority>,
        #[serde(rename = "hierarchyBuilt", default, skip_serializing_if = "Option::is_none")]
        pub hierarchy_built: Option<bool>,
        #[serde(rename = "authorityNote", default, skip_serializing_if = "Option::is_none")]
        pub authority_note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ra: Option<sts_model_management_components_4::WithPresentStatusSubject>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<Vec<Answer200ProfilesItem>>,
        #[serde(rename = "refusedProfiles", default, skip_serializing_if = "Option::is_none")]
        pub refused_profiles: Option<Vec<Answer200RefusedProfilesItem>>,
        #[serde(rename = "defaultProfile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub default_profile: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub challenges: Option<Answer200Challenges>,
        #[serde(rename = "hostNames", default, skip_serializing_if = "Option::is_none")]
        pub host_names: Option<sts_model_management_components_3::WithAtOperationOutcome>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificates: Option<sts_model_management_components_4::WithPagingRowsEntry2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exceptions: Option<Vec<Answer200ExceptionsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200Mode>,
        #[serde(rename = "revokeReasons", default, skip_serializing_if = "Option::is_none")]
        pub revoke_reasons: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue2>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Register a DNS name or IP address on an entry
pub mod add_scep_host_name {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/add-host-name";
    pub const OPERATION_ID: &str = "addScepHostName";

    /// Whether the entry is a person or an application.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Whether the entry is a person or an application.
        pub kind: BodyKind,
        /// The username or the application identifier, in this realm.
        pub identifier: String,
        /// A DNS name or an IP address.
        #[serde(rename = "hostName")]
        pub host_name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors168;
}

/// Create a single-use SCEP challenge password for one entry and one profile
pub mod create_scep_challenge {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/create-challenge";
    pub const OPERATION_ID: &str = "createScepChallenge";

    /// Whether the entry is a person or an application.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Whether the entry is a person or an application.
        pub kind: BodyKind,
        /// The username or the application identifier, in this realm.
        pub identifier: String,
        /// One of the nine enrollment profiles. One of the 13 profiles issued over
        /// SCEP - tls-server, tls-client, tls-server-client, digital-signature,
        /// key-encipherment, code-signing, email, timestamping, smartcard-logon,
        /// piv-auth, piv-sign, piv-key-management, piv-card-auth - or `device`; the
        /// five never issued (root-ca, intermediate-ca, issuing-ca, ocsp-responder,
        /// kdc) are refused with the reason, and the realm's `scep.allowedProfiles`
        /// narrows the set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// Seconds it may wait, at most scep.challengeLifetimeS.
        #[serde(rename = "lifetimeS", default, skip_serializing_if = "Option::is_none")]
        pub lifetime_s: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors165;
}

/// Delete a SCEP challenge password
pub mod delete_scep_challenge {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/delete-challenge";
    pub const OPERATION_ID: &str = "deleteScepChallenge";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The challenge id, from GET /admin-api/scep.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
        pub entry_uri: Option<String>,
    }
}

/// What the SCEP server has done: requests, issuances, refusals by failInfo and
/// by error code
pub mod get_scep_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/scep/monitor";
    pub const OPERATION_ID: &str = "getScepMonitor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Totals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requests: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(rename = "challengesCreated", default, skip_serializing_if = "Option::is_none")]
        pub challenges_created: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub since: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub processes: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totals: Option<Answer200Totals>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub operations: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub principals: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "errorCodes", default, skip_serializing_if = "Option::is_none")]
        pub error_codes: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub statuses: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "failInfo", default, skip_serializing_if = "Option::is_none")]
        pub fail_info: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "issuedCertificates", default, skip_serializing_if = "Option::is_none")]
        pub issued_certificates: Option<i64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recent: Option<sts_model_management_components_4::WithOkMessageErrors157>,
    }
}

/// Re-issue the SCEP RA certificate
pub mod reissue_scep_ra {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/reissue-ra";
    pub const OPERATION_ID: &str = "reissueScepRa";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors166;
}

/// Remove a registered host name from an entry
pub mod remove_scep_host_name {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/remove-host-name";
    pub const OPERATION_ID: &str = "removeScepHostName";

    /// Whether the entry is a person or an application.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Whether the entry is a person or an application.
        pub kind: BodyKind,
        /// The username or the application identifier, in this realm.
        pub identifier: String,
        /// A DNS name or an IP address.
        #[serde(rename = "hostName")]
        pub host_name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors168;
}

/// Revoke a certificate issued over SCEP
pub mod revoke_scep_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scep/revoke-certificate";
    pub const OPERATION_ID: &str = "revokeScepCertificate";

    /// The RFC 5280 reason.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "unspecified")]
        Unspecified,
        #[serde(rename = "keyCompromise")]
        KeyCompromise,
        #[serde(rename = "affiliationChanged")]
        AffiliationChanged,
        #[serde(rename = "superseded")]
        Superseded,
        #[serde(rename = "cessationOfOperation")]
        CessationOfOperation,
        #[serde(rename = "privilegeWithdrawn")]
        PrivilegeWithdrawn,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The serial, hexadecimal.
        pub serial: String,
        /// The RFC 5280 reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors167;
}

/// The SCIM 2.0 provisioning surface, and what it has been asked to do
pub mod get_scim {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/scim";
    pub const OPERATION_ID: &str = "getScim";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Store {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "baseDn", default, skip_serializing_if = "Option::is_none")]
        pub base_dn: Option<String>,
        #[serde(rename = "userCount", default, skip_serializing_if = "Option::is_none")]
        pub user_count: Option<f64>,
        #[serde(rename = "groupCount", default, skip_serializing_if = "Option::is_none")]
        pub group_count: Option<f64>,
        #[serde(rename = "entryCount", default, skip_serializing_if = "Option::is_none")]
        pub entry_count: Option<f64>,
        #[serde(rename = "maxEntries", default, skip_serializing_if = "Option::is_none")]
        pub max_entries: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Identifiers {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub example: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthenticationScopes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub read: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub write: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthenticationSchemesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub canonical: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "refusedByMode", default, skip_serializing_if = "Option::is_none")]
        pub refused_by_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub primary: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scoped: Option<bool>,
        #[serde(rename = "applicationScoped", default, skip_serializing_if = "Option::is_none")]
        pub application_scoped: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recorded: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub challenged: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
        #[serde(rename = "specUri", default, skip_serializing_if = "Option::is_none")]
        pub spec_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Authentication {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
        #[serde(rename = "discoveryOpen", default, skip_serializing_if = "Option::is_none")]
        pub discovery_open: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Answer200AuthenticationScopes>,
        #[serde(rename = "hobaRegistration", default, skip_serializing_if = "Option::is_none")]
        pub hoba_registration: Option<String>,
        #[serde(rename = "digestAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub digest_algorithms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schemes: Option<Vec<Answer200AuthenticationSchemesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200EndpointsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ReachableNegativesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub answer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Mapping {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesPage3>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<sts_model_management_components_3::WithAdditionalPropertiesPropertiesPage3>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CountersOperationsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub operation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CountersResourceTypesItem {
        #[serde(rename = "resourceType", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub resource_type: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counters {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failed: Option<f64>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub first_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub operations: Option<Vec<Answer200CountersOperationsItem>>,
        #[serde(rename = "resourceTypes", default, skip_serializing_if = "Option::is_none")]
        pub resource_types: Option<Vec<Answer200CountersResourceTypesItem>>,
        /// A count per name.
        #[serde(rename = "byStatus", default, skip_serializing_if = "Option::is_none")]
        pub by_status: Option<serde_json::Map<String, serde_json::Value>>,
        /// A count per name.
        #[serde(rename = "byScimType", default, skip_serializing_if = "Option::is_none")]
        pub by_scim_type: Option<serde_json::Map<String, serde_json::Value>>,
        /// A count per name.
        #[serde(rename = "byAuthScheme", default, skip_serializing_if = "Option::is_none")]
        pub by_auth_scheme: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ScimClients {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<sts_model_management_components_3::WithAuthMethodsOauthClientAuthTlsSources>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub choices: Option<sts_model_management_components_3::WithAuthMethodsOauthClientAuthTlsSources2>,
        #[serde(rename = "httpAllowed", default, skip_serializing_if = "Option::is_none")]
        pub http_allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<sts_model_management_components_1::ClientValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<String>,
        #[serde(rename = "cellId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cell_id: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub installed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "baseUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub base_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub specifications: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<Answer200Store>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifiers: Option<Answer200Identifiers>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentication: Option<Answer200Authentication>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoints: Option<Vec<Answer200EndpointsItem>>,
        #[serde(rename = "doesNotDo", default, skip_serializing_if = "Option::is_none")]
        pub does_not_do: Option<Vec<String>>,
        #[serde(rename = "reachableNegatives", default, skip_serializing_if = "Option::is_none")]
        pub reachable_negatives: Option<Vec<Answer200ReachableNegativesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mapping: Option<Answer200Mapping>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counters: Option<Answer200Counters>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue4>,
        #[serde(rename = "scimClients", default, skip_serializing_if = "Option::is_none")]
        pub scim_clients: Option<Answer200ScimClients>,
    }
}

/// This realm's outbound SCIM clients (#552)
pub mod get_scim_clients {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/scim/clients";
    pub const OPERATION_ID: &str = "getScimClients";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<sts_model_management_components_3::WithAuthMethodsOauthClientAuthTlsSources>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub choices: Option<sts_model_management_components_3::WithAuthMethodsOauthClientAuthTlsSources2>,
        #[serde(rename = "httpAllowed", default, skip_serializing_if = "Option::is_none")]
        pub http_allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<sts_model_management_components_1::ClientValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<String>,
        #[serde(rename = "cellId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cell_id: Option<Option<String>>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Add an outbound SCIM client
pub mod add_scim_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/add-client";
    pub const OPERATION_ID: &str = "addScimClient";

    /// Whether changes are pushed. A new client is off until this says true.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyEnabled {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
    }

    /// basic, oauth2 (client_credentials), or none (only with a TLS client
    /// certificate).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthMethod {
        #[serde(rename = "basic")]
        Basic,
        #[serde(rename = "oauth2")]
        Oauth2,
        #[serde(rename = "none")]
        None,
    }

    /// oauth2: how the client authenticates at the token endpoint.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOauthClientAuth {
        #[serde(rename = "client_secret_basic")]
        ClientSecretBasic,
        #[serde(rename = "client_secret_post")]
        ClientSecretPost,
    }

    /// The TLS client certificate: none, issued (issue-certificate) or uploaded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTlsSource {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "issued")]
        Issued,
        #[serde(rename = "uploaded")]
        Uploaded,
    }

    /// Who is pushed: all, groups, or filter.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyScopeMode {
        #[serde(rename = "all")]
        All,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "filter")]
        Filter,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyScopeGroups {
        V1(Vec<String>),
        String(String),
    }

    /// Which groups are pushed: none, selected, member-groups or all.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyGroupMode {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "selected")]
        Selected,
        #[serde(rename = "member-groups")]
        MemberGroups,
        #[serde(rename = "all")]
        All,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyGroups {
        V1(Vec<String>),
        String(String),
    }

    /// What leaving the scope does there: deactivate (active false) or delete.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDeprovision {
        #[serde(rename = "deactivate")]
        Deactivate,
        #[serde(rename = "delete")]
        Delete,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCells {
        V1(Vec<String>),
        String(String),
    }

    /// `scopeMode` groups needs `scopeGroups`, `groupMode` selected needs `groups`,
    /// `scopeMode` filter needs a parseable `scopeFilter`, `authMethod` basic needs
    /// `username` and `password`, oauth2 needs `tokenEndpoint`, `oauthClientId` and
    /// `oauthClientSecret`, and `authMethod` none needs a TLS client certificate
    /// (`tlsSource` other than none).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client's application identifier (add only): the entry it is filed
        /// under in ou=applications.
        pub identifier: String,
        /// What to call it on a page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// Whether changes are pushed. A new client is off until this says true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<BodyEnabled>,
        /// The service provider's SCIM base URI (RFC 7644 section 1.3): https, no
        /// user name, no query.
        #[serde(rename = "baseUrl", default, skip_serializing_if = "Option::is_none")]
        pub base_url: Option<String>,
        /// basic, oauth2 (client_credentials), or none (only with a TLS client
        /// certificate).
        #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
        pub auth_method: Option<BodyAuthMethod>,
        /// basic: the user name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// basic: the password, write-only. On a change, empty keeps the one set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        /// oauth2: the token endpoint.
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        /// oauth2: the client_id.
        #[serde(rename = "oauthClientId", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_id: Option<String>,
        /// oauth2: the client secret, write-only.
        #[serde(rename = "oauthClientSecret", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_secret: Option<String>,
        /// oauth2: how the client authenticates at the token endpoint.
        #[serde(rename = "oauthClientAuth", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_auth: Option<BodyOauthClientAuth>,
        /// oauth2: the scope asked for, if any.
        #[serde(rename = "oauthScope", default, skip_serializing_if = "Option::is_none")]
        pub oauth_scope: Option<String>,
        /// oauth2: an RFC 8707 resource, if any.
        #[serde(rename = "oauthResource", default, skip_serializing_if = "Option::is_none")]
        pub oauth_resource: Option<String>,
        /// The TLS client certificate: none, issued (issue-certificate) or
        /// uploaded.
        #[serde(rename = "tlsSource", default, skip_serializing_if = "Option::is_none")]
        pub tls_source: Option<BodyTlsSource>,
        /// uploaded: the PEM certificate and its chain.
        #[serde(rename = "tlsCertificate", default, skip_serializing_if = "Option::is_none")]
        pub tls_certificate: Option<String>,
        /// uploaded: the PEM private key, write-only.
        #[serde(rename = "tlsPrivateKey", default, skip_serializing_if = "Option::is_none")]
        pub tls_private_key: Option<String>,
        /// PEM certificates trusted for the service provider beside the public
        /// roots.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// Who is pushed: all, groups, or filter.
        #[serde(rename = "scopeMode", default, skip_serializing_if = "Option::is_none")]
        pub scope_mode: Option<BodyScopeMode>,
        /// groups: the groups whose members are pushed, by cn or DN.
        #[serde(rename = "scopeGroups", default, skip_serializing_if = "Option::is_none")]
        pub scope_groups: Option<BodyScopeGroups>,
        /// filter: an RFC 4515 LDAP filter.
        #[serde(rename = "scopeFilter", default, skip_serializing_if = "Option::is_none")]
        pub scope_filter: Option<String>,
        /// Which groups are pushed: none, selected, member-groups or all.
        #[serde(rename = "groupMode", default, skip_serializing_if = "Option::is_none")]
        pub group_mode: Option<BodyGroupMode>,
        /// selected: the groups pushed, by cn or DN.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<BodyGroups>,
        /// What leaving the scope does there: deactivate (active false) or delete.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deprovision: Option<BodyDeprovision>,
        /// Minutes between scheduled reconciliations; 0 is on demand only.
        #[serde(rename = "reconcileMinutes", default, skip_serializing_if = "Option::is_none")]
        pub reconcile_minutes: Option<String>,
        /// The most requests a second the service provider is sent; every request
        /// waits for its turn rather than failing. Empty or 0 is no limit. In a
        /// service deployed as cells each pushing cell may send this divided by the
        /// pushing cells, rounded up (#553).
        #[serde(rename = "maxRequestsPerSecond", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_second: Option<String>,
        /// A service deployed as cells (#553): the jurisdiction the service
        /// provider is in, as the cell map spells one (us, eu, ca). Each person's
        /// home cell asks the issuance policy (release-attributes, purpose
        /// scim-provision) before pushing them there; a refusal leaves them out of
        /// scope. Empty is unknown, which the strict default never releases to.
        /// Ignored in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jurisdiction: Option<String>,
        /// Each cell id is 1 to 64 characters from letters, digits, `.`, `_` and
        /// `-`, starting with a letter or digit; a string is split on commas and
        /// newlines.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cells: Option<BodyCells>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Lift the client's pause and send its queue
pub mod deliver_scim_client_now {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/deliver-now";
    pub const OPERATION_ID: &str = "deliverScimClientNow";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
        /// A service deployed as cells (#553): the cell the act is sent to. Without
        /// it the act goes to every cell that pushes to the client, and the answer
        /// lists each cell's result. Refused in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Issue the client a TLS client certificate
pub mod issue_scim_client_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/issue-certificate";
    pub const OPERATION_ID: &str = "issueScimClientCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Purge a client's dead letters
pub mod purge_scim_dead_letters {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/purge-dead";
    pub const OPERATION_ID: &str = "purgeScimDeadLetters";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
        /// A service deployed as cells (#553): the cell the act is sent to. Without
        /// it the act goes to every cell that pushes to the client, and the answer
        /// lists each cell's result. Refused in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Reconcile the client now
pub mod reconcile_scim_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/reconcile";
    pub const OPERATION_ID: &str = "reconcileScimClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
        /// A service deployed as cells (#553): the cell the act is sent to. Without
        /// it the act goes to every cell that pushes to the client, and the answer
        /// lists each cell's result. Refused in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Remove an outbound SCIM client
pub mod remove_scim_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/remove-client";
    pub const OPERATION_ID: &str = "removeScimClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Retry every dead letter of a client
pub mod retry_scim_dead_letters {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/retry-dead";
    pub const OPERATION_ID: &str = "retryScimDeadLetters";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
        /// A service deployed as cells (#553): the cell the act is sent to. Without
        /// it the act goes to every cell that pushes to the client, and the answer
        /// lists each cell's result. Refused in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Retry one dead letter
pub mod retry_scim_delivery {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/retry-delivery";
    pub const OPERATION_ID: &str = "retryScimDelivery";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The delivery row's id.
        pub id: String,
        /// A service deployed as cells (#553): the cell the act is sent to. Without
        /// it the act goes to every cell that pushes to the client, and the answer
        /// lists each cell's result. Refused in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Read the service provider's configuration
pub mod test_scim_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/test-connection";
    pub const OPERATION_ID: &str = "testScimClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// Change an outbound SCIM client
pub mod update_scim_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/scim/clients/update-client";
    pub const OPERATION_ID: &str = "updateScimClient";

    /// Whether changes are pushed. A new client is off until this says true.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyEnabled {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
    }

    /// basic, oauth2 (client_credentials), or none (only with a TLS client
    /// certificate).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthMethod {
        #[serde(rename = "basic")]
        Basic,
        #[serde(rename = "oauth2")]
        Oauth2,
        #[serde(rename = "none")]
        None,
    }

    /// oauth2: how the client authenticates at the token endpoint.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOauthClientAuth {
        #[serde(rename = "client_secret_basic")]
        ClientSecretBasic,
        #[serde(rename = "client_secret_post")]
        ClientSecretPost,
    }

    /// The TLS client certificate: none, issued (issue-certificate) or uploaded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTlsSource {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "issued")]
        Issued,
        #[serde(rename = "uploaded")]
        Uploaded,
    }

    /// Who is pushed: all, groups, or filter.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyScopeMode {
        #[serde(rename = "all")]
        All,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "filter")]
        Filter,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyScopeGroups {
        V1(Vec<String>),
        String(String),
    }

    /// Which groups are pushed: none, selected, member-groups or all.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyGroupMode {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "selected")]
        Selected,
        #[serde(rename = "member-groups")]
        MemberGroups,
        #[serde(rename = "all")]
        All,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyGroups {
        V1(Vec<String>),
        String(String),
    }

    /// What leaving the scope does there: deactivate (active false) or delete.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDeprovision {
        #[serde(rename = "deactivate")]
        Deactivate,
        #[serde(rename = "delete")]
        Delete,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCells {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client: its identifier or its entry's DN.
        pub id: String,
        /// What to call it on a page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// Whether changes are pushed. A new client is off until this says true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<BodyEnabled>,
        /// The service provider's SCIM base URI (RFC 7644 section 1.3): https, no
        /// user name, no query.
        #[serde(rename = "baseUrl", default, skip_serializing_if = "Option::is_none")]
        pub base_url: Option<String>,
        /// basic, oauth2 (client_credentials), or none (only with a TLS client
        /// certificate).
        #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
        pub auth_method: Option<BodyAuthMethod>,
        /// basic: the user name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// basic: the password, write-only. On a change, empty keeps the one set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        /// oauth2: the token endpoint.
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        /// oauth2: the client_id.
        #[serde(rename = "oauthClientId", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_id: Option<String>,
        /// oauth2: the client secret, write-only.
        #[serde(rename = "oauthClientSecret", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_secret: Option<String>,
        /// oauth2: how the client authenticates at the token endpoint.
        #[serde(rename = "oauthClientAuth", default, skip_serializing_if = "Option::is_none")]
        pub oauth_client_auth: Option<BodyOauthClientAuth>,
        /// oauth2: the scope asked for, if any.
        #[serde(rename = "oauthScope", default, skip_serializing_if = "Option::is_none")]
        pub oauth_scope: Option<String>,
        /// oauth2: an RFC 8707 resource, if any.
        #[serde(rename = "oauthResource", default, skip_serializing_if = "Option::is_none")]
        pub oauth_resource: Option<String>,
        /// The TLS client certificate: none, issued (issue-certificate) or
        /// uploaded.
        #[serde(rename = "tlsSource", default, skip_serializing_if = "Option::is_none")]
        pub tls_source: Option<BodyTlsSource>,
        /// uploaded: the PEM certificate and its chain.
        #[serde(rename = "tlsCertificate", default, skip_serializing_if = "Option::is_none")]
        pub tls_certificate: Option<String>,
        /// uploaded: the PEM private key, write-only.
        #[serde(rename = "tlsPrivateKey", default, skip_serializing_if = "Option::is_none")]
        pub tls_private_key: Option<String>,
        /// PEM certificates trusted for the service provider beside the public
        /// roots.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// Who is pushed: all, groups, or filter.
        #[serde(rename = "scopeMode", default, skip_serializing_if = "Option::is_none")]
        pub scope_mode: Option<BodyScopeMode>,
        /// groups: the groups whose members are pushed, by cn or DN.
        #[serde(rename = "scopeGroups", default, skip_serializing_if = "Option::is_none")]
        pub scope_groups: Option<BodyScopeGroups>,
        /// filter: an RFC 4515 LDAP filter.
        #[serde(rename = "scopeFilter", default, skip_serializing_if = "Option::is_none")]
        pub scope_filter: Option<String>,
        /// Which groups are pushed: none, selected, member-groups or all.
        #[serde(rename = "groupMode", default, skip_serializing_if = "Option::is_none")]
        pub group_mode: Option<BodyGroupMode>,
        /// selected: the groups pushed, by cn or DN.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<BodyGroups>,
        /// What leaving the scope does there: deactivate (active false) or delete.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deprovision: Option<BodyDeprovision>,
        /// Minutes between scheduled reconciliations; 0 is on demand only.
        #[serde(rename = "reconcileMinutes", default, skip_serializing_if = "Option::is_none")]
        pub reconcile_minutes: Option<String>,
        /// The most requests a second the service provider is sent; every request
        /// waits for its turn rather than failing. Empty or 0 is no limit. In a
        /// service deployed as cells each pushing cell may send this divided by the
        /// pushing cells, rounded up (#553).
        #[serde(rename = "maxRequestsPerSecond", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_second: Option<String>,
        /// A service deployed as cells (#553): the jurisdiction the service
        /// provider is in, as the cell map spells one (us, eu, ca). Each person's
        /// home cell asks the issuance policy (release-attributes, purpose
        /// scim-provision) before pushing them there; a refusal leaves them out of
        /// scope. Empty is unknown, which the strict default never releases to.
        /// Ignored in a service that is one cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jurisdiction: Option<String>,
        /// A service deployed as cells (#553): the cells that push to the service
        /// provider, by id; empty is every cell. Ignored in a service that is one
        /// cell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cells: Option<BodyCells>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors191;
}

/// How many SCIM calls there have been, from whom, of what kind, and how many
/// failed
pub mod get_scim_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/scim/monitor";
    pub const OPERATION_ID: &str = "getScimMonitor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::ScimMonitor;
}

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "clearRiscAccounts" => Some(serde_json::from_value::<clear_risc_accounts::Body>(value.clone()).map(|_| ())),
        "emitRiscEvent" => Some(serde_json::from_value::<emit_risc_event::Body>(value.clone()).map(|_| ())),
        "resetRiscAccount" => Some(serde_json::from_value::<reset_risc_account::Body>(value.clone()).map(|_| ())),
        "acceptRiskProviderTerms" => Some(serde_json::from_value::<accept_risk_provider_terms::Body>(value.clone()).map(|_| ())),
        "activateRiskDataset" => Some(serde_json::from_value::<activate_risk_dataset::Body>(value.clone()).map(|_| ())),
        "deleteRiskDatasetVersion" => Some(serde_json::from_value::<delete_risk_dataset_version::Body>(value.clone()).map(|_| ())),
        "importRiskDataset" => Some(serde_json::from_value::<import_risk_dataset::Body>(value.clone()).map(|_| ())),
        "reloadRiskDatasetVersion" => Some(serde_json::from_value::<reload_risk_dataset_version::Body>(value.clone()).map(|_| ())),
        "rollbackRiskDataset" => Some(serde_json::from_value::<rollback_risk_dataset::Body>(value.clone()).map(|_| ())),
        "addRoleConferringClient" => Some(serde_json::from_value::<add_role_conferring_client::Body>(value.clone()).map(|_| ())),
        "addRoleMember" => Some(serde_json::from_value::<add_role_member::Body>(value.clone()).map(|_| ())),
        "addRoleOwner" => Some(serde_json::from_value::<add_role_owner::Body>(value.clone()).map(|_| ())),
        "addRolePermission" => Some(serde_json::from_value::<add_role_permission::Body>(value.clone()).map(|_| ())),
        "createRole" => Some(serde_json::from_value::<create_role::Body>(value.clone()).map(|_| ())),
        "deleteRole" => Some(serde_json::from_value::<delete_role::Body>(value.clone()).map(|_| ())),
        "describeRole" => Some(serde_json::from_value::<describe_role::Body>(value.clone()).map(|_| ())),
        "removeRoleConferringClient" => Some(serde_json::from_value::<remove_role_conferring_client::Body>(value.clone()).map(|_| ())),
        "removeRoleMember" => Some(serde_json::from_value::<remove_role_member::Body>(value.clone()).map(|_| ())),
        "removeRoleOwner" => Some(serde_json::from_value::<remove_role_owner::Body>(value.clone()).map(|_| ())),
        "removeRolePermission" => Some(serde_json::from_value::<remove_role_permission::Body>(value.clone()).map(|_| ())),
        "setRoleEligibilityPolicy" => Some(serde_json::from_value::<set_role_eligibility_policy::Body>(value.clone()).map(|_| ())),
        "setRoleMembershipMode" => Some(serde_json::from_value::<set_role_membership_mode::Body>(value.clone()).map(|_| ())),
        "setRoleSelection" => Some(serde_json::from_value::<set_role_selection::Body>(value.clone()).map(|_| ())),
        "resetSamlAssertions" => Some(serde_json::from_value::<reset_saml_assertions::Body>(value.clone()).map(|_| ())),
        "setSamlAssertions" => Some(serde_json::from_value::<set_saml_assertions::Body>(value.clone()).map(|_| ())),
        "registerSaml11RelyingParty" => Some(serde_json::from_value::<register_saml11_relying_party::Body>(value.clone()).map(|_| ())),
        "confirmSaml2SigningCertificate" => Some(serde_json::from_value::<confirm_saml2_signing_certificate::Body>(value.clone()).map(|_| ())),
        "discardSaml2SigningCertificate" => Some(serde_json::from_value::<discard_saml2_signing_certificate::Body>(value.clone()).map(|_| ())),
        "importSaml2MetadataFromMdq" => Some(serde_json::from_value::<import_saml2_metadata_from_mdq::Body>(value.clone()).map(|_| ())),
        "refreshSaml2Metadata" => Some(serde_json::from_value::<refresh_saml2_metadata::Body>(value.clone()).map(|_| ())),
        "registerSaml2ServiceProvider" => Some(serde_json::from_value::<register_saml2_service_provider::Body>(value.clone()).map(|_| ())),
        "removeSaml2LogoutService" => Some(serde_json::from_value::<remove_saml2_logout_service::Body>(value.clone()).map(|_| ())),
        "removeSaml2SigningCertificate" => Some(serde_json::from_value::<remove_saml2_signing_certificate::Body>(value.clone()).map(|_| ())),
        "addSaml2LogoutService" => Some(serde_json::from_value::<add_saml2_logout_service::Body>(value.clone()).map(|_| ())),
        "setSaml2MetadataSigningCertificate" => Some(serde_json::from_value::<set_saml2_metadata_signing_certificate::Body>(value.clone()).map(|_| ())),
        "setSaml2SigningCertificate" => Some(serde_json::from_value::<set_saml2_signing_certificate::Body>(value.clone()).map(|_| ())),
        "uploadSaml2Metadata" => Some(serde_json::from_value::<upload_saml2_metadata::Body>(value.clone()).map(|_| ())),
        "addScepHostName" => Some(serde_json::from_value::<add_scep_host_name::Body>(value.clone()).map(|_| ())),
        "createScepChallenge" => Some(serde_json::from_value::<create_scep_challenge::Body>(value.clone()).map(|_| ())),
        "deleteScepChallenge" => Some(serde_json::from_value::<delete_scep_challenge::Body>(value.clone()).map(|_| ())),
        "reissueScepRa" => Some(serde_json::from_value::<reissue_scep_ra::Body>(value.clone()).map(|_| ())),
        "removeScepHostName" => Some(serde_json::from_value::<remove_scep_host_name::Body>(value.clone()).map(|_| ())),
        "revokeScepCertificate" => Some(serde_json::from_value::<revoke_scep_certificate::Body>(value.clone()).map(|_| ())),
        "addScimClient" => Some(serde_json::from_value::<add_scim_client::Body>(value.clone()).map(|_| ())),
        "deliverScimClientNow" => Some(serde_json::from_value::<deliver_scim_client_now::Body>(value.clone()).map(|_| ())),
        "issueScimClientCertificate" => Some(serde_json::from_value::<issue_scim_client_certificate::Body>(value.clone()).map(|_| ())),
        "purgeScimDeadLetters" => Some(serde_json::from_value::<purge_scim_dead_letters::Body>(value.clone()).map(|_| ())),
        "reconcileScimClient" => Some(serde_json::from_value::<reconcile_scim_client::Body>(value.clone()).map(|_| ())),
        "removeScimClient" => Some(serde_json::from_value::<remove_scim_client::Body>(value.clone()).map(|_| ())),
        "retryScimDeadLetters" => Some(serde_json::from_value::<retry_scim_dead_letters::Body>(value.clone()).map(|_| ())),
        "retryScimDelivery" => Some(serde_json::from_value::<retry_scim_delivery::Body>(value.clone()).map(|_| ())),
        "testScimClient" => Some(serde_json::from_value::<test_scim_client::Body>(value.clone()).map(|_| ())),
        "updateScimClient" => Some(serde_json::from_value::<update_scim_client::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("getBackupCodesSettings", 200) => Some(serde_json::from_value::<get_backup_codes_settings::Answer200>(value.clone()).map(|_| ())),
        ("getGeolocation", 200) => Some(serde_json::from_value::<get_geolocation::Answer200>(value.clone()).map(|_| ())),
        ("getRisc", 200) => Some(serde_json::from_value::<get_risc::Answer200>(value.clone()).map(|_| ())),
        ("getRiscAccounts", 200) => Some(serde_json::from_value::<get_risc_accounts::Answer200>(value.clone()).map(|_| ())),
        ("clearRiscAccounts", 200) => Some(serde_json::from_value::<clear_risc_accounts::Answer200>(value.clone()).map(|_| ())),
        ("emitRiscEvent", 200) => Some(serde_json::from_value::<emit_risc_event::Answer200>(value.clone()).map(|_| ())),
        ("resetRiscAccount", 200) => Some(serde_json::from_value::<reset_risc_account::Answer200>(value.clone()).map(|_| ())),
        ("getRisk", 200) => Some(serde_json::from_value::<get_risk::Answer200>(value.clone()).map(|_| ())),
        ("acceptRiskProviderTerms", 200) => Some(serde_json::from_value::<accept_risk_provider_terms::Answer200>(value.clone()).map(|_| ())),
        ("activateRiskDataset", 200) => Some(serde_json::from_value::<activate_risk_dataset::Answer200>(value.clone()).map(|_| ())),
        ("deleteRiskDatasetVersion", 200) => Some(serde_json::from_value::<delete_risk_dataset_version::Answer200>(value.clone()).map(|_| ())),
        ("importRiskDataset", 200) => Some(serde_json::from_value::<import_risk_dataset::Answer200>(value.clone()).map(|_| ())),
        ("getRiskMetrics", 200) => Some(serde_json::from_value::<get_risk_metrics::Answer200>(value.clone()).map(|_| ())),
        ("reloadRiskDatasetVersion", 200) => Some(serde_json::from_value::<reload_risk_dataset_version::Answer200>(value.clone()).map(|_| ())),
        ("rollbackRiskDataset", 200) => Some(serde_json::from_value::<rollback_risk_dataset::Answer200>(value.clone()).map(|_| ())),
        ("uploadRiskDataset", 200) => Some(serde_json::from_value::<upload_risk_dataset::Answer200>(value.clone()).map(|_| ())),
        ("uploadRiskDataset", 202) => Some(serde_json::from_value::<upload_risk_dataset::Answer202>(value.clone()).map(|_| ())),
        ("getRoles", 200) => Some(serde_json::from_value::<get_roles::Answer200>(value.clone()).map(|_| ())),
        ("addRoleConferringClient", 200) => Some(serde_json::from_value::<add_role_conferring_client::Answer200>(value.clone()).map(|_| ())),
        ("addRoleConferringClient", 202) => Some(serde_json::from_value::<add_role_conferring_client::Answer202>(value.clone()).map(|_| ())),
        ("addRoleMember", 200) => Some(serde_json::from_value::<add_role_member::Answer200>(value.clone()).map(|_| ())),
        ("addRoleMember", 202) => Some(serde_json::from_value::<add_role_member::Answer202>(value.clone()).map(|_| ())),
        ("addRoleOwner", 200) => Some(serde_json::from_value::<add_role_owner::Answer200>(value.clone()).map(|_| ())),
        ("addRolePermission", 200) => Some(serde_json::from_value::<add_role_permission::Answer200>(value.clone()).map(|_| ())),
        ("createRole", 200) => Some(serde_json::from_value::<create_role::Answer200>(value.clone()).map(|_| ())),
        ("deleteRole", 200) => Some(serde_json::from_value::<delete_role::Answer200>(value.clone()).map(|_| ())),
        ("describeRole", 200) => Some(serde_json::from_value::<describe_role::Answer200>(value.clone()).map(|_| ())),
        ("testRoleEligibility", 200) => Some(serde_json::from_value::<test_role_eligibility::Answer200>(value.clone()).map(|_| ())),
        ("getNewRoleForm", 200) => Some(serde_json::from_value::<get_new_role_form::Answer200>(value.clone()).map(|_| ())),
        ("previewRoleIssuance", 200) => Some(serde_json::from_value::<preview_role_issuance::Answer200>(value.clone()).map(|_| ())),
        ("removeRoleConferringClient", 200) => Some(serde_json::from_value::<remove_role_conferring_client::Answer200>(value.clone()).map(|_| ())),
        ("removeRoleMember", 200) => Some(serde_json::from_value::<remove_role_member::Answer200>(value.clone()).map(|_| ())),
        ("removeRoleOwner", 200) => Some(serde_json::from_value::<remove_role_owner::Answer200>(value.clone()).map(|_| ())),
        ("removeRolePermission", 200) => Some(serde_json::from_value::<remove_role_permission::Answer200>(value.clone()).map(|_| ())),
        ("setRoleEligibilityPolicy", 200) => Some(serde_json::from_value::<set_role_eligibility_policy::Answer200>(value.clone()).map(|_| ())),
        ("setRoleMembershipMode", 200) => Some(serde_json::from_value::<set_role_membership_mode::Answer200>(value.clone()).map(|_| ())),
        ("setRoleSelection", 200) => Some(serde_json::from_value::<set_role_selection::Answer200>(value.clone()).map(|_| ())),
        ("getSamlAssertions", 200) => Some(serde_json::from_value::<get_saml_assertions::Answer200>(value.clone()).map(|_| ())),
        ("resetSamlAssertions", 200) => Some(serde_json::from_value::<reset_saml_assertions::Answer200>(value.clone()).map(|_| ())),
        ("setSamlAssertions", 200) => Some(serde_json::from_value::<set_saml_assertions::Answer200>(value.clone()).map(|_| ())),
        ("getSamlIdpInitiatedApplications", 200) => Some(serde_json::from_value::<get_saml_idp_initiated_applications::Answer200>(value.clone()).map(|_| ())),
        ("getSaml11RelyingParties", 200) => Some(serde_json::from_value::<get_saml11_relying_parties::Answer200>(value.clone()).map(|_| ())),
        ("registerSaml11RelyingParty", 200) => Some(serde_json::from_value::<register_saml11_relying_party::Answer200>(value.clone()).map(|_| ())),
        ("getSaml2ServiceProviders", 200) => Some(serde_json::from_value::<get_saml2_service_providers::Answer200>(value.clone()).map(|_| ())),
        ("confirmSaml2SigningCertificate", 200) => Some(serde_json::from_value::<confirm_saml2_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("discardSaml2SigningCertificate", 200) => Some(serde_json::from_value::<discard_saml2_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("importSaml2MetadataFromMdq", 200) => Some(serde_json::from_value::<import_saml2_metadata_from_mdq::Answer200>(value.clone()).map(|_| ())),
        ("refreshSaml2Metadata", 200) => Some(serde_json::from_value::<refresh_saml2_metadata::Answer200>(value.clone()).map(|_| ())),
        ("registerSaml2ServiceProvider", 200) => Some(serde_json::from_value::<register_saml2_service_provider::Answer200>(value.clone()).map(|_| ())),
        ("removeSaml2LogoutService", 200) => Some(serde_json::from_value::<remove_saml2_logout_service::Answer200>(value.clone()).map(|_| ())),
        ("removeSaml2SigningCertificate", 200) => Some(serde_json::from_value::<remove_saml2_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("addSaml2LogoutService", 200) => Some(serde_json::from_value::<add_saml2_logout_service::Answer200>(value.clone()).map(|_| ())),
        ("setSaml2MetadataSigningCertificate", 200) => Some(serde_json::from_value::<set_saml2_metadata_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("setSaml2SigningCertificate", 200) => Some(serde_json::from_value::<set_saml2_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("uploadSaml2Metadata", 200) => Some(serde_json::from_value::<upload_saml2_metadata::Answer200>(value.clone()).map(|_| ())),
        ("getScep", 200) => Some(serde_json::from_value::<get_scep::Answer200>(value.clone()).map(|_| ())),
        ("addScepHostName", 200) => Some(serde_json::from_value::<add_scep_host_name::Answer200>(value.clone()).map(|_| ())),
        ("createScepChallenge", 200) => Some(serde_json::from_value::<create_scep_challenge::Answer200>(value.clone()).map(|_| ())),
        ("deleteScepChallenge", 200) => Some(serde_json::from_value::<delete_scep_challenge::Answer200>(value.clone()).map(|_| ())),
        ("getScepMonitor", 200) => Some(serde_json::from_value::<get_scep_monitor::Answer200>(value.clone()).map(|_| ())),
        ("reissueScepRa", 200) => Some(serde_json::from_value::<reissue_scep_ra::Answer200>(value.clone()).map(|_| ())),
        ("removeScepHostName", 200) => Some(serde_json::from_value::<remove_scep_host_name::Answer200>(value.clone()).map(|_| ())),
        ("revokeScepCertificate", 200) => Some(serde_json::from_value::<revoke_scep_certificate::Answer200>(value.clone()).map(|_| ())),
        ("getScim", 200) => Some(serde_json::from_value::<get_scim::Answer200>(value.clone()).map(|_| ())),
        ("getScimClients", 200) => Some(serde_json::from_value::<get_scim_clients::Answer200>(value.clone()).map(|_| ())),
        ("addScimClient", 200) => Some(serde_json::from_value::<add_scim_client::Answer200>(value.clone()).map(|_| ())),
        ("deliverScimClientNow", 200) => Some(serde_json::from_value::<deliver_scim_client_now::Answer200>(value.clone()).map(|_| ())),
        ("issueScimClientCertificate", 200) => Some(serde_json::from_value::<issue_scim_client_certificate::Answer200>(value.clone()).map(|_| ())),
        ("purgeScimDeadLetters", 200) => Some(serde_json::from_value::<purge_scim_dead_letters::Answer200>(value.clone()).map(|_| ())),
        ("reconcileScimClient", 200) => Some(serde_json::from_value::<reconcile_scim_client::Answer200>(value.clone()).map(|_| ())),
        ("removeScimClient", 200) => Some(serde_json::from_value::<remove_scim_client::Answer200>(value.clone()).map(|_| ())),
        ("retryScimDeadLetters", 200) => Some(serde_json::from_value::<retry_scim_dead_letters::Answer200>(value.clone()).map(|_| ())),
        ("retryScimDelivery", 200) => Some(serde_json::from_value::<retry_scim_delivery::Answer200>(value.clone()).map(|_| ())),
        ("testScimClient", 200) => Some(serde_json::from_value::<test_scim_client::Answer200>(value.clone()).map(|_| ())),
        ("updateScimClient", 200) => Some(serde_json::from_value::<update_scim_client::Answer200>(value.clone()).map(|_| ())),
        ("getScimMonitor", 200) => Some(serde_json::from_value::<get_scim_monitor::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
