// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where people signed in from: what is held back, what is refused, and the
//! map drawn as the console draws it.

#![allow(clippy::unwrap_used)] // tests

use std::path::PathBuf;

use serde_json::{json, Value as Json};
use sts_crypto::content_hash::sha256_hex;
use sts_mgmt_api::request::Query;
use sts_risk::engine::report::Geography;
use sts_store::risk::Place;

use super::geo_map::Outlines;
use super::geolocation::{told, Scope};

type Row = (
    &'static str,
    &'static str,
    &'static str,
    (&'static str, &'static str),
    Option<(f64, f64)>,
    (i64, i64),
);

const SOMEWHERE: (&str, &str) = ("", "");
const ROWS: [Row; 20] = [
    ("world", "", "", SOMEWHERE, None, (60, 90)),
    ("continent", "Europe", "", SOMEWHERE, None, (44, 61)),
    ("continent", "Oceania", "", SOMEWHERE, None, (9, 9)),
    ("continent", "Asia", "", SOMEWHERE, None, (2, 5)),
    ("country", "Europe", "FR", SOMEWHERE, None, (41, 58)),
    ("country", "Europe", "MC", SOMEWHERE, None, (4, 4)),
    ("country", "Europe", "DE", SOMEWHERE, None, (1, 3)),
    ("country", "Oceania", "FJ", SOMEWHERE, None, (9, 9)),
    ("country", "Asia", "SG", SOMEWHERE, None, (2, 5)),
    ("country", "", "ZZ", SOMEWHERE, None, (3, 3)),
    ("country", "", "", SOMEWHERE, None, (5, 7)),
    (
        "city",
        "Europe",
        "FR",
        ("Île-de-France", "Paris"),
        Some((48.85, 2.35)),
        (30, 40),
    ),
    (
        "city",
        "Europe",
        "FR",
        ("", "L'Haÿ <x>"),
        Some((48.78, 2.34)),
        (6, 6),
    ),
    (
        "city",
        "Europe",
        "FR",
        ("Réunion", "Saint-Denis"),
        Some((-20.88, 55.45)),
        (5, 5),
    ),
    ("city", "Europe", "FR", ("", "Nowhere"), None, (4, 4)),
    (
        "city",
        "Europe",
        "FR",
        ("", "Nice"),
        Some((43.7, 7.27)),
        (1, 2),
    ),
    (
        "city",
        "Europe",
        "FR",
        ("", "Lyon"),
        Some((45.76, 4.84)),
        (2, 1),
    ),
    ("city", "Europe", "FR", SOMEWHERE, None, (2, 2)),
    (
        "city",
        "Oceania",
        "FJ",
        ("", "Suva"),
        Some((-18.125, 178.45)),
        (9, 9),
    ),
    (
        "city",
        "Asia",
        "SG",
        ("", "Singapore"),
        Some((1.29, 103.85)),
        (2, 5),
    ),
];

fn counted() -> Geography {
    let rows = ROWS.iter().enumerate();
    let rows =
        rows.map(|(at, (level, continent, country, city, on, n))| Place {
            level: level.to_string(),
            continent: continent.to_string(),
            country: country.to_string(),
            subdivision: city.0.to_string(),
            city: city.1.to_string(),
            people: n.0,
            sign_ins: n.1,
            assessments: n.1,
            latitude: on.map(|on| on.0),
            longitude: on.map(|on| on.1),
            last_at: 1000 + i64::try_from(at).unwrap(),
        });
    Geography {
        rows: rows.collect(),
        ..Geography::default()
    }
}

fn outlines() -> Outlines {
    let root = env!("CARGO_MANIFEST_DIR");
    let file = PathBuf::from(root)
        .join("../../../admin-ui/natural_earth/countries.json");
    Outlines::read(&std::fs::read(file).unwrap()).unwrap()
}

fn query(of: &[(&str, &str)]) -> Query {
    let one = |(name, value): &(&str, &str)| (name.to_string(), json!(value));
    of.iter().map(one).collect()
}

fn seen(map: &Outlines, of: &[(&str, &str)], least: i64) -> Json {
    let query = query(of);
    let scope = Scope::of(&query, map).unwrap();
    told(&scope, map, &counted(), least, "default", &json!({}))
}

/// A query, name by name.
type Asked = &'static [(&'static str, &'static str)];

/// The SHA-256 of what `web_geo_map.ts` draws from these same rows, which is
/// what the console puts on its page.
#[test]
fn the_map_is_the_one_the_console_draws() {
    let map = outlines();
    let drawn: [(Asked, i64, &str); 6] = [
        (
            &[],
            433,
            "892194b2c4749eb81925f36931f72e43\
             5afbbac787692909ec92f2f9b1033013",
        ),
        (
            &[("window", "7d"), ("continent", "europe")],
            567,
            "4bbf06c7c0440dc5637633e0519beeaf\
             492aff8cfdb824502835ac124bf43fc8",
        ),
        (
            &[("country", "fr")],
            620,
            "1719f7bdeec44feca62a4bf4f8b9f34f\
             b725e0ede9625dc0e93376c6e4d278f5",
        ),
        (
            &[("country", "FJ"), ("window", "30d")],
            620,
            "38c009b62a564cf8002448455e8eb41b\
             3c839f1c9b8598231a51fd539dbc003f",
        ),
        (
            &[("continent", "oceania")],
            620,
            "3c62d9161e0180182e33872702283\
             86b52d389ce591b584afe7918d98a995e95",
        ),
        (
            &[("country", "SG")],
            620,
            "1dcb34b4f4c615aa9c6765311099ba38\
             21d827db893a1f895c0fa7b6dbd1eada",
        ),
    ];
    for (asked, height, digest) in drawn {
        let picture = seen(&map, asked, 3)["drawing"]["picture"].take();
        assert_eq!(picture["height"], height, "{asked:?}");
        let svg = picture["svg"].as_str().unwrap();
        assert!(roxmltree::Document::parse(svg).is_ok());
        assert_eq!(sha256_hex(svg.as_bytes()), digest, "{asked:?}");
    }
}

#[test]
fn a_count_that_is_small_is_held_back() {
    let map = outlines();
    let world = seen(&map, &[], 3);
    let few = json!({ "people": null, "signIns": null, "suppressed": true,
                      "lastAt": 1003, "continent": "asia", "name": "Asia" });
    assert_eq!(world["continents"][2], few);
    assert_eq!(world["continents"][0]["suppressed"], false);
    assert_eq!(world["cities"], json!([]));
    let named: Vec<&str> = world["countries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    // The most people first, and those that are not said by name.
    assert_eq!(
        named,
        [
            "France",
            "Fiji",
            "Monaco",
            "ZZ (not on the map)",
            "Germany",
            "Singapore",
        ]
    );
    assert_eq!(world["unknown"]["people"], 5);
    let areas = &world["drawing"]["map"]["areas"];
    assert_eq!(areas["DE"]["title"], "Germany: fewer than 3 people");
    assert_eq!(areas["DE"]["bucket"], 1);

    let france = seen(&map, &[("country", "FR")], 3);
    let cities = france["cities"].as_array().unwrap();
    let cities: Vec<&Json> = cities.iter().map(|c| &c["city"]).collect();
    assert_eq!(cities, ["Paris", "L'Haÿ <x>", "Saint-Denis", "Nowhere"]);
    assert_eq!(france["hidden"], json!({ "cities": 2, "signIns": 3 }));
    assert_eq!(france["countryOnly"]["people"], Json::Null);
    let said = france.to_string();
    assert!(!said.contains("Lyon") && !said.contains("Nice"), "{said}");

    // Nobody is held back where one is enough.
    let all = seen(&map, &[("country", "FR")], 1);
    assert_eq!(all["cities"].as_array().unwrap().len(), 6);
    assert_eq!(all["hidden"], json!({ "cities": 0, "signIns": 0 }));
}
