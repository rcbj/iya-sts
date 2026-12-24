// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE THE REALM'S PEOPLE SIGNED IN FROM (`geolocation_admin.ts`): the
//! world, a continent, or a country and its cities, counted from what risk
//! scoring wrote down.
//!
//! No address is looked up here and none is answered. **A SMALL COUNT IS
//! HELD BACK** (`risk.geoMinimumCount`): a city with one person in it names
//! that person to whoever knows where they live. A country, a continent or
//! a total under it is shaded and carries no number; such a city is left
//! out, and counted.
//!
//! People are counted at every level and never summed: somebody seen in two
//! cities is one person in their country.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_credentials::js;
use sts_http::files::WebRoot;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_risk::engine::report::Geography;
use sts_risk::refusal::Refusal;
use sts_store::risk::Place;

use super::geo_map::{
    self, Area, City, Country, Label, Outlines, Spec, CONTINENTS,
};
use super::{ok, refused, RiskAdmin, DAY_MS};
use crate::admin_families::finish;

const PAGE: &str = "/admin/geolocation";
const OUTLINES: &str = "admin-ui/natural_earth/countries.json";

/// A window: its name, how long it is where it is a span, and what the
/// map's title calls it.
struct Window {
    name: &'static str,
    span_ms: Option<i64>,
    label: &'static str,
}

const fn window(name: &'static str, days: i64, label: &'static str) -> Window {
    let span_ms = if days > 0 { Some(days * DAY_MS) } else { None };
    Window {
        name,
        span_ms,
        label,
    }
}

/// The first is the one meant where none is named.
const WINDOWS: [Window; 4] = [
    window("live", 0, "live sessions"),
    window("24h", 1, "last 24 hours"),
    window("7d", 7, "last 7 days"),
    window("30d", 30, "last 30 days"),
];

/// What a query asks for.
pub(super) struct Scope<'a> {
    window: &'static Window,
    /// The slug: of the continent named, or of the country's.
    continent: &'static str,
    country: Option<&'a Country>,
}

impl<'a> Scope<'a> {
    /// `scopeOf()`, or why it cannot be answered. A country is in one
    /// continent; naming another beside it is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of(
        query: &Query,
        map: &'a Outlines,
    ) -> Result<Scope<'a>, String> {
        let said = |name: &str| match query.get(name) {
            Some(Json::String(said)) => said.trim().to_string(),
            // A parameter given twice means its first.
            Some(Json::Array(all)) => {
                let first = all.first().and_then(Json::as_str);
                first.unwrap_or("").trim().to_string()
            }
            _ => String::new(),
        };
        let (window, continent, country) = (
            said("window"),
            said("continent").to_lowercase(),
            said("country").to_uppercase(),
        );
        let window = match window.as_str() {
            "" => &WINDOWS[0],
            name => {
                WINDOWS.iter().find(|w| w.name == name).ok_or_else(|| {
                    let all: Vec<&str> =
                        WINDOWS.iter().map(|w| w.name).collect();
                    format!("window must be one of {}.", all.join(", "))
                })?
            }
        };
        let continent = match continent.as_str() {
            "" => None,
            slug => Some(geo_map::continent(slug).ok_or_else(|| {
                let all: Vec<&str> =
                    CONTINENTS.iter().map(|c| c.slug).collect();
                format!("continent must be one of {}.", all.join(", "))
            })?),
        };
        let country = match country.as_str() {
            "" => None,
            iso => Some(map.country(iso).ok_or_else(|| {
                format!(
                    "country \"{iso}\" is not an ISO 3166-1 alpha-2 code on \
                     the map."
                )
            })?),
        };
        if let (Some(country), Some(continent)) = (country, continent) {
            if country.continent != continent.name {
                return Err(format!(
                    "{} is in {}, not {}.",
                    country.name, country.continent, continent.name
                ));
            }
        }
        Ok(Scope {
            window,
            continent: match country {
                Some(country) => geo_map::slug_of(&country.continent),
                None => continent.map_or("", |c| c.slug),
            },
            country,
        })
    }

    fn level(&self) -> &'static str {
        match (self.country, self.continent) {
            (Some(_), _) => "country",
            (None, "") => "world",
            (None, _) => "continent",
        }
    }

    /// Whether a country's or a continent's row is of the place drawn.
    fn holds(&self, row: &Place) -> bool {
        match (self.country, self.continent) {
            (Some(country), _) => row.country == country.iso,
            (None, "") => true,
            (None, slug) => geo_map::slug_of(&row.continent) == slug,
        }
    }
}

/// `hrefOf()`: the page's own address for a window and a place.
fn href_of(window: &Window, continent: &str, country: &str) -> String {
    let mut parts = Vec::new();
    if window.name != WINDOWS[0].name {
        parts.push(format!("window={}", window.name));
    }
    if !country.is_empty() {
        parts.push(format!("country={country}"));
    } else if !continent.is_empty() {
        parts.push(format!("continent={continent}"));
    }
    match parts.join("&") {
        none if none.is_empty() => PAGE.to_string(),
        query => format!("{PAGE}?{query}"),
    }
}

fn persons(n: i64) -> &'static str {
    if n == 1 {
        "person"
    } else {
        "people"
    }
}

/// What may be said of a place: its counts, or that they are few.
struct Shown {
    people: Option<i64>,
    sign_ins: i64,
    suppressed: bool,
    last_at: i64,
}

impl Shown {
    fn of(row: Option<&Place>, minimum: i64) -> Shown {
        let people = row.map_or(0, |row| row.people);
        Shown {
            people: (people >= minimum).then_some(people),
            sign_ins: row.map_or(0, |row| row.sign_ins),
            suppressed: people > 0 && people < minimum,
            last_at: row.map_or(0, |row| row.last_at),
        }
    }

    /// The members, on what names the place.
    fn on(&self, mut place: Json) -> Json {
        if let Some(place) = place.as_object_mut() {
            let sign_ins = self.people.map(|_| self.sign_ins);
            place.insert("people".into(), json!(self.people));
            place.insert("signIns".into(), json!(sign_ins));
            place.insert("suppressed".into(), json!(self.suppressed));
            place.insert("lastAt".into(), json!(self.last_at));
        }
        place
    }

    fn alone(&self) -> Json {
        self.on(json!({}))
    }
}

/// A country that counted anybody.
struct Counted<'a> {
    iso: &'a str,
    on_map: Option<&'a Country>,
    name: String,
    continent: &'static str,
    shown: Shown,
}

/// The counts of the place asked for, small ones held back.
struct Told<'a> {
    scope: &'a Scope<'a>,
    map: &'a Outlines,
    minimum: i64,
    continents: Vec<(&'static geo_map::Continent, Shown)>,
    countries: Vec<Counted<'a>>,
    cities: Vec<&'a Place>,
    country_only: Option<Shown>,
    /// The cities held back, and their sign-ins.
    hidden: (i64, i64),
}

impl<'a> Told<'a> {
    fn of(
        scope: &'a Scope<'a>,
        map: &'a Outlines,
        rows: &'a [Place],
        minimum: i64,
    ) -> Told<'a> {
        let at = |level: &'static str| {
            rows.iter().filter(move |row| row.level == level)
        };
        let continents = CONTINENTS.iter().map(|c| {
            let row = at("continent").find(|row| row.continent == c.name);
            (c, Shown::of(row, minimum))
        });
        let mut countries: Vec<Counted<'_>> = at("country")
            .filter(|row| !row.country.is_empty() && scope.holds(row))
            .map(|row| {
                let on_map = map.country(&row.country);
                Counted {
                    iso: &row.country,
                    on_map,
                    // A code a dataset answers for what it cannot place is
                    // kept, those sign-ins happened, and leads nowhere.
                    name: on_map.map_or_else(
                        || format!("{} (not on the map)", row.country),
                        |country| country.name.clone(),
                    ),
                    continent: geo_map::slug_of(&row.continent),
                    shown: Shown::of(Some(row), minimum),
                }
            })
            .collect();
        countries.sort_by(|a, b| {
            let people = |c: &Counted<'_>| c.shown.people.unwrap_or(0);
            people(b).cmp(&people(a)).then_with(|| a.name.cmp(&b.name))
        });
        let (mut cities, mut country_only) = (Vec::new(), None);
        let mut hidden = (0, 0);
        let of_country = at("city").filter(|_| scope.country.is_some());
        for row in of_country.filter(|row| scope.holds(row)) {
            if row.city.is_empty() {
                country_only = Some(Shown::of(Some(row), minimum));
            } else if row.people < minimum {
                hidden = (hidden.0 + 1, hidden.1 + row.sign_ins);
            } else {
                cities.push(row);
            }
        }
        cities.sort_by(|a, b| {
            b.people.cmp(&a.people).then_with(|| a.city.cmp(&b.city))
        });
        Told {
            scope,
            map,
            minimum,
            continents: continents.collect(),
            countries,
            cities,
            country_only,
            hidden,
        }
    }

    /// `drawing()`: the map as data, the map drawn from it, and its legend.
    fn drawing(&self) -> Json {
        let scope = self.scope;
        let most = self.countries.iter().filter_map(|c| c.shown.people).max();
        let most = most.unwrap_or(0);
        let mut spec = Spec {
            title: self.title(),
            ..Spec::default()
        };
        let mut areas = Map::new();
        for c in &self.countries {
            let bucket = match c.shown.people {
                Some(people) => geo_map::bucket_of(people, most),
                None => usize::from(c.shown.suppressed),
            };
            if bucket == 0 {
                continue;
            }
            let title = self.says(c);
            areas.insert(
                c.iso.to_string(),
                json!({ "bucket": bucket, "title": title }),
            );
            spec.areas.insert(c.iso.into(), Area { bucket, title });
        }
        spec.labels = self.labels();
        for c in &self.cities {
            let (Some(lon), Some(lat)) = (c.longitude, c.latitude) else {
                continue;
            };
            let within = match c.subdivision.as_str() {
                "" => String::new(),
                one => format!(", {one}"),
            };
            spec.cities.push(City {
                lon,
                lat,
                name: c.city.clone(),
                people: c.people,
                title: format!(
                    "{}{within}: {} {}, {} sign-in(s)",
                    c.city,
                    c.people,
                    persons(c.people),
                    c.sign_ins
                ),
            });
        }
        let labels = spec.labels.iter().map(|l| {
            json!({ "lon": js::num(l.lon), "lat": js::num(l.lat),
                    "text": l.text, "href": l.href })
        });
        let cities = spec.cities.iter().map(|c| {
            json!({ "lon": js::num(c.lon), "lat": js::num(c.lat),
                    "name": c.name, "people": c.people, "title": c.title })
        });
        let (labels, cities) =
            (labels.collect::<Vec<_>>(), cities.collect::<Vec<_>>());
        match scope.country {
            Some(country) => spec.iso = Some(&country.iso),
            None => spec.continent = Some(scope.continent),
        }
        let world = scope.level() == "world";
        let link = |country: &Country| match world {
            true => {
                let slug = geo_map::slug_of(&country.continent);
                href_of(scope.window, slug, "")
            }
            false => href_of(scope.window, "", &country.iso),
        };
        let drawn = geo_map::render(self.map, &spec, &link);
        json!({
            "picture": { "svg": drawn.svg, "width": js::num(drawn.width),
                         "height": js::num(drawn.height) },
            "legend": geo_map::legend_of(most),
            "map": {
                "level": scope.level(), "continent": scope.continent,
                "iso": spec.iso.unwrap_or(""), "areas": areas,
                "labels": labels, "cities": cities, "title": spec.title,
            },
        })
    }

    fn title(&self) -> String {
        let place = match (self.scope.country, self.scope.continent) {
            (Some(country), _) => country.name.as_str(),
            (None, slug) => {
                geo_map::continent(slug).map_or("the world", |c| c.name)
            }
        };
        let window = self.scope.window.label;
        format!("Where people signed in from: {place}, {window}")
    }

    // What a country's tooltip says.
    fn says(&self, c: &Counted<'_>) -> String {
        match c.shown.people {
            Some(n) => format!(
                "{}: {n} {}, {} sign-in(s)",
                c.name,
                persons(n),
                c.shown.sign_ins
            ),
            None => format!("{}: fewer than {} people", c.name, self.minimum),
        }
    }

    // The counts written on the map: a continent's on the world, and a
    // country's on its continent.
    fn labels(&self) -> Vec<Label> {
        let window = self.scope.window;
        let counted = |name: &str, people: Option<i64>| match people {
            Some(people) => format!("{name} · {people}"),
            None => name.to_string(),
        };
        match self.scope.level() {
            "world" => self
                .continents
                .iter()
                .filter(|(_, s)| s.people.is_some() || s.suppressed)
                .map(|(c, shown)| Label {
                    lon: c.label.0,
                    lat: c.label.1,
                    text: counted(c.name, shown.people),
                    href: href_of(window, c.slug, ""),
                })
                .collect(),
            "continent" => self
                .countries
                .iter()
                .filter(|c| c.shown.people.is_some())
                .filter_map(|c| {
                    let [lon, lat] = c.on_map?.label;
                    Some(Label {
                        lon,
                        lat,
                        text: counted(&c.name, c.shown.people),
                        href: href_of(window, "", c.iso),
                    })
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

impl RiskAdmin {
    /// `GET /admin-api/geolocation`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn geolocation(&self, asked: &Asked<'_>) -> Answered {
        let map = match self.outlines() {
            Ok(map) => map,
            Err(why) => return refused(500, codes::STS_RISK_0041, &why),
        };
        let scope = match Scope::of(asked.query, map) {
            Ok(scope) => scope,
            Err(why) => return refused(400, codes::STS_RISK_0042, &why),
        };
        match finish(self.geo_view(&scope, map)) {
            Ok(view) => ok(view),
            Err(why) => {
                tracing::warn!(
                    "{}: geolocation: the view failed: {}",
                    codes::STS_RISK_0041,
                    why.why
                );
                refused(500, codes::STS_RISK_0041, &why.why)
            }
        }
    }

    // Read once. Two that ask at the same time read it twice and keep one.
    fn outlines(&self) -> Result<&Outlines, String> {
        if let Some(map) = self.outlines.get() {
            return Ok(map);
        }
        let read = std::fs::read(WebRoot::from_env().join(OUTLINES))
            .map_err(|e| e.to_string())
            .and_then(|file| Outlines::read(&file));
        match read {
            Ok(map) => Ok(self.outlines.get_or_init(|| map)),
            Err(why) => {
                tracing::warn!(
                    "{}: the country outlines ({OUTLINES}) could not be \
                     read: {why}",
                    codes::STS_RISK_0041
                );
                Err("The country outlines could not be read.".into())
            }
        }
    }

    /// `geoView()`.
    async fn geo_view(
        &self,
        scope: &Scope<'_>,
        map: &Outlines,
    ) -> Result<Json, Refusal> {
        let (risk, realm) = (self.risk(), realm::current_id());
        let settings = &self.shared.deps.settings;
        let least = settings.value_of("risk.geoMinimumCount").as_int().max(1);
        let span = scope.window.span_ms;
        let counted = risk.engine.geography(span, map.continents()).await?;
        let registry = risk.datasets.registry(&realm).await?;
        Ok(told(scope, map, &counted, least, &realm, &registry))
    }
}

/// The answer, from what was counted.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn told(
    scope: &Scope<'_>,
    map: &Outlines,
    counted: &Geography,
    least: i64,
    realm: &str,
    registry: &Json,
) -> Json {
    let rows = &counted.rows;
    let find = |level: &str, of: &dyn Fn(&Place) -> bool| {
        let row = rows.iter().find(|row| row.level == level && of(row));
        Shown::of(row, least).alone()
    };
    let told = Told::of(scope, map, rows, least);
    let world = find("world", &|_| true);
    let total = match scope.level() {
        "world" => world.clone(),
        level => find(level, &|row| scope.holds(row)),
    };
    let geo = |d: &&Json| d["kind"] == "geo";
    let sets = registry["datasets"].as_array().into_iter().flatten();
    let sets: Vec<&Json> = sets.filter(geo).collect();
    let credited: Vec<&Json> = sets
        .iter()
        .filter(|d| d["state"] != "empty")
        .map(|d| &d["provider"])
        .collect();
    let credits = registry["attributions"].as_array().into_iter().flatten();
    json!({
        "ok": true,
        "realm": realm,
        "window": scope.window.name,
        "windows": WINDOWS.map(|w| w.name),
        "level": scope.level(),
        "continent": geo_map::continent(scope.continent).map(|c| {
            json!({ "continent": c.slug, "name": c.name })
        }),
        "country": scope.country.map(|c| {
            json!({ "iso": c.iso, "name": c.name })
        }),
        "minimumCount": least,
        "database": counted.in_database,
        "since": counted.since,
        "liveSessions": counted.live_sessions,
        "total": total,
        "world": world,
        "continents": told.continents.iter().map(|(c, shown)| {
            shown.on(json!({ "continent": c.slug, "name": c.name }))
        }).collect::<Vec<Json>>(),
        "countries": told.countries.iter().map(|c| {
            c.shown.on(json!({ "iso": c.iso, "onMap": c.on_map.is_some(),
                               "name": c.name, "continent": c.continent }))
        }).collect::<Vec<Json>>(),
        // An address that no dataset placed.
        "unknown": find("country", &|row| row.country.is_empty()),
        "cities": told.cities.iter().map(|c| {
            json!({ "city": c.city, "subdivision": c.subdivision,
                    "latitude": c.latitude.map(js::num),
                    "longitude": c.longitude.map(js::num),
                    "people": c.people, "signIns": c.sign_ins,
                    "lastAt": c.last_at })
        }).collect::<Vec<Json>>(),
        "countryOnly": told.country_only.as_ref().map(Shown::alone),
        "hidden": { "cities": told.hidden.0, "signIns": told.hidden.1 },
        "datasets": sets.iter().map(|d| {
            json!({ "dataset": d["dataset"], "title": d["title"],
                    "state": d["state"], "version": d["activeVersion"] })
        }).collect::<Vec<Json>>(),
        "attributions": credits
            .filter(|a| credited.contains(&&a["provider"]))
            .collect::<Vec<&Json>>(),
        "outlines": map.source,
        "drawing": told.drawing(),
        "noDataColour": geo_map::NO_DATA,
    })
}
