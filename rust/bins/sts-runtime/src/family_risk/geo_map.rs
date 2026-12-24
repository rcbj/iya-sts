// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE MAP OF WHERE PEOPLE SIGNED IN FROM (`web_geo_map.ts`): the world, a
//! continent or a country in the Equal Earth projection, each country
//! filled by its count and, on a country, its cities as circles.
//!
//! The console lays the same picture out in the browser from the answer's
//! `drawing.map`, and the two are the same to the byte: every number here is
//! worked out in the order it is there, and written as `toFixed(1)` writes
//! it.
//!
//! The outlines are Natural Earth's 1:50m countries, public domain, which
//! the console fetches from `/admin/geo-outlines.json`.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde::Deserialize;
use serde_json::{json, Map, Value as Json};

const INK: &str = "#222";
const INDIGO: &str = "#12107c";
const QUIET: &str = "#666";
const PAPER: &str = "#fff";
const WASH: &str = "#eceaf6";
/// The five fills of the count scale, lightest to darkest.
const RAMP: [&str; 5] = ["#a7a2dc", "#857fcb", "#6159b6", "#3b3598", "#12107c"];
/// The fill of a country that counts nobody.
pub const NO_DATA: &str = "#e4e4ea";
const CONTEXT: &str = "#efeff3";
const OCEAN: &str = "#f7f8fb";
const GRATICULE: &str = "#e3e6ee";
const BORDER: &str = "#ffffff";

const WIDTH: f64 = 960.0;
const MIN_HEIGHT: f64 = 260.0;
const MAX_HEIGHT: f64 = 620.0;
const MARGIN: f64 = 12.0;
/// A point closer than this to the last one kept is not written.
const THIN_PX: f64 = 0.7;
/// A counted country smaller than this on screen also gets a dot.
const DOT_BELOW_PX: f64 = 7.0;
const LABEL_SIZE: f64 = 12.0;
const CITY_LABEL_SIZE: f64 = 11.0;

// Equal Earth's coefficients (Šavrič, Patterson and Jenny, 2018).
const A1: f64 = 1.340264;
const A2: f64 = -0.081106;
const A3: f64 = 0.000893;
const A4: f64 = 0.003796;

/// A box in degrees, its longitudes relative to the meridian `lon0`.
#[derive(Clone, Copy, Debug)]
pub struct View {
    lon0: f64,
    west: f64,
    east: f64,
    south: f64,
    north: f64,
}

const fn view(lon0: f64, x: (f64, f64), y: (f64, f64)) -> View {
    View {
        lon0,
        west: x.0,
        east: x.1,
        south: y.0,
        north: y.1,
    }
}

const WORLD: View = view(0.0, (-180.0, 180.0), (-58.0, 84.0));

/// A continent: the slug a query names it by, what Natural Earth calls it,
/// and the view it is drawn in.
pub struct Continent {
    pub slug: &'static str,
    pub name: &'static str,
    /// Where its total is written on the world: on land, clear of the rest.
    pub label: (f64, f64),
    view: View,
}

pub const CONTINENTS: [Continent; 7] = [
    Continent {
        slug: "africa",
        name: "Africa",
        label: (18.0, 8.0),
        view: view(17.0, (-38.0, 38.0), (-36.0, 38.0)),
    },
    Continent {
        slug: "antarctica",
        name: "Antarctica",
        label: (0.0, -72.0),
        view: view(0.0, (-180.0, 180.0), (-90.0, -55.0)),
    },
    Continent {
        slug: "asia",
        name: "Asia",
        label: (88.0, 46.0),
        view: view(95.0, (-70.0, 55.0), (-12.0, 56.0)),
    },
    Continent {
        slug: "europe",
        name: "Europe",
        label: (22.0, 55.0),
        view: view(12.0, (-37.0, 33.0), (34.0, 72.0)),
    },
    Continent {
        slug: "north-america",
        name: "North America",
        label: (-102.0, 44.0),
        view: view(-100.0, (-70.0, 52.0), (6.0, 78.0)),
    },
    Continent {
        slug: "oceania",
        name: "Oceania",
        label: (134.0, -25.0),
        view: view(160.0, (-50.0, 32.0), (-48.0, 22.0)),
    },
    Continent {
        slug: "south-america",
        name: "South America",
        label: (-60.0, -14.0),
        view: view(-60.0, (-26.0, 28.0), (-56.0, 14.0)),
    },
];

#[tracing::instrument(level = "trace")]
pub fn continent(slug: &str) -> Option<&'static Continent> {
    CONTINENTS.iter().find(|c| c.slug == slug)
}

/// `slugOf()`: the slug a continent's name is filed under, or nothing.
#[tracing::instrument(level = "trace")]
pub fn slug_of(name: &str) -> &'static str {
    let found = CONTINENTS.iter().find(|c| c.name == name);
    found.map_or("", |c| c.slug)
}

/// One country's outline.
#[derive(Clone, Debug, Deserialize)]
pub struct Country {
    pub iso: String,
    pub name: String,
    pub continent: String,
    pub label: [f64; 2],
    /// Each polygon's rings, each ring its longitudes and latitudes in turn.
    polygons: Vec<Vec<Vec<f64>>>,
}

/// The outlines and where they are from.
#[derive(Debug)]
pub struct Outlines {
    pub countries: Vec<Country>,
    by_iso: HashMap<String, usize>,
    /// The file's provenance, which the page credits.
    pub source: Map<String, Json>,
}

impl Outlines {
    /// `natural_earth/countries.json`, read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(file: &[u8]) -> Result<Outlines, String> {
        #[derive(Deserialize)]
        struct File {
            countries: Vec<Country>,
            #[serde(flatten)]
            source: Map<String, Json>,
        }
        let file: File =
            serde_json::from_slice(file).map_err(|e| e.to_string())?;
        let named = file.countries.iter().enumerate();
        Ok(Outlines {
            by_iso: named.map(|(at, c)| (c.iso.clone(), at)).collect(),
            countries: file.countries,
            source: file.source,
        })
    }

    #[tracing::instrument(level = "trace", skip(self))]
    pub fn country(&self, iso: &str) -> Option<&Country> {
        self.countries.get(*self.by_iso.get(iso)?)
    }

    /// Each country's continent, for the store's count.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn continents(&self) -> Vec<(String, String)> {
        let all = self.countries.iter();
        all.map(|c| (c.iso.clone(), c.continent.clone())).collect()
    }
}

/// `bucketOf()`: a count's step on the scale, 1 to 5, against the largest
/// drawn; 0 for none. Logarithmic, because sign-ins are.
#[tracing::instrument(level = "trace")]
pub fn bucket_of(n: i64, max: i64) -> usize {
    let steps = RAMP.len() as f64;
    if n <= 0 {
        return 0;
    }
    if max <= 1 {
        return RAMP.len();
    }
    let at = steps * (1.0 + n as f64).ln() / (1.0 + max as f64).ln();
    at.ceil().clamp(1.0, steps) as usize
}

/// `legendOf()`: each step's colour and the counts it stands for. Where a
/// step begins is searched for, so that a large count costs no more.
#[tracing::instrument(level = "debug")]
pub fn legend_of(max: i64) -> Vec<Json> {
    let mut out = Vec::new();
    let mut low = 1;
    for (step, colour) in (1..).zip(RAMP) {
        if low > max.max(1) {
            break;
        }
        if bucket_of(low, max) != step {
            continue;
        }
        let (mut high, mut over) = (low, max.max(low) + 1);
        while over - high > 1 {
            let middle = high + (over - high) / 2;
            if bucket_of(middle, max) == step {
                high = middle;
            } else {
                over = middle;
            }
        }
        out.push(json!({ "colour": colour, "from": low, "to": high }));
        low = high + 1;
    }
    out
}

// Hot paths from here to `polygon_path()`, once for every point of every
// ring: no spans.

/// `Number.prototype.toFixed(1)`: a half goes away from zero, where Rust
/// writes the even neighbour.
fn fixed(out: &mut String, x: f64) {
    let quarters = x.abs() * 4.0;
    let written = if quarters.fract() == 0.0 && quarters % 2.0 == 1.0 {
        let tenths = (x.abs() * 10.0 + 0.5).floor() as i64;
        let sign = if x < 0.0 { "-" } else { "" };
        write!(out, "{sign}{}.{}", tenths / 10, tenths % 10)
    } else {
        // A zero loses its sign.
        write!(out, "{:.1}", if x == 0.0 { 0.0 } else { x })
    };
    // Writing to a string does not fail.
    debug_assert!(written.is_ok());
}

fn tenth(x: f64) -> String {
    let mut out = String::new();
    fixed(&mut out, x);
    out
}

/// Equal Earth, of a longitude relative to the view's meridian.
fn project(lon: f64, lat: f64) -> (f64, f64) {
    let m = 3f64.sqrt() / 2.0;
    let rad = std::f64::consts::PI / 180.0;
    let lambda = lon * rad;
    let theta = (m * (lat * rad).sin()).asin();
    let t2 = theta * theta;
    let t6 = t2 * t2 * t2;
    (
        lambda * theta.cos()
            / (m * (A1 + 3.0 * A2 * t2 + t6 * (7.0 * A3 + 9.0 * A4 * t2))),
        theta * (A1 + A2 * t2 + t6 * (A3 + A4 * t2)),
    )
}

/// A longitude relative to `lon0`. The outlines are cut at ±180, and a point
/// on the cut stays on the side it came from.
fn relative(lon: f64, lon0: f64) -> f64 {
    let r = ((lon - lon0 + 540.0) % 360.0) - 180.0;
    if r == -180.0 && lon > lon0 {
        180.0
    } else {
        r
    }
}

/// `[left, right, top, bottom]`.
type Bounds = [f64; 4];
const NOWHERE: Bounds = [
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::INFINITY,
    f64::NEG_INFINITY,
];

fn reach(b: &mut Bounds, (x, y): (f64, f64)) {
    b[0] = b[0].min(x);
    b[1] = b[1].max(x);
    b[2] = b[2].min(y);
    b[3] = b[3].max(y);
}

fn join(b: &mut Bounds, other: &Bounds) {
    reach(b, (other[0], other[2]));
    reach(b, (other[1], other[3]));
}

/// Where a view is on the screen.
struct Frame {
    scale: f64,
    x: f64,
    y: f64,
    height: f64,
    lon0: f64,
}

impl Frame {
    // The bounds are sampled on a grid: a meridian is a curve here.
    fn of(view: &View) -> Frame {
        let mut b = NOWHERE;
        for i in 0..=12 {
            for j in 0..=12 {
                let along = (view.east - view.west) * f64::from(i) / 12.0;
                let up = (view.north - view.south) * f64::from(j) / 12.0;
                reach(&mut b, project(view.west + along, view.south + up));
            }
        }
        let [x0, x1, y0, y1] = b;
        let mut scale = (WIDTH - 2.0 * MARGIN) / (x1 - x0).max(1e-9);
        let mut height = (y1 - y0) * scale + 2.0 * MARGIN;
        if height > MAX_HEIGHT {
            scale = (MAX_HEIGHT - 2.0 * MARGIN) / (y1 - y0).max(1e-9);
            height = MAX_HEIGHT;
        }
        height = height.max(MIN_HEIGHT);
        Frame {
            scale,
            x: (WIDTH - (x1 - x0) * scale) / 2.0 - x0 * scale,
            y: (height - (y1 - y0) * scale) / 2.0 + y1 * scale,
            height: (height + 0.5).floor(),
            lon0: view.lon0,
        }
    }

    fn at(&self, lon: f64, lat: f64) -> (f64, f64) {
        let (x, y) = project(relative(lon, self.lon0), lat);
        (self.x + x * self.scale, self.y - y * self.scale)
    }

    fn holds(&self, (x, y): (f64, f64)) -> bool {
        (0.0..=WIDTH).contains(&x) && (0.0..=self.height).contains(&y)
    }
}

/// One polygon as path data, thinned, and its box on the screen. A ring
/// whose longitude jumps by more than half the globe crossed the view's far
/// side, and the stroke is broken there.
fn polygon_path(frame: &Frame, polygon: &[Vec<f64>]) -> (String, Bounds) {
    let mut d = String::new();
    let mut all = NOWHERE;
    for ring in polygon {
        let mut part = String::new();
        let mut last: Option<(f64, f64, f64)> = None;
        let (mut points, mut b) = (0, NOWHERE);
        let mut pairs = ring.chunks_exact(2).peekable();
        while let Some(pair) = pairs.next() {
            let rel = relative(pair[0], frame.lon0);
            let (x, y) = frame.at(pair[0], pair[1]);
            let jump =
                last.is_some_and(|(_, _, was)| (rel - was).abs() > 180.0);
            if let Some(held) = &mut last {
                held.2 = rel;
                if !jump
                    && pairs.peek().is_some()
                    && (x - held.0).abs() < THIN_PX
                    && (y - held.1).abs() < THIN_PX
                {
                    continue;
                }
            }
            part.push(if last.is_none() || jump { 'M' } else { 'L' });
            fixed(&mut part, x);
            part.push(' ');
            fixed(&mut part, y);
            last = Some((x, y, rel));
            points += 1;
            reach(&mut b, (x, y));
        }
        if points < 3 || (b[1] - b[0] < 0.5 && b[3] - b[2] < 0.5) {
            continue;
        }
        d.push_str(&part);
        d.push('Z');
        join(&mut all, &b);
    }
    (d, all)
}

/// `countryView()`: the country's largest piece and the pieces near it, with
/// its cities, and a margin round them.
fn country_view(country: &Country, cities: &[City]) -> View {
    let lon0 = country.label[0];
    let boxes: Vec<Bounds> = country
        .polygons
        .iter()
        .map(|polygon| {
            let mut b = NOWHERE;
            for p in polygon.first().into_iter().flat_map(|r| r.chunks_exact(2))
            {
                reach(&mut b, (relative(p[0], lon0), p[1]));
            }
            b
        })
        .collect();
    let area = |b: &Bounds| (b[1] - b[0]) * (b[3] - b[2]);
    // The first of the largest.
    let largest = boxes.iter().fold(None, |most: Option<&Bounds>, b| {
        most.filter(|m| area(m) >= area(b)).or(Some(b))
    });
    let main = largest.copied().unwrap_or([-5.0, 5.0, -5.0, 5.0]);
    let near = 15f64.max(main[1] - main[0]).max(main[3] - main[2]);
    let mut b = main;
    for one in &boxes {
        let cx = (one[0] + one[1]) / 2.0;
        let cy = (one[2] + one[3]) / 2.0;
        let dx = 0f64.max(main[0] - cx).max(cx - main[1]);
        let dy = 0f64.max(main[2] - cy).max(cy - main[3]);
        if dx <= near && dy <= near {
            join(&mut b, one);
        }
    }
    for city in cities {
        reach(&mut b, (relative(city.lon, lon0), city.lat));
    }
    let x = 1.5f64.max((b[1] - b[0]) * 0.1);
    let y = 1.5f64.max((b[3] - b[2]) * 0.1);
    View {
        lon0,
        west: (-180f64).max(b[0] - x),
        east: 180f64.min(b[1] + x),
        south: (-89f64).max(b[2] - y),
        north: 89f64.min(b[3] + y),
    }
}

/// The lines of longitude and latitude inside the view.
fn graticule(frame: &Frame, view: &View) -> String {
    let span = (view.east - view.west).max(view.north - view.south);
    let step = match span {
        s if s > 150.0 => 30.0,
        s if s > 40.0 => 10.0,
        s if s > 12.0 => 5.0,
        _ => 2.0,
    };
    let mut d = String::new();
    let mut add = |first: bool, (x, y): (f64, f64)| {
        d.push(if first { 'M' } else { 'L' });
        fixed(&mut d, x);
        d.push(' ');
        fixed(&mut d, y);
    };
    let mut lon = ((view.west + view.lon0) / step).ceil() * step;
    while lon <= view.east + view.lon0 {
        let mut lat = view.south;
        while lat <= view.north {
            add(lat == view.south, frame.at(lon, lat));
            lat += 1.0;
        }
        lon += step;
    }
    let mut lat = (view.south / step).ceil() * step;
    while lat <= view.north {
        let mut rel = view.west;
        while rel <= view.east {
            add(rel == view.west, frame.at(rel + view.lon0, lat));
            rel += 1.0;
        }
        lat += step;
    }
    format!(
        "<path d=\"{d}\" fill=\"none\" stroke=\"{GRATICULE}\" \
         stroke-width=\"0.6\"/>"
    )
}

fn escape_xml(text: &str) -> String {
    sts_http::express::escape_html(text).replace("&#39;", "&apos;")
}

/// `DelegationMap.textWidth()`: about as wide as a text is drawn.
fn text_width(text: &str, size: f64) -> f64 {
    let units = text.chars().fold(0.0, |sum, c| {
        let one = match c {
            c if "iljtfIr.,:;!|'`[](){}".contains(c) => 0.36,
            c if "mwMW@%".contains(c) => 0.95,
            'A'..='Z' => 0.73,
            _ => 0.58,
        };
        // A character of two UTF-16 units is measured twice.
        (0..c.len_utf16()).fold(sum, |sum, _| sum + one)
    });
    units * size
}

/// A label with a white halo, so that it reads over any fill.
fn written(
    at: (f64, f64),
    text: &str,
    size: f64,
    (weight, anchor): (&str, &str),
) -> String {
    format!(
        "<text x=\"{}\" y=\"{}\" font-size=\"{size}\" \
         font-weight=\"{weight}\" text-anchor=\"{anchor}\" fill=\"{INK}\" \
         stroke=\"{PAPER}\" stroke-width=\"3\" stroke-linejoin=\"round\" \
         paint-order=\"stroke\">{}</text>",
        tenth(at.0),
        tenth(at.1),
        escape_xml(text)
    )
}

/// How dark a country is, and what it says.
#[derive(Clone, Debug)]
pub struct Area {
    pub bucket: usize,
    pub title: String,
}

/// A count written on the map.
#[derive(Clone, Debug)]
pub struct Label {
    pub lon: f64,
    pub lat: f64,
    pub text: String,
    pub href: String,
}

/// A city of the country drawn.
#[derive(Clone, Debug)]
pub struct City {
    pub lon: f64,
    pub lat: f64,
    pub name: String,
    pub people: i64,
    pub title: String,
}

/// What is drawn.
#[derive(Clone, Debug, Default)]
pub struct Spec<'a> {
    /// The continent's slug, at that level.
    pub continent: Option<&'a str>,
    /// The country's code, at that level.
    pub iso: Option<&'a str>,
    /// Every country that counted anybody, by its code.
    pub areas: HashMap<String, Area>,
    pub labels: Vec<Label>,
    pub cities: Vec<City>,
    pub title: String,
}

/// A picture and its size.
#[derive(Clone, Debug)]
pub struct Drawn {
    pub svg: String,
    pub width: f64,
    pub height: f64,
}

/// Where a label may stand: inside the picture and on no other.
struct Placed {
    height: f64,
    taken: Vec<[f64; 4]>,
}

impl Placed {
    /// Whether `[left, top, right, bottom]` is free, which it then is not.
    fn take(&mut self, b: [f64; 4]) -> bool {
        let outside =
            b[0] < 0.0 || b[2] > WIDTH || b[1] < 0.0 || b[3] > self.height;
        let meets = |o: &[f64; 4]| {
            b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1]
        };
        if outside || self.taken.iter().any(meets) {
            return false;
        }
        self.taken.push(b);
        true
    }
}

/// `render()`. `link` answers where a country leads, or nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn render(
    outlines: &Outlines,
    spec: &Spec<'_>,
    link: &dyn Fn(&Country) -> String,
) -> Drawn {
    let focus = spec.iso.and_then(|iso| outlines.country(iso));
    let view = match (focus, spec.continent.and_then(continent)) {
        (Some(country), _) => country_view(country, &spec.cities),
        (None, Some(continent)) => continent.view,
        (None, None) => WORLD,
    };
    let frame = Frame::of(&view);
    let height = frame.height;
    let (mut shapes, mut dots) = (String::new(), String::new());
    for c in &outlines.countries {
        let (mut d, mut b) = (String::new(), NOWHERE);
        for polygon in &c.polygons {
            let (path, on) = polygon_path(&frame, polygon);
            let seen = on[1] >= 0.0
                && on[0] <= WIDTH
                && on[3] >= 0.0
                && on[2] <= height;
            if !path.is_empty() && seen {
                d.push_str(&path);
                join(&mut b, &on);
            }
        }
        let area = spec.areas.get(&c.iso);
        let colour = area.and_then(|a| RAMP.get(a.bucket.checked_sub(1)?));
        let own = focus.is_some_and(|f| f.iso == c.iso);
        // A country's own view is about its cities, so it is pale itself.
        let fill = match (own, colour) {
            (true, _) => WASH,
            (false, Some(colour)) => colour,
            (false, None) if focus.is_some() => CONTEXT,
            (false, None) => NO_DATA,
        };
        let title = escape_xml(area.map_or(&c.name, |a| &a.title));
        let href = link(c);
        let wrap = |inner: String| match href.is_empty() {
            true => format!("<g>{inner}</g>"),
            false => {
                format!("<a href=\"{}\">{inner}</a>", escape_xml(&href))
            }
        };
        if !d.is_empty() {
            let (stroke, wide) = if own { (INK, "1") } else { (BORDER, "0.6") };
            shapes.push_str(&wrap(format!(
                "<title>{title}</title><path d=\"{d}\" fill=\"{fill}\" \
                 stroke=\"{stroke}\" stroke-width=\"{wide}\" \
                 stroke-linejoin=\"round\" fill-rule=\"evenodd\"/>"
            )));
        }
        // A counted country too small to see: a dot at its label point.
        let small = d.is_empty()
            || (b[1] - b[0] < DOT_BELOW_PX && b[3] - b[2] < DOT_BELOW_PX);
        if let (Some(colour), true, None) = (colour, small, spec.iso) {
            let at = frame.at(c.label[0], c.label[1]);
            if frame.holds(at) {
                dots.push_str(&wrap(format!(
                    "<title>{title}</title><circle cx=\"{}\" cy=\"{}\" \
                     r=\"4\" fill=\"{colour}\" stroke=\"{INK}\" \
                     stroke-width=\"0.8\"/>",
                    tenth(at.0),
                    tenth(at.1)
                )));
            }
        }
    }
    let mut placed = Placed {
        height,
        taken: Vec::new(),
    };
    let mut texts = String::new();
    for label in &spec.labels {
        let at = frame.at(label.lon, label.lat);
        let wide = text_width(&label.text, LABEL_SIZE) + 6.0;
        let stands = [
            at.0 - wide / 2.0,
            at.1 - LABEL_SIZE,
            at.0 + wide / 2.0,
            at.1 + 4.0,
        ];
        // One that would lie on another is left to its tooltip.
        if !placed.take(stands) {
            continue;
        }
        let text = written(at, &label.text, LABEL_SIZE, ("600", "middle"));
        let href = escape_xml(&label.href);
        texts.push_str(&format!("<a href=\"{href}\">{text}</a>"));
    }
    // The biggest first, so that a small one on top stays visible, and an
    // area in proportion to its people.
    let mut cities: Vec<&City> = spec.cities.iter().collect();
    cities.sort_by_key(|city| std::cmp::Reverse(city.people));
    let most = cities.first().map_or(1, |city| city.people).max(1);
    let mut circles = String::new();
    for city in cities {
        let (x, y) = frame.at(city.lon, city.lat);
        let r = 4.0 + 14.0 * (city.people as f64 / most as f64).sqrt();
        circles.push_str(&format!(
            "<g><title>{}</title><circle cx=\"{}\" cy=\"{}\" r=\"{}\" \
             fill=\"{INDIGO}\" fill-opacity=\"0.72\" stroke=\"{PAPER}\" \
             stroke-width=\"2\"/></g>",
            escape_xml(&city.title),
            tenth(x),
            tenth(y),
            tenth(r)
        ));
        let text = format!("{} · {}", city.name, city.people);
        let wide = text_width(&text, CITY_LABEL_SIZE) + 4.0;
        let x = x + r + 3.0;
        if placed.take([x, y - CITY_LABEL_SIZE + 2.0, x + wide, y + 5.0]) {
            let at = (x, y + 4.0);
            let look = ("400", "start");
            texts.push_str(&written(at, &text, CITY_LABEL_SIZE, look));
        }
    }
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"geo-map\" \
         viewBox=\"0 0 {WIDTH} {height}\" width=\"100%\" role=\"img\" \
         aria-labelledby=\"geo-map-title\" \
         font-family=\"system-ui, sans-serif\">\
         <title id=\"geo-map-title\">{}</title>\
         <rect x=\"0\" y=\"0\" width=\"{WIDTH}\" height=\"{height}\" \
         fill=\"{OCEAN}\"/>{}{shapes}{dots}{circles}{texts}\
         <rect x=\"0.5\" y=\"0.5\" width=\"{}\" height=\"{}\" fill=\"none\" \
         stroke=\"{QUIET}\" stroke-opacity=\"0.35\"/></svg>",
        escape_xml(&spec.title),
        graticule(&frame, &view),
        WIDTH - 1.0,
        height - 1.0
    );
    Drawn {
        svg,
        width: WIDTH,
        height,
    }
}
