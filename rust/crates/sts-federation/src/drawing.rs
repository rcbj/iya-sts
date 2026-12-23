// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE GRAPH AS A PICTURE (`web_federation_diagram.ts`): who asks this
//! service on the left, this service in the middle, whom it asks on the
//! right. The shapes, the colours, the words and their sentences are
//! Node's.
//!
//! WHERE A BOX STANDS IS THIS MODULE'S OWN. Node lays a graph of any shape
//! out with `dagre`; every line of this one touches the box in the middle,
//! so it is three columns, and each line's words have a place of their own
//! beside it. The console lays its own picture out from the answer's data;
//! this one is `svg`, and what `?format=svg` answers.

use std::collections::HashMap;

use serde_json::Value as Json;
use sts_saml::model::escape;

use crate::graph::{Edge, Graph};

const INK: &str = "#222";
const INDIGO: &str = "#12107c";
const GREEN: &str = "#0b6b4f";
const AMBER: &str = "#8a6d00";
const RED: &str = "#b00020";
const QUIET: &str = "#666";
const LINE: &str = "#d5d5dd";
const PAPER: &str = "#fff";
const WASH: &str = "#eceaf6";

const LABEL_SIZE: f64 = 12.0;
const SUB_SIZE: f64 = 10.0;
const EDGE_SIZE: f64 = 10.0;
const LINE_HEIGHT: f64 = 13.0;
const BOX_PAD_X: f64 = 14.0;
const BOX_PAD_Y: f64 = 8.0;
const MIN_BOX_W: f64 = 96.0;
const MAX_BOX_W: f64 = 250.0;
const HEX_PAD_X: f64 = 22.0;
const LABEL_PAD_X: f64 = 5.0;
const LABEL_PAD_Y: f64 = 3.0;
const MAX_LABEL_CHARS: usize = 30;
/// Between a box and the words of its line.
const GAP: f64 = 66.0;
/// Between two boxes of a column, and between two lines of one box.
const NODE_SEP: f64 = 30.0;
const EDGE_SEP: f64 = 22.0;
const MARGIN: f64 = 20.0;

/// A picture and its size.
#[derive(Debug, Clone, Default)]
pub struct Drawn {
    pub svg: String,
    pub width: u64,
    pub height: u64,
}

/// How it is drawn.
#[derive(Debug, Clone, Default)]
pub struct Options<'a> {
    /// What the picture is called.
    pub label: &'a str,
    /// Where a box links, by its id; `None` for a picture with no links.
    pub links: Option<&'a HashMap<String, String>>,
    /// Whether this realm verifies the credentials it is shown.
    pub verifies_credentials: bool,
}

struct Look<'a> {
    hexagon: bool,
    colour: &'static str,
    dashed: bool,
    fill: &'static str,
    label: &'a str,
    sublabel: String,
    title: String,
}

struct Placed<'a> {
    id: &'a str,
    look: Look<'a>,
    lines: Vec<String>,
    under: Vec<String>,
    width: f64,
    height: f64,
    /// The centre.
    x: f64,
    y: f64,
}

struct Words {
    lines: Vec<String>,
    width: f64,
    height: f64,
    x: f64,
    y: f64,
}

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

fn count(row: &Json, name: &str) -> i64 {
    row[name].as_i64().unwrap_or(0)
}

// A number of the picture, to a tenth.
fn n(value: f64) -> f64 {
    (value * 10.0 + 0.5).floor() / 10.0
}

// About as wide as the text is drawn.
fn text_width(text: &str, size: f64) -> f64 {
    let units: f64 = text
        .chars()
        .map(|c| match c {
            c if "iljtfIr.,:;!|'`[](){}".contains(c) => 0.36,
            c if "mwMW@%".contains(c) => 0.95,
            'A'..='Z' => 0.73,
            _ => 0.58,
        })
        .sum();
    units * size
}

// An identifier on lines, broken after the characters one is made of. What
// does not fit is marked on the last.
fn wrapped(text: &str, most: usize, lines: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let (mut line, mut length) = (String::new(), 0);
    let mut drawn = 0;
    for c in text.chars() {
        line.push(c);
        length += 1;
        let breaks = "/@.-_:+ ".contains(c) && length + 6 >= most;
        if length >= most || breaks {
            drawn += length;
            out.push(std::mem::take(&mut line));
            length = 0;
            if out.len() == lines {
                break;
            }
        }
    }
    if !line.is_empty() && out.len() < lines {
        drawn += length;
        out.push(line);
    }
    if out.is_empty() {
        return vec![String::new()];
    }
    if drawn < text.chars().count() {
        if let Some(last) = out.last_mut() {
            *last = last.chars().take(most.max(2) - 1).collect();
            last.push('…');
        }
    }
    out
}

fn cut(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.to_string();
    }
    let kept: String = text.chars().take(most - 1).collect();
    format!("{kept}…")
}

// `lookOf()`: a hexagon is an identity service and a rectangle what consumes
// from one; a dashed outline is somebody else's.
fn look_of(node: &Json) -> Look<'_> {
    let label = text(node, "label");
    let of = |hexagon, foreign, sublabel: &str, title: String| Look {
        hexagon,
        colour: if foreign { GREEN } else { INDIGO },
        dashed: foreign,
        fill: PAPER,
        label,
        sublabel: sublabel.to_string(),
        title,
    };
    match text(node, "kind") {
        "sts" => {
            let realm = match text(node, "realm") {
                "" => "default",
                id => id,
            };
            let name = match text(node, "realmName") {
                "" => realm,
                name => name,
            };
            Look {
                fill: WASH,
                ..of(
                    true,
                    false,
                    &format!("trust realm {name}"),
                    format!(
                        "This service, in the trust realm \"{realm}\". Every \
                         relationship on this picture belongs to this realm \
                         and to no other: the register is per realm, so an \
                         id that names a relationship in another realm names \
                         nothing here."
                    ),
                )
            }
        }
        "application" => of(
            false,
            false,
            "an application here",
            "An application registered in this realm whose people are \
             authenticated through a federation relationship. It is an entry \
             under ou=applications; what points it at a partner is \
             appFederationRelationship on that entry."
                .to_string(),
        ),
        "partner-sp" => {
            let peer = match text(node, "peer") {
                peer if peer.is_empty() || peer == label => String::new(),
                peer => format!(". Its own name for itself is \"{peer}\""),
            };
            let known = match text(node, "application") {
                "" => String::new(),
                id => {
                    format!(
                        "; this service knows it as the application \"{id}\""
                    )
                }
            };
            of(
                false,
                true,
                "a foreign service provider",
                format!(
                    "A FOREIGN SERVICE PROVIDER. It asks this service to \
                     authenticate somebody and consumes what this service \
                     issues{peer}{known}."
                ),
            )
        }
        _ => of(
            true,
            true,
            "a foreign identity provider",
            "A FOREIGN IDENTITY PROVIDER. It authenticates the person and \
             this service consumes what it issues. Nothing about it is \
             checked here except its SIGNATURE, against the certificate \
             configured on the relationship — which is the one thing this \
             service does check."
                .to_string(),
        ),
    }
}

fn placed(node: &Json) -> Placed<'_> {
    let look = look_of(node);
    let lines = wrapped(look.label, MAX_LABEL_CHARS, 2);
    let under = wrapped(&look.sublabel, MAX_LABEL_CHARS + 6, 2);
    let widest = |all: &[String], size: f64| {
        let widths = all.iter().map(|one| text_width(one, size));
        widths.fold(0.0, f64::max)
    };
    let words = widest(&lines, LABEL_SIZE).max(widest(&under, SUB_SIZE));
    let tall = text_height(&lines, &under);
    let (width, height) = if look.hexagon {
        let wide = words + HEX_PAD_X * 2.0 + 26.0;
        (
            wide.clamp(MIN_BOX_W + 40.0, MAX_BOX_W + 40.0),
            (tall + BOX_PAD_Y * 2.0 + 8.0).max(58.0),
        )
    } else {
        let wide = words + BOX_PAD_X * 2.0;
        (
            wide.clamp(MIN_BOX_W, MAX_BOX_W),
            (tall + BOX_PAD_Y * 2.0).max(40.0),
        )
    };
    Placed {
        id: text(node, "id"),
        look,
        lines,
        under,
        width,
        height,
        x: 0.0,
        y: 0.0,
    }
}

fn text_height(lines: &[String], under: &[String]) -> f64 {
    lines.len() as f64 * LINE_HEIGHT
        + under.len() as f64 * (LINE_HEIGHT - 2.0)
        + 2.0
}

struct Stroke {
    colour: &'static str,
    dash: &'static str,
    weight: f64,
}

// `edgeLook()`: the relationship's state and nothing else.
fn stroke_of(edge: &Edge, row: &Json) -> Stroke {
    let on = |name: &str| row[name] == true;
    let of = |colour, dash, weight| Stroke {
        colour,
        dash,
        weight,
    };
    if on("enabled") && !on("ready") {
        return of(RED, "5 3", 1.8);
    }
    if !on("enabled") {
        return of(QUIET, "4 3", 1.3);
    }
    let brokers = !text(row, "brokersTo").is_empty();
    if edge.relation == "asks" && brokers && !on("brokerUsable") {
        return of(AMBER, "6 3", 1.7);
    }
    of(GREEN, "", 1.8)
}

fn people_and_sign_ins(row: &Json) -> String {
    let (users, times) = (count(row, "users"), count(row, "authentications"));
    format!(
        "{users} {}, {times} sign-in{}",
        if users == 1 { "person" } else { "people" },
        if times == 1 { "" } else { "s" }
    )
}

fn usage_text(usage: &Json) -> Option<String> {
    if usage.is_null() {
        return None;
    }
    if count(usage, "authentications") != 0 {
        return Some(people_and_sign_ins(usage));
    }
    let never = if usage["configured"] == false {
        "no longer configured"
    } else {
        "never used"
    };
    Some(never.to_string())
}

// `edgeLabelLines()`: three at most.
fn words_of(edge: &Edge, row: &Json) -> Vec<String> {
    let protocol = cut(text(row, "protocolLabel"), 20);
    let mut lines = match edge.relation {
        "signs-in" => vec![format!("via {}", cut(text(row, "id"), 24))],
        "asks" => vec![
            format!("asks · {protocol}"),
            match text(row, "brokersTo") {
                "" => cut(text(row, "mechanismLabel"), 32),
                onward => format!("brokered to {}", cut(onward, 20)),
            },
        ],
        _ => {
            let both = row["signsIn"] != false && row["signalsEnabled"] == true;
            let signals = if both { " · signals" } else { "" };
            let apps = match count(row, "applicationCount") {
                0 => String::new(),
                1 => " · 1 app".to_string(),
                many => format!(" · {many} apps"),
            };
            vec![
                cut(text(row, "id"), 24),
                format!("{protocol}{signals}{apps}"),
            ]
        }
    };
    if edge.relation == "consumes" {
        if count(row, "authentications") != 0 {
            lines.push(people_and_sign_ins(row));
        }
    } else {
        lines.extend(usage_text(&edge.usage));
    }
    lines
}

fn list(row: &Json, name: &str) -> String {
    let all = row[name].as_array().into_iter().flatten();
    all.filter_map(Json::as_str).collect::<Vec<_>>().join(", ")
}

// `edgeTitle()`: everything the words of a line have no room for.
fn title_of(edge: &Edge, row: &Json, verifies: bool) -> String {
    let id = text(row, "id");
    let protocol = text(row, "protocolLabel");
    let partner = match text(row, "peer") {
        "" => id,
        peer => peer,
    };
    let usage = &edge.usage;
    let mut parts: Vec<String> = Vec::new();
    match edge.relation {
        "signs-in" => {
            parts.push(format!(
                "This application's people are authenticated at \"{partner}\" \
                 through the federation relationship \"{id}\" ({protocol})."
            ));
            if usage["configured"] == false {
                parts.push(
                    "IT IS NO LONGER CONFIGURED TO: nothing names this pair \
                     any more, and the counts below are what happened before \
                     that changed. They are shown rather than dropped so that \
                     the relationship's own totals still add up."
                        .to_string(),
                );
            }
            if text(usage, "source") == "broker" {
                parts.push(format!(
                    "It reaches it through the identity-provider-side \
                     relationship \"{}\" rather than through its own entry.",
                    text(usage, "via")
                ));
            }
        }
        "asks" => asked_title(edge, row, verifies, &mut parts),
        _ if row["signsIn"] == false => parts.push(format!(
            "This service receives Shared Signals from \"{partner}\" through \
             the federation relationship \"{id}\". It signs nobody in: its \
             CAEP and RISC events are verified against the keys its SSF \
             configuration names and acted on as the signal-response policy \
             permits — by default, recorded."
        )),
        _ => consumed_title(row, partner, &mut parts),
    }
    parts.push(if row["usable"] == true {
        "It is enabled and fully configured.".to_string()
    } else if row["enabled"] != true {
        "IT IS DISABLED. Every relationship is created disabled deliberately \
         and does nothing until it is enabled."
            .to_string()
    } else {
        format!(
            "IT IS ENABLED AND NOT FULLY CONFIGURED: {} still to set. It \
             REFUSES rather than half-working.",
            list(row, "missing")
        )
    });
    let last = text(row, "lastError");
    if !last.is_empty() {
        parts.push(format!("Last refusal: {last}"));
    }
    parts.join(" ")
}

fn asked_title(
    edge: &Edge,
    row: &Json,
    verifies: bool,
    parts: &mut Vec<String>,
) {
    parts.push(format!(
        "This foreign service provider asks this service to authenticate \
         people, through the federation relationship \"{}\" ({}). This \
         service ASSERTS to it: the arrow is the request, not the assertion.",
        text(row, "id"),
        text(row, "protocolLabel")
    ));
    parts.push(match text(row, "brokersTo") {
        "" => format!(
            "How somebody is authenticated for it: {}.",
            text(row, "mechanismLabel")
        ),
        onward => format!(
            "It authenticates them through another federation relationship, \
             \"{onward}\" — this service is an identity BROKER for this \
             partner: it consumes somebody else's assertion and issues its \
             own."
        ),
    });
    let problem = text(row, "brokerProblem");
    if !problem.is_empty() {
        let meets = if verifies {
            "and signs in with a credential held here"
        } else {
            "which checks no password in development mode"
        };
        parts.push(format!(
            "AND IT CANNOT: {problem} Until that is fixed the person meets \
             the sign-in screen instead, {meets} — a federated application \
             authenticating people locally looks exactly like a federated \
             application working."
        ));
    }
    if count(&edge.usage, "authentications") != 0 {
        parts.push(format!(
            "{} person(s) and {} sign-in(s) have been brokered for it through \
             \"{}\". The relationship's OWN counters read zero and always \
             will: nothing increments them, because what they count is \
             assertions CONSUMED and this side issues them.",
            count(&edge.usage, "users"),
            count(&edge.usage, "authentications"),
            edge.brokered_to
        ));
    }
    let releases = list(row, "releases");
    if !releases.is_empty() {
        parts.push(format!("Attributes released to it: {releases}."));
    }
}

fn consumed_title(row: &Json, partner: &str, parts: &mut Vec<String>) {
    let id = text(row, "id");
    parts.push(format!(
        "This service consumes assertions from \"{partner}\" through the \
         federation relationship \"{id}\" ({}). An assertion is refused \
         unless it verifies against the certificate configured on this \
         relationship.",
        text(row, "protocolLabel")
    ));
    if row["signalsEnabled"] == true {
        parts.push(
            "Its Shared Signals are received as well (#373): a verified event \
             ends the sessions it started for the person, and an \
             account-disabled blocks its sign-ins of them."
                .to_string(),
        );
    }
    parts.push(match count(row, "applicationCount") {
        0 => format!(
            "NO application here is configured to authenticate through it. It \
             is still reachable at /federation/login/{id}, which needs no \
             configuration to reach."
        ),
        many => format!(
            "{many} application(s) here are configured to authenticate \
             through it."
        ),
    });
    let unattributed = count(row, "unattributed");
    if unattributed != 0 {
        parts.push(format!(
            "{unattributed} of its {} sign-in(s) named no application this \
             service is configured for, so they belong to no application row: \
             somebody used the partner buttons on the sign-in screen, reached \
             /federation/login/{id} directly, or named an application that \
             does not point here.",
            count(row, "authentications")
        ));
    }
}

/// One side of the picture: its boxes from the top, each beside the words of
/// its lines.
fn column(
    boxes: &mut [Placed<'_>],
    lines: &mut HashMap<usize, Words>,
    of: &HashMap<String, Vec<usize>>,
) -> f64 {
    let mut top = 0.0;
    for one in boxes.iter_mut() {
        let own = of.get(one.id).map(Vec::as_slice).unwrap_or(&[]);
        let tall: f64 = own.iter().map(|at| lines[at].height).sum();
        let between = own.len().saturating_sub(1) as f64 * EDGE_SEP;
        let height = one.height.max(tall + between);
        one.y = top + height / 2.0;
        let mut at = top + (height - tall - between) / 2.0;
        for line in own {
            if let Some(words) = lines.get_mut(line) {
                words.y = at + words.height / 2.0;
                at += words.height + EDGE_SEP;
            }
        }
        top += height + NODE_SEP;
    }
    (top - NODE_SEP).max(0.0)
}

fn widest<'a>(all: impl Iterator<Item = &'a f64>) -> f64 {
    all.copied().fold(0.0, f64::max)
}

/// `render(graph, options)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn draw(graph: &Graph, options: &Options<'_>) -> Drawn {
    let mut middle: Vec<Placed<'_>> = Vec::new();
    let mut left: Vec<Placed<'_>> = Vec::new();
    let mut right: Vec<Placed<'_>> = Vec::new();
    for node in &graph.nodes {
        match text(node, "kind") {
            "sts" => middle.push(placed(node)),
            "partner-idp" => right.push(placed(node)),
            _ => left.push(placed(node)),
        }
    }
    let mut lines: HashMap<usize, Words> = HashMap::new();
    let mut of: HashMap<String, Vec<usize>> = HashMap::new();
    for (at, edge) in graph.edges.iter().enumerate() {
        let words = words_of(edge, &graph.relationships[edge.row]);
        let width = words.iter().map(|one| text_width(one, EDGE_SIZE));
        let one = Words {
            width: width.fold(0.0, f64::max) + LABEL_PAD_X * 2.0,
            height: words.len() as f64 * (LINE_HEIGHT - 1.0)
                + LABEL_PAD_Y * 2.0,
            lines: words,
            x: 0.0,
            y: 0.0,
        };
        lines.insert(at, one);
        let party = if edge.relation == "consumes" {
            &edge.to
        } else {
            &edge.from
        };
        of.entry(party.clone()).or_default().push(at);
    }
    let tall_left = column(&mut left, &mut lines, &of);
    let tall_right = column(&mut right, &mut lines, &of);
    let centre = widest(middle.iter().map(|one| &one.height));
    let tall = tall_left.max(tall_right).max(centre);
    let words_width = |consumes: bool| {
        let all = graph.edges.iter().enumerate();
        widest(
            all.filter(|(_, e)| (e.relation == "consumes") == consumes)
                .map(|(at, _)| &lines[&at].width),
        )
    };
    // From the left: a column of boxes, one of words, the middle, and the
    // same again.
    let side = |boxes: &[Placed<'_>], words: f64| match boxes.is_empty() {
        true => (0.0, 0.0),
        false => (
            widest(boxes.iter().map(|one| &one.width)),
            words + GAP * 2.0,
        ),
    };
    let (boxes_left, between_left) = side(&left, words_width(false));
    let (boxes_right, between_right) = side(&right, words_width(true));
    let hexagon = widest(middle.iter().map(|one| &one.width));
    let at_middle = MARGIN + boxes_left + between_left + hexagon / 2.0;
    let at_right = at_middle + hexagon / 2.0 + between_right;
    for one in &mut middle {
        (one.x, one.y) = (at_middle, MARGIN + tall / 2.0);
    }
    let down_left = MARGIN + (tall - tall_left) / 2.0;
    for one in &mut left {
        one.x = MARGIN + boxes_left / 2.0;
        one.y += down_left;
    }
    let down_right = MARGIN + (tall - tall_right) / 2.0;
    for one in &mut right {
        one.x = at_right + boxes_right / 2.0;
        one.y += down_right;
    }
    for (at, edge) in graph.edges.iter().enumerate() {
        if let Some(words) = lines.get_mut(&at) {
            let consumes = edge.relation == "consumes";
            words.y += if consumes { down_right } else { down_left };
            words.x = if consumes {
                at_right - between_right / 2.0
            } else {
                MARGIN + boxes_left + between_left / 2.0
            };
        }
    }
    let width = (at_right + boxes_right + MARGIN).ceil();
    let height = (tall + MARGIN * 2.0).ceil();
    let all: Vec<&Placed<'_>> =
        middle.iter().chain(&left).chain(&right).collect();
    let found = |id: &str| all.iter().find(|one| one.id == id).copied();
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" \
         xmlns:xlink=\"http://www.w3.org/1999/xlink\" viewBox=\"0 0 {width} \
         {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" \
         font-family=\"system-ui, sans-serif\"><title>{}</title><defs>",
        escape(options.label)
    );
    for colour in [INDIGO, GREEN, AMBER, RED, QUIET] {
        svg.push_str(&format!(
            "<marker id=\"{}\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" \
             markerWidth=\"7\" markerHeight=\"7\" \
             orient=\"auto-start-reverse\"><path d=\"M0 0L10 5L0 10z\" \
             fill=\"{colour}\"/></marker>",
            marker(colour)
        ));
    }
    svg.push_str("</defs>");
    for (at, edge) in graph.edges.iter().enumerate() {
        if let (Some(from), Some(to)) = (found(&edge.from), found(&edge.to)) {
            let row = &graph.relationships[edge.row];
            let title = title_of(edge, row, options.verifies_credentials);
            line(&mut svg, (from, to), &lines[&at], &stroke_of(edge, row));
            svg.push_str(&format!("<title>{}</title></g>", escape(&title)));
        }
    }
    for node in &graph.nodes {
        if let Some(one) = found(text(node, "id")) {
            let href = options.links.and_then(|all| all.get(one.id));
            boxed(&mut svg, one, href.map(String::as_str));
        }
    }
    svg.push_str("</svg>");
    Drawn {
        svg,
        width: width as u64,
        height: height as u64,
    }
}

fn marker(colour: &str) -> String {
    format!("fedmap-fd-arrow-{}", colour.trim_start_matches('#'))
}

// A line from one box's side to the other's, through the middle of its
// words, and the words. The caller closes the group.
fn line(
    svg: &mut String,
    (from, to): (&Placed<'_>, &Placed<'_>),
    words: &Words,
    stroke: &Stroke,
) {
    let half = words.width / 2.0;
    let points = [
        (from.x + from.width / 2.0, from.y),
        (words.x - half, words.y),
        (words.x + half, words.y),
        (to.x - to.width / 2.0, to.y),
    ];
    let mut d = String::new();
    for (at, (x, y)) in points.iter().enumerate() {
        d.push(if at == 0 { 'M' } else { 'L' });
        d.push_str(&format!("{} {}", n(*x), n(*y)));
    }
    let dash = match stroke.dash {
        "" => String::new(),
        dash => format!(" stroke-dasharray=\"{dash}\""),
    };
    let top = words.y - words.height / 2.0;
    svg.push_str(&format!(
        "<g><path d=\"{d}\" fill=\"none\" stroke=\"{colour}\" \
         stroke-width=\"{}\"{dash} marker-end=\"url(#{})\"/><rect x=\"{}\" \
         y=\"{}\" width=\"{}\" height=\"{}\" rx=\"3\" fill=\"{PAPER}\" \
         fill-opacity=\"0.92\" stroke=\"{LINE}\" stroke-width=\"0.6\"/>",
        stroke.weight,
        marker(stroke.colour),
        n(words.x - half),
        n(top),
        n(words.width),
        n(words.height),
        colour = stroke.colour,
    ));
    for (at, one) in words.lines.iter().enumerate() {
        let down = (at + 1) as f64 * (LINE_HEIGHT - 1.0) - 3.0;
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" \
             font-size=\"{EDGE_SIZE}\" fill=\"{}\">{}</text>",
            n(words.x),
            n(top + LABEL_PAD_Y + down),
            if at == 0 { INK } else { QUIET },
            escape(one)
        ));
    }
}

// `nodeMarkupFor()`.
fn boxed(svg: &mut String, one: &Placed<'_>, href: Option<&str>) {
    let (w, h) = (one.width, one.height);
    let (x, y) = (one.x - w / 2.0, one.y - h / 2.0);
    let (open, close) = match href {
        Some(href) => (format!("<a href=\"{}\">", escape(href)), "</a>"),
        None => ("<g>".to_string(), "</g>"),
    };
    let dash = if one.look.dashed {
        " stroke-dasharray=\"6 3\""
    } else {
        ""
    };
    svg.push_str(&format!("{open}<title>{}</title>", escape(&one.look.title)));
    if one.look.hexagon {
        let at = (w / 4.0).min(22.0);
        svg.push_str(&format!(
            "<path d=\"M{} {}H{}L{} {}L{} {}H{}L{} {}Z\"",
            n(x + at),
            n(y),
            n(x + w - at),
            n(x + w),
            n(y + h / 2.0),
            n(x + w - at),
            n(y + h),
            n(x + at),
            n(x),
            n(y + h / 2.0)
        ));
    } else {
        svg.push_str(&format!(
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"5\"",
            n(x),
            n(y),
            n(w),
            n(h)
        ));
    }
    svg.push_str(&format!(
        " fill=\"{}\" stroke=\"{}\" stroke-width=\"1.6\"{dash}/>",
        one.look.fill, one.look.colour
    ));
    let tall = text_height(&one.lines, &one.under);
    let top = y + (h - tall) / 2.0 + LINE_HEIGHT - 3.0;
    for (at, words) in one.lines.iter().enumerate() {
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" \
             font-size=\"{LABEL_SIZE}\" font-weight=\"600\" \
             fill=\"{INK}\">{}</text>",
            n(one.x),
            n(top + at as f64 * LINE_HEIGHT),
            escape(words)
        ));
    }
    let under = top + one.lines.len() as f64 * LINE_HEIGHT;
    for (at, words) in one.under.iter().enumerate() {
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" \
             font-size=\"{SUB_SIZE}\" fill=\"{QUIET}\">{}</text>",
            n(one.x),
            n(under + at as f64 * (LINE_HEIGHT - 2.0)),
            escape(words)
        ));
    }
    svg.push_str(close);
}
