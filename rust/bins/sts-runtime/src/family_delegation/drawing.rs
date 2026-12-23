// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DELEGATION PICTURE AS SVG (`admin-ui/web_delegation_map.ts`): the boxes
//! in one row, this service over them, a line between neighbours straight
//! and every other one an arc under the row.
//!
//! **The row's order is this module's own.** Node takes it from a layered
//! layout (`dagre`) of which only that order is left once the boxes are in
//! one row. Here a box is ranked by the longest way to it, whatever closes
//! a circle left out, and boxes of one rank stand as the graph names them.
//! The console draws its own picture from the same graph; this one is for
//! `?format=svg` and for a caller with no script.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value as Json;
use sts_registers::js::locale_compare;

use super::register::text;

const INK: &str = "#222";
pub const INDIGO: &str = "#12107c";
pub const GREEN: &str = "#0b6b4f";
pub const AMBER: &str = "#8a6d00";
pub const RED: &str = "#b00020";
pub const GREY: &str = "#8a8a99";
pub const QUIET: &str = "#666";
pub const PANEL: &str = "#fbfbfd";
const PAPER: &str = "#fff";
pub const WASH: &str = "#eceaf6";
const ARROW_COLOURS: [&str; 5] = [INDIGO, GREEN, AMBER, RED, GREY];

const TAIL_SIZE: f64 = 5.0;
const TAIL_R: f64 = 4.0;
const NARROW: &str = "iljtfIr.,:;!|'`[](){}";
const WIDE: &str = "mwMW@%";
const MAX_LABEL_CHARS: usize = 30;
const BREAK_AFTER: &str = "/@.-_:+ ";
const LABEL_SIZE: f64 = 12.0;
const SUB_SIZE: f64 = 10.0;
const EDGE_SIZE: f64 = 10.0;
const LINE_HEIGHT: f64 = 13.0;
const LABEL_STEP: f64 = LINE_HEIGHT - 2.0;
const FIGURE_W: f64 = 26.0;
const FIGURE_H: f64 = 34.0;
const BOX_PAD_X: f64 = 14.0;
const BOX_PAD_Y: f64 = 8.0;
const MIN_BOX_W: f64 = 88.0;
const MAX_BOX_W: f64 = 260.0;
const HEX_PAD_X: f64 = 22.0;
const MARGIN: f64 = 18.0;
const STS_BAND_SEP: f64 = 78.0;
const ARC_LANE_H: f64 = 34.0;
const ARC_GUTTER: f64 = 14.0;
const ARC_PAD: f64 = 12.0;
const BERTH: f64 = 16.0;
const BERTH_PAD: f64 = 9.0;
const GAP_MIN: f64 = 46.0;
const GAP_PAD: f64 = 20.0;
const LABEL_ROW_H: f64 = 46.0;
const LABEL_ROW_PAD: f64 = 10.0;
const LABEL_GUTTER: f64 = 10.0;
const MAX_LABEL_ROWS: usize = 5;
const STS_FAN_SEP: f64 = 26.0;
const STS_FAN_MARGIN: f64 = 12.0;
const SIGNED_IN_ENTRIES: usize = 3;
const SIGNED_IN_CHARS: usize = 44;

/// What a picture is drawn with beside its graph.
pub struct Options<'a> {
    pub label: &'a str,
    /// Whether a box is a link to its page.
    pub links: bool,
    /// Whether this realm checks passwords, which a sign-in's line says.
    pub verifies_credentials: bool,
}

/// A picture, and its size in pixels.
pub struct Drawn {
    pub svg: String,
    pub width: f64,
    pub height: f64,
}

// Hot paths, all the helpers below (each word of a picture): no span.

/// Node's `round()`: a coordinate to a tenth, as JavaScript writes it.
pub fn round(n: f64) -> f64 {
    (n * 10.0 + 0.5).floor() / 10.0 + 0.0
}

fn esc(value: &str) -> String {
    sts_http::express::escape_html(value)
}

fn text_width(value: &str, size: f64) -> f64 {
    let units: f64 = value
        .chars()
        .map(|c| match c {
            c if NARROW.contains(c) => 0.36,
            c if WIDE.contains(c) => 0.95,
            'A'..='Z' => 0.73,
            _ => 0.58,
        })
        .sum();
    units * size
}

fn widest(lines: &[String], size: f64) -> f64 {
    lines
        .iter()
        .map(|l| text_width(l, size))
        .fold(0.0, f64::max)
}

/// A name cut into lines after a separator, the last one ending in an
/// ellipsis where the name goes on.
fn wrap_label(value: &str, max: usize, most: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for c in value.chars() {
        line.push(c);
        let long = line.chars().count();
        if long >= max || (BREAK_AFTER.contains(c) && long + 6 >= max) {
            lines.push(std::mem::take(&mut line));
            if lines.len() == most {
                break;
            }
        }
    }
    if !line.is_empty() && lines.len() < most {
        lines.push(line);
    }
    let drawn: usize = lines.iter().map(|l| l.chars().count()).sum();
    if drawn < value.chars().count() {
        if let Some(last) = lines.last_mut() {
            *last = last.chars().take(max - 1).chain(['…']).collect();
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn trim(value: &str, max: usize) -> String {
    if value.chars().count() > max {
        value.chars().take(max - 1).chain(['…']).collect()
    } else {
        value.to_string()
    }
}

/// A type's label without what it says in brackets or after a dash.
fn short_type(label: &str) -> String {
    let bare = label.trim_end();
    let bare = match (bare.ends_with(')'), bare.find('(')) {
        (true, Some(at)) => bare[..at].trim_end(),
        _ => label,
    };
    let bare = bare.split(" —").next().unwrap_or(bare).trim_end();
    trim(bare, 26)
}

fn count_of(row: &Json, key: &str) -> i64 {
    row[key].as_i64().unwrap_or(0)
}

fn words<'a>(row: &'a Json, key: &str) -> Vec<&'a str> {
    row[key]
        .as_array()
        .map(|l| l.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default()
}

fn plural(n: i64) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// A box, measured.
struct Boxed<'a> {
    node: &'a Json,
    look: &'a Json,
    shape: &'a str,
    width: f64,
    height: f64,
    lines: Vec<String>,
    sub_lines: Vec<String>,
}

impl<'a> Boxed<'a> {
    fn measure(node: &'a Json, look: &'a Json) -> Boxed<'a> {
        let lines = wrap_label(text(look, "label"), MAX_LABEL_CHARS, 2);
        let mut sub_lines = Vec::new();
        for (key, most) in [("sublabel", 1), ("identifier", 2)] {
            if !text(look, key).is_empty() {
                let said = text(look, key);
                sub_lines.extend(wrap_label(said, MAX_LABEL_CHARS + 6, most));
            }
        }
        let wide = widest(&lines, LABEL_SIZE).max(widest(&sub_lines, SUB_SIZE));
        let mut high = lines.len() as f64 * LINE_HEIGHT;
        if !sub_lines.is_empty() {
            high += sub_lines.len() as f64 * LINE_HEIGHT - 2.0;
        }
        let shape = match text(look, "shape") {
            shape @ ("person" | "sts" | "both") => shape,
            _ => "application",
        };
        let plain = |inset: f64| {
            (wide + BOX_PAD_X * 2.0 + inset).clamp(MIN_BOX_W, MAX_BOX_W)
        };
        let (width, height) = match shape {
            "person" => (plain(0.0), FIGURE_H + 6.0 + high + BOX_PAD_Y),
            "sts" => (
                (wide + HEX_PAD_X * 2.0 + 26.0)
                    .clamp(MIN_BOX_W + 40.0, MAX_BOX_W + 40.0),
                (high + BOX_PAD_Y * 2.0 + 8.0).max(58.0),
            ),
            _ => (
                plain(if shape == "both" { FIGURE_W + 8.0 } else { 0.0 }),
                (high + BOX_PAD_Y * 2.0).max(36.0),
            ),
        };
        Boxed {
            node,
            look,
            shape,
            width,
            height,
            lines,
            sub_lines,
        }
    }

    /// `boundaryPoint()`: where a line from `at` towards another box leaves
    /// this one.
    fn edge_point(&self, at: Point, towards: Point) -> Point {
        let (dx, dy) = (towards.x - at.x, towards.y - at.y);
        if dx == 0.0 && dy == 0.0 {
            return at;
        }
        let part = |d: f64, half: f64| match d {
            0.0 => f64::INFINITY,
            d => half / d.abs(),
        };
        let scale = part(dx, self.width / 2.0).min(part(dy, self.height / 2.0));
        Point {
            x: at.x + dx * scale,
            y: at.y + dy * scale,
        }
    }

    /// `crossingPoint()`: where a line aimed beside this box's centre comes
    /// in.
    fn crossing(&self, from: Point, aim: Point, centre: Point) -> Point {
        let (dx, dy) = (aim.x - from.x, aim.y - from.y);
        if dx == 0.0 && dy == 0.0 {
            return from;
        }
        let part = |d: f64, half: f64, centre: f64, from: f64| match d {
            0.0 => f64::NEG_INFINITY,
            d => (centre - half.copysign(d) - from) / d,
        };
        let t = part(dx, self.width / 2.0, centre.x, from.x).max(part(
            dy,
            self.height / 2.0,
            centre.y,
            from.y,
        ));
        Point {
            x: from.x + dx * t,
            y: from.y + dy * t,
        }
    }

    fn markup(&self, at: Point, links: bool) -> String {
        let look = self.look;
        let (x, y) = (at.x - self.width / 2.0, at.y - self.height / 2.0);
        let dashed = look["dashed"] == true;
        let (stroke, fill, dash) = if dashed {
            (GREY, PAPER, " stroke-dasharray=\"4 3\"")
        } else {
            (INDIGO, PANEL, "")
        };
        let rows = (self.lines.len() + self.sub_lines.len()) as f64;
        let mut top =
            at.y - (rows - 1.0) * LINE_HEIGHT / 2.0 + LABEL_SIZE / 2.0 - 1.0;
        let (mut text_x, mut anchor) = (at.x, "middle");
        let mut out = match self.shape {
            "person" => {
                top = y + FIGURE_H + 6.0 + LABEL_SIZE - 2.0;
                let left = at.x - FIGURE_W / 2.0;
                person_glyph(left, y, stroke, dashed, 1.0)
            }
            "sts" => format!(
                "<path d=\"{}\" fill=\"{WASH}\" stroke=\"{INDIGO}\" \
                 stroke-width=\"1.8\"/>",
                hex_path(x, y, self.width, self.height)
            ),
            _ => format!(
                "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"5\" \
                 fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1.5\"\
                 {dash}/>",
                round(x),
                round(y),
                round(self.width),
                round(self.height)
            ),
        };
        if self.shape == "both" {
            let scale = ((self.height - 8.0) / FIGURE_H).min(1.0);
            let up = at.y - FIGURE_H * scale / 2.0;
            out += &person_glyph(x + 6.0, up, stroke, dashed, scale);
            text_x = x + 6.0 + FIGURE_W * scale + 6.0;
            anchor = "start";
        }
        let mut line = |at: f64, size: f64, how: &str, said: &str| {
            out += &format!(
                "<text x=\"{}\" y=\"{}\" text-anchor=\"{anchor}\" \
                 font-size=\"{size}\" {how}>{}</text>",
                round(text_x),
                round(at),
                esc(said)
            );
        };
        let name = format!("font-weight=\"600\" fill=\"{INK}\"");
        let quiet = format!("fill=\"{QUIET}\"");
        for (i, one) in self.lines.iter().enumerate() {
            line(top + i as f64 * LINE_HEIGHT, LABEL_SIZE, &name, one);
        }
        for (i, one) in self.sub_lines.iter().enumerate() {
            let below = (self.lines.len() + i) as f64 * LINE_HEIGHT - 1.0;
            line(top + below, SUB_SIZE, &quiet, one);
        }
        let title = match text(look, "title") {
            "" => text(self.node, "id"),
            title => title,
        };
        let body = format!("<title>{}</title>{out}", esc(title));
        match text(look, "href") {
            href if links && !href.is_empty() => {
                format!("<a href=\"{}\">{body}</a>", esc(href))
            }
            _ => format!("<g>{body}</g>"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Point {
    x: f64,
    y: f64,
}

/// A stick figure in its bounding box, `scale` times its size.
// A hot path (each person of a picture): no span.
pub fn person_glyph(
    x: f64,
    y: f64,
    colour: &str,
    dashed: bool,
    scale: f64,
) -> String {
    let (w, h) = (FIGURE_W * scale, FIGURE_H * scale);
    let cx = x + w / 2.0;
    let head = 4.6 * scale;
    let head_y = y + head + 1.0;
    let neck = head_y + head;
    let (hip, foot) = (round(y + h * 0.62), round(y + h - 1.0));
    let arm = w / 2.0 - 1.0;
    let (left, right) = (round(cx - arm), round(cx + arm));
    let shoulder = round(neck + 4.0 * scale);
    let dash = if dashed {
        " stroke-dasharray=\"3 2\""
    } else {
        ""
    };
    let c = round(cx);
    format!(
        "<g fill=\"none\" stroke=\"{colour}\" stroke-width=\"{}\" \
         stroke-linecap=\"round\"{dash}><circle cx=\"{c}\" cy=\"{}\" \
         r=\"{}\"/><path d=\"M{c} {}V{hip}M{left} {shoulder}H{right}M{c} \
         {hip}L{left} {foot}M{c} {hip}L{right} {foot}\"/></g>",
        1.6 * scale,
        round(head_y),
        round(head),
        round(neck),
    )
}

/// The outline of the box this service is.
// A hot path: no span.
pub fn hex_path(x: f64, y: f64, w: f64, h: f64) -> String {
    let cut = (w / 4.0).min(22.0);
    let (l, r) = (round(x + cut), round(x + w - cut));
    let (middle, bottom) = (round(y + h / 2.0), round(y + h));
    format!(
        "M{l} {}H{r}L{} {middle}L{r} {bottom}H{l}L{} {middle}Z",
        round(y),
        round(x + w),
        round(x)
    )
}

/// `edgeSample()`: a line as the key shows it.
// A hot path: no span.
pub fn edge_sample(colour: &str, dash: &str) -> String {
    let stroke = 1.8;
    let tail = TAIL_R / 10.0 * TAIL_SIZE * stroke;
    let head = 7.0 * stroke;
    let to = round(58.0 - head);
    let dash = match dash {
        "" => String::new(),
        dash => format!(" stroke-dasharray=\"{dash}\""),
    };
    format!(
        "<circle cx=\"{}\" cy=\"20\" r=\"{}\" fill=\"{colour}\"/><path \
         d=\"M{} 20H{to}\" stroke=\"{colour}\" stroke-width=\"{stroke}\" \
         fill=\"none\"{dash}/><path d=\"M{to} {}L58 20L{to} {}z\" \
         fill=\"{colour}\"/>",
        round(4.0 + tail),
        round(tail),
        round(4.0 + tail * 2.0),
        round(20.0 - head / 2.0),
        round(20.0 + head / 2.0)
    )
}

/// `edgeLook()`: a line's colour, dash and weight.
fn line_look(edge: &Json) -> (&'static str, &'static str, f64) {
    let gap = if edge["skipped"].as_array().is_some_and(|s| !s.is_empty()) {
        "7 4"
    } else {
        ""
    };
    let unless = |key: &str| if edge[key] == true { "" } else { "6 4" };
    if count_of(edge, "acts") > 0 && count_of(edge, "issued") == 0 {
        return (RED, "5 3", 1.6);
    }
    match (text(edge, "relation"), text(edge, "mode")) {
        ("issued", _) => (GREY, "4 3", 1.2),
        ("signed-in", _) => (INDIGO, "2 3", 1.4),
        ("issued-for", _) => (INDIGO, "", 1.6),
        ("may-reach", _) => (INDIGO, unless("asked"), 1.5),
        ("may-delegate", _) => (INDIGO, unless("used"), 1.5),
        ("acts-for", "impersonation") => (AMBER, gap, 1.8),
        ("acts-for", "delegation") => (GREEN, gap, 1.8),
        ("acts-for", _) => (INDIGO, gap, 1.8),
        _ => (INDIGO, gap, 1.6),
    }
}

/// `signedInLines()`: how somebody signed in, the first few ways.
fn signed_in_lines(edge: &Json) -> Vec<String> {
    let empty = Vec::new();
    let ways = edge["authentications"].as_array().unwrap_or(&empty);
    if ways.is_empty() {
        let mut out = Vec::new();
        if !text(edge, "protocol").is_empty() {
            out.push(trim(text(edge, "protocol"), 26));
        }
        let acts = count_of(edge, "acts");
        if acts > 0 {
            out.push(format!("{acts} time{}", plural(acts)));
        }
        return out;
    }
    let shown = match ways.len() {
        n if n > SIGNED_IN_ENTRIES => SIGNED_IN_ENTRIES - 1,
        n => n,
    };
    let mut out: Vec<String> = ways[..shown]
        .iter()
        .map(|one| {
            let method = match text(one, "method") {
                "" => String::new(),
                method => format!(" ({})", short_type(method)),
            };
            let said = format!(
                "{} × {}{method}",
                count_of(one, "count"),
                text(one, "protocol")
            );
            trim(&said, SIGNED_IN_CHARS)
        })
        .collect();
    if shown < ways.len() {
        out.push(format!("+{} more", ways.len() - shown));
    }
    out
}

/// `edgeLabelLines()`: what is written on a line.
fn label_lines(edge: &Json, name: &dyn Fn(&str) -> String) -> Vec<String> {
    let relation = text(edge, "relation");
    let mut lines: Vec<String> = Vec::new();
    let of_type = match text(edge, "typeLabel") {
        "" => None,
        label => Some(short_type(label)),
    };
    let said =
        |yes: bool, a: &str, b: &str| (if yes { a } else { b }).to_string();
    match relation {
        "issued" => {
            lines.push("issued to".to_string());
            let over = words(edge, "protocols").join(", ");
            lines.extend((!over.is_empty()).then_some(over));
        }
        "signed-in" => {
            lines.push("signed in".to_string());
            lines.extend(signed_in_lines(edge));
        }
        "issued-for" => {
            lines.push(of_type.unwrap_or_else(|| "issued for".to_string()));
        }
        "may-delegate" => {
            let theirs = text(edge, "mechanism") == "resource-based";
            lines.push("may delegate".to_string());
            lines.push(said(theirs, "resource-based", "constrained"));
            lines.push(said(edge["used"] == true, "used", "never used"));
        }
        "may-reach" => {
            lines.push("may reach".to_string());
            if !text(edge, "permissionName").is_empty() {
                lines.push(trim(text(edge, "permissionName"), 22));
            }
            let asked = edge["asked"] == true;
            lines.push(said(asked, "asked for", "never asked for"));
            lines.extend(of_type);
        }
        _ => {
            lines.push(match text(edge, "subject") {
                "" => "reaches".to_string(),
                who => format!("reaches as {}", trim(&name(who), 20)),
            });
            if edge["permissions"].is_array() {
                lines.push(match words(edge, "permissions") {
                    names if names.is_empty() => {
                        "default permissions".to_string()
                    }
                    names => trim(&names.join(", "), 26),
                });
            }
            lines.extend(of_type);
        }
    }
    let held = count_of(edge, "credentials");
    let credentials = || format!("{held} credential{}", plural(held));
    let mut counts = Vec::new();
    match relation {
        "issued-for" if held > 0 => counts.push(credentials()),
        "issued-for" | "signed-in" => {}
        _ => {
            for key in ["issued", "refused"] {
                if count_of(edge, key) > 0 {
                    counts.push(format!("{} {key}", count_of(edge, key)));
                }
            }
            if count_of(edge, "acts") == 0 && held > 0 {
                counts.push(credentials());
            }
        }
    }
    lines.extend((!counts.is_empty()).then(|| counts.join(", ")));
    lines.truncate(match relation {
        "signed-in" => SIGNED_IN_ENTRIES + 1,
        _ if edge["permissions"].is_array() => 4,
        _ => 3,
    });
    lines
}

/// `edgeTitle()`: what a line says when it is pointed at.
fn line_title(edge: &Json, verifies: bool) -> String {
    let relation = text(edge, "relation");
    let mut parts: Vec<String> = Vec::new();
    let or = |key: &str, otherwise: &str| match text(edge, key) {
        "" => otherwise.to_string(),
        said => said.to_string(),
    };
    match relation {
        "issued" => {
            parts.push("This service issued to this party.".to_string());
            let over = words(edge, "protocols").join(", ");
            if !over.is_empty() {
                parts.push(format!("Asked over: {over}."));
            }
        }
        "signed-in" => parts.push(
            "This party AUTHENTICATED to this service — the sign-in that \
             everything else here rests on."
                .to_string(),
        ),
        "issued-for" => parts.push(
            "A credential NAMING this party was issued to that one, by an \
             ordinary grant rather than by a delegation."
                .to_string(),
        ),
        "may-delegate" => {
            let how = if text(edge, "mechanism") == "resource-based" {
                "resource-based: the target names who may act toward it"
            } else {
                "constrained: the source names where it may hand a subject on"
            };
            parts.push(format!(
                "MAY delegate — a configured relationship, not something \
                 that has happened: {} on {} ({how}). The same controls \
                 decide the OAuth 2.0 token exchange, WS-Trust and Kerberos.",
                or("attribute", "an attribute"),
                or("setOn", "an entry")
            ));
            parts.push(
                if edge["used"] == true {
                    "An act HAS crossed it."
                } else {
                    "No act has crossed it yet."
                }
                .to_string(),
            );
        }
        "may-reach" => {
            parts.push(
                "MAY reach — a configured delegated permission, not \
                 something that has happened."
                    .to_string(),
            );
            if !text(edge, "permissionId").is_empty() {
                parts.push(format!(
                    "The permission is {}. A client sends that string as an \
                     OAuth scope; the access token comes back audienced to \
                     {} with \"{}\" on its scope claim.",
                    text(edge, "permissionId"),
                    or("baseUri", "the base URI"),
                    text(edge, "permissionName")
                ));
            }
            if !text(edge, "description").is_empty() {
                parts.push(text(edge, "description").to_string());
            }
            parts.push(
                if edge["asked"] == true {
                    "This client HAS asked for it: the scope is recorded on \
                     its entry."
                } else {
                    "This client has NEVER asked for it — the grant is \
                     configured and unused."
                }
                .to_string(),
            );
        }
        "acts-for" => parts.push("Acts on behalf of.".to_string()),
        _ => reaches_title(edge, &mut parts),
    }
    if !text(edge, "typeLabel").is_empty() {
        let over = match text(edge, "protocol") {
            "" => String::new(),
            protocol => format!("{protocol} — "),
        };
        let spec = match text(edge, "spec") {
            "" => String::new(),
            spec => format!(" ({spec})"),
        };
        parts.push(format!("{over}{}{spec}.", text(edge, "typeLabel")));
    }
    match text(edge, "mode") {
        "" => {}
        "impersonation" => parts.push(
            "IMPERSONATION: what came out names the initial identity and \
             nothing else, so the far end cannot tell an intermediary was \
             involved."
                .to_string(),
        ),
        _ => parts.push(
            "DELEGATION: what came out carries the chain, so the far end can \
             see who is really asking."
                .to_string(),
        ),
    }
    let skipped = words(edge, "skipped");
    if !skipped.is_empty() {
        parts.push(format!(
            "The {} is NOT NAMED on these acts, so this line jumps it.",
            skipped.join(" and ")
        ));
    }
    if matches!(relation, "may-delegate" | "may-reach") {
        return parts.join("\n");
    }
    let (acts, held) = (count_of(edge, "acts"), count_of(edge, "credentials"));
    match relation {
        "issued-for" => parts.push(format!("{held} credential(s).")),
        "signed-in" => parts.push(format!(
            "{acts} authentication(s), all of them accepted — {}",
            if verifies {
                "each after what was presented was verified."
            } else {
                "this realm is in development mode, which checks no password \
                 in any family."
            }
        )),
        _ if acts > 0 => {
            parts.push(format!(
                "{acts} act(s): {} issued, {} refused.",
                count_of(edge, "issued"),
                count_of(edge, "refused")
            ));
            if held > 0 {
                parts.push(format!(
                    "{held} credential(s) from the issued register."
                ));
            }
        }
        _ => parts.push(format!(
            "{held} credential(s) from the issued register, and no \
             delegation act: nothing was exchanged to get them."
        )),
    }
    for one in edge["produced"].as_array().into_iter().flatten() {
        let ids = words(one, "identifiers");
        let more = match count_of(one, "moreIdentifiers") {
            0 => String::new(),
            n => format!(", +{n} more"),
        };
        let named = match ids.is_empty() {
            true => String::new(),
            false => format!(" ({}{more})", ids.join(", ")),
        };
        parts.push(format!(
            "Produced {} × {}{named}.",
            count_of(one, "count"),
            text(one, "kind")
        ));
    }
    for (key, says) in [
        ("authorizedBy", "Authorized by: "),
        ("reason", "Refused because: "),
    ] {
        if !text(edge, key).is_empty() {
            parts.push(format!("{says}{}", text(edge, key)));
        }
    }
    parts.join("\n")
}

fn reaches_title(edge: &Json, parts: &mut Vec<String>) {
    let who = match text(edge, "subject") {
        "" => String::new(),
        who => format!(" as {who}"),
    };
    parts.push(format!("Reaches{who} — what the credential is FOR."));
    let audience = text(edge, "audience");
    if !audience.is_empty() && audience != text(edge, "to") {
        parts.push(format!(
            "Addressed to {audience}{}",
            if edge["audienceRegistered"] == true {
                ", which this party has registered on oauthAudience."
            } else {
                ", which no application here has registered — so it is drawn \
                 as itself."
            }
        ));
    }
    if edge["permissions"].is_array() {
        let names = words(edge, "permissions");
        parts.push(if names.is_empty() {
            "DEFAULT PERMISSIONS: the token names this resource and none of \
             its delegated permissions. That is what a scope naming the \
             resource's client_id produces — the value becomes the audience \
             and comes off the scope claim, so nothing on the token asks for \
             anything in particular. It is also what a resource that defines \
             no permissions can ever produce."
                .to_string()
        } else {
            format!(
                "Carries the delegated permission{} {} — the names on the \
                 token's scope claim that this resource DEFINES. A client \
                 asks for one by sending the whole identifier (the base URI \
                 followed by the name) as a scope; the token comes back \
                 audienced to the base with the bare name on its scope \
                 claim. Whether the client was GRANTED it is the configured \
                 register's question and is at /admin/delegation/allowed — \
                 this line is what was issued; product mode refuses an \
                 ungranted permission, and in development \
                 oauth2.delegatedPermissionsEnforced is off by default.",
                plural(names.len() as i64),
                names.join(", ")
            )
        });
    }
    let scopes = words(edge, "scopes");
    if !scopes.is_empty() {
        parts.push(format!("The scope claim carries: {}.", scopes.join(" ")));
    }
}

/// The boxes of the row, from left to right: by the longest way to each,
/// what closes a circle left out; within a rank as the graph names them.
fn row_order(ids: &[&str], lines: &[(&str, &str)]) -> Vec<usize> {
    let at: HashMap<&str, usize> =
        ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mut next: Vec<Vec<usize>> = vec![Vec::new(); ids.len()];
    let mut seen = HashSet::new();
    for (from, to) in lines {
        if let (Some(&a), Some(&b)) = (at.get(from), at.get(to)) {
            if a != b && seen.insert((a, b)) {
                next[a].push(b);
            }
        }
    }
    // Depth first and by hand: a chain of thousands would end the stack.
    // `after` is every box once all that it leads to is done.
    let mut state = vec![0u8; ids.len()];
    let mut after = Vec::with_capacity(ids.len());
    let mut kept: Vec<Vec<usize>> = vec![Vec::new(); ids.len()];
    for root in 0..ids.len() {
        if state[root] != 0 {
            continue;
        }
        state[root] = 1;
        let mut open = vec![(root, 0)];
        while let Some((node, i)) = open.last_mut() {
            let node = *node;
            let Some(&to) = next[node].get(*i) else {
                state[node] = 2;
                after.push(node);
                open.pop();
                continue;
            };
            *i += 1;
            if state[to] != 1 {
                kept[node].push(to);
            }
            if state[to] == 0 {
                state[to] = 1;
                open.push((to, 0));
            }
        }
    }
    let mut rank = vec![0usize; ids.len()];
    for &node in after.iter().rev() {
        for &to in &kept[node] {
            rank[to] = rank[to].max(rank[node] + 1);
        }
    }
    let mut order: Vec<usize> = (0..ids.len()).collect();
    order.sort_by_key(|&i| (rank[i], i));
    order
}

/// How a line between two parties goes.
#[derive(Clone, Copy)]
enum Way {
    Straight,
    /// Under the row, in this lane.
    Arc(usize),
}

/// A line with its place in the picture.
struct Line<'a> {
    edge: &'a Json,
    labels: Vec<String>,
    label_width: f64,
}

impl Line<'_> {
    fn id(&self) -> &str {
        text(self.edge, "id")
    }
    fn width(&self) -> f64 {
        self.label_width.ceil() + 10.0
    }
    fn height(&self) -> f64 {
        self.labels.len() as f64 * LABEL_STEP + 6.0
    }

    /// The line itself, and its label, which is drawn over every line.
    fn markup(&self, d: &str, at: Point, verifies: bool) -> (String, String) {
        let (colour, dash, weight) = line_look(self.edge);
        let title = esc(&line_title(self.edge, verifies));
        let mark = colour.trim_start_matches('#');
        let dash = match dash {
            "" => String::new(),
            dash => format!(" stroke-dasharray=\"{dash}\""),
        };
        let line = format!(
            "<g><title>{title}</title><path d=\"{d}\" fill=\"none\" \
             stroke=\"{colour}\" stroke-width=\"{weight}\"{dash} \
             marker-start=\"url(#delmap-dm-tail-{mark})\" \
             marker-end=\"url(#delmap-dm-arrow-{mark})\"/></g>"
        );
        if self.labels.is_empty() {
            return (line, String::new());
        }
        let top =
            at.y - (self.labels.len() as f64 - 1.0) * LABEL_STEP / 2.0 + 3.5;
        let mut label = format!(
            "<g><title>{title}</title><g><rect x=\"{}\" y=\"{}\" \
             width=\"{}\" height=\"{}\" rx=\"3\" fill=\"{PAPER}\" \
             fill-opacity=\".88\"/>",
            round(at.x - self.width() / 2.0),
            round(at.y - self.height() / 2.0),
            round(self.width()),
            round(self.height())
        );
        for (i, one) in self.labels.iter().enumerate() {
            let (fill, bold) = match i {
                0 => (colour, " font-weight=\"600\""),
                _ => (QUIET, ""),
            };
            label += &format!(
                "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" \
                 font-size=\"{EDGE_SIZE}\" fill=\"{fill}\"{bold}>{}</text>",
                round(at.x),
                round(top + i as f64 * LABEL_STEP),
                esc(one)
            );
        }
        (line, label + "</g></g>")
    }
}

/// A span of the picture that is taken.
#[derive(Clone, Copy)]
struct Span {
    left: f64,
    right: f64,
}

impl Span {
    fn about(middle: f64, width: f64) -> Span {
        Span {
            left: middle - width / 2.0,
            right: middle + width / 2.0,
        }
    }
    fn clear_of(&self, held: &[Span], gutter: f64) -> bool {
        held.iter().all(|h| {
            self.left >= h.right + gutter || self.right <= h.left - gutter
        })
    }
}

/// The first lane with room for a span, made where there is none.
fn lane_for(lanes: &mut Vec<Vec<Span>>, claim: Span) -> usize {
    let free = |held: &Vec<Span>| claim.clear_of(held, ARC_GUTTER);
    let lane = lanes.iter().position(free).unwrap_or(lanes.len());
    if lane == lanes.len() {
        lanes.push(Vec::new());
    }
    lanes[lane].push(claim);
    lane
}

fn definitions() -> String {
    let mut out = "<defs>".to_string();
    for colour in ARROW_COLOURS {
        let mark = colour.trim_start_matches('#');
        out += &format!(
            "<marker id=\"delmap-dm-arrow-{mark}\" viewBox=\"0 0 10 10\" \
             refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" \
             orient=\"auto-start-reverse\"><path d=\"M0 0L10 5L0 10z\" \
             fill=\"{colour}\"/></marker><marker id=\"delmap-dm-tail-{mark}\" \
             viewBox=\"0 0 10 10\" refX=\"0\" refY=\"5\" \
             markerWidth=\"{TAIL_SIZE}\" markerHeight=\"{TAIL_SIZE}\" \
             orient=\"auto\"><circle cx=\"5\" cy=\"5\" r=\"{TAIL_R}\" \
             fill=\"{colour}\"/></marker>"
        );
    }
    out + "</defs>"
}

fn path(from: Point, to: Point) -> String {
    format!(
        "M{} {}L{} {}",
        round(from.x),
        round(from.y),
        round(to.x),
        round(to.y)
    )
}

/// The labels of this service's own lines, in as few rows between it and
/// the parties as they fit in: the room they take, and where each is.
struct Fan<'a> {
    line: &'a Line<'a>,
    party: usize,
    /// How far beside the centre the line leaves.
    beside: f64,
}

struct Picture<'a> {
    parties: Vec<Boxed<'a>>,
    sts: Option<Boxed<'a>>,
    centres: Vec<f64>,
    row_height: f64,
    width: f64,
}

impl Picture<'_> {
    fn sts_height(&self) -> f64 {
        self.sts.as_ref().map_or(0.0, |s| s.height)
    }

    fn seat_labels(
        &self,
        fans: &[Fan<'_>],
        rows: usize,
    ) -> Option<(f64, HashMap<String, Point>)> {
        let gap =
            STS_BAND_SEP.max(rows as f64 * LABEL_ROW_H + LABEL_ROW_PAD * 2.0);
        let top = MARGIN + self.sts_height();
        let centre = MARGIN + self.sts_height() / 2.0;
        let reach =
            MARGIN + self.row_height / 2.0 + self.sts_height() + gap - centre;
        let mut taken: Vec<Vec<Span>> = vec![Vec::new(); rows];
        let mut out = HashMap::new();
        for fan in fans {
            let from = self.width / 2.0 + fan.beside;
            let seat = (0..rows).find_map(|r| {
                let y = top
                    + LABEL_ROW_PAD
                    + r as f64 * LABEL_ROW_H
                    + LABEL_ROW_H / 2.0;
                let x = from
                    + (self.centres[fan.party] - from) * (y - centre) / reach;
                let span = Span::about(x, fan.line.width());
                span.clear_of(&taken[r], LABEL_GUTTER).then_some((
                    r,
                    span,
                    Point { x, y },
                ))
            });
            let (row, span, at) = seat?;
            taken[row].push(span);
            out.insert(fan.line.id().to_string(), at);
        }
        Some((gap, out))
    }
}

/// Draws a graph with each box looking as `looks` says, by its id.
#[tracing::instrument(level = "debug", skip_all)]
pub fn draw(graph: &Json, looks: &Json, options: &Options<'_>) -> Drawn {
    let empty = Vec::new();
    let nodes = graph["nodes"].as_array().unwrap_or(&empty);
    let sts_node = nodes.iter().find(|n| n["kind"] == "sts");
    let sts_id = sts_node.map(|n| text(n, "id"));
    let sts = sts_node.map(|n| Boxed::measure(n, &looks[text(n, "id")]));
    let mut parties: Vec<Boxed<'_>> = nodes
        .iter()
        .filter(|n| Some(text(n, "id")) != sts_id)
        .map(|n| Boxed::measure(n, &looks[text(n, "id")]))
        .collect();
    let name = |id: &str| match text(&looks[id], "label") {
        "" => id.to_string(),
        label => label.to_string(),
    };
    let known: HashSet<&str> = nodes.iter().map(|n| text(n, "id")).collect();
    let lines: Vec<Line<'_>> = graph["edges"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|e| {
            let (from, to) = (text(e, "from"), text(e, "to"));
            from != to && known.contains(from) && known.contains(to)
        })
        .map(|edge| {
            let labels = label_lines(edge, &name);
            Line {
                edge,
                label_width: widest(&labels, EDGE_SIZE),
                labels,
            }
        })
        .collect();
    let of_sts = |l: &Line<'_>| {
        sts_id.is_some_and(|id| {
            text(l.edge, "from") == id || text(l.edge, "to") == id
        })
    };
    fn ends<'e>(l: &Line<'e>) -> (&'e str, &'e str) {
        (text(l.edge, "from"), text(l.edge, "to"))
    }

    // The row, in its order.
    let ids: Vec<&str> = parties.iter().map(|p| text(p.node, "id")).collect();
    let between: Vec<_> =
        lines.iter().filter(|l| !of_sts(l)).map(ends).collect();
    let mut held: Vec<Option<Boxed<'_>>> =
        std::mem::take(&mut parties).into_iter().map(Some).collect();
    for i in row_order(&ids, &between) {
        parties.extend(held[i].take());
    }
    let seat: HashMap<&str, usize> = parties
        .iter()
        .enumerate()
        .map(|(i, p)| (text(p.node, "id"), i))
        .collect();

    // The first line between two neighbours is straight and its label is
    // what the gap between them has to hold; every other one is an arc.
    let mut straight: HashMap<usize, f64> = HashMap::new();
    let mut ways: Vec<Option<Way>> = Vec::with_capacity(lines.len());
    for line in &lines {
        let (from, to) = ends(line);
        ways.push(match (seat.get(from), seat.get(to)) {
            (Some(&a), Some(&b)) => {
                let gap = a.min(b);
                if a.abs_diff(b) == 1 && !straight.contains_key(&gap) {
                    straight.insert(gap, line.label_width);
                    Some(Way::Straight)
                } else {
                    Some(Way::Arc(0))
                }
            }
            _ => None,
        });
    }
    let mut cursor = MARGIN;
    let mut centres = Vec::with_capacity(parties.len());
    for (i, one) in parties.iter().enumerate() {
        if i > 0 {
            let label = straight.get(&(i - 1)).map(|w| w + GAP_PAD * 2.0);
            cursor += label.unwrap_or(0.0).max(GAP_MIN);
        }
        centres.push(cursor + one.width / 2.0);
        cursor += one.width;
    }
    let row_height = parties.iter().map(|p| p.height).fold(0.0, f64::max);

    let mut lanes: Vec<Vec<Span>> = Vec::new();
    let mut tallest: Vec<f64> = Vec::new();
    for (line, way) in lines.iter().zip(&mut ways) {
        let Some(Way::Arc(lane)) = way else {
            continue;
        };
        let (from, to) = ends(line);
        let (a, b) = (seat[from], seat[to]);
        let wide = parties[a].width.max(parties[b].width);
        let left = centres[a].min(centres[b]) - wide / 2.0;
        let right = centres[a].max(centres[b]) + wide / 2.0;
        let need = (right - left).max(line.label_width + GAP_PAD * 2.0);
        *lane = lane_for(&mut lanes, Span::about((left + right) / 2.0, need));
        tallest.resize(lanes.len(), 0.0);
        tallest[*lane] = tallest[*lane].max(line.height());
    }
    // Where each lane is deepest: clear of the label of the one before.
    let floor = MARGIN + row_height;
    let mut deepest: Vec<f64> = Vec::new();
    for (i, high) in tallest.iter().enumerate() {
        let (clear, last) = match i {
            0 => (floor + ARC_PAD + high / 2.0, floor),
            _ => {
                let last = deepest[i - 1];
                let end = last + tallest[i - 1] / 2.0;
                (end + high / 2.0 + ARC_GUTTER, last)
            }
        };
        deepest.push(clear.max(last + ARC_LANE_H));
    }
    let arcs = match (deepest.last(), tallest.last()) {
        (Some(y), Some(high)) => y - floor + high / 2.0 + ARC_PAD,
        _ => 0.0,
    };
    let (party_width, party_height) = if parties.is_empty() {
        (MARGIN * 2.0, 0.0)
    } else {
        ((cursor + MARGIN).ceil(), (floor + arcs + MARGIN).ceil())
    };
    let width = party_width
        .max(sts.as_ref().map_or(0.0, |s| s.width.ceil() + MARGIN * 2.0));
    let shift = (width - party_width) / 2.0;
    centres.iter_mut().for_each(|x| *x += shift);
    let picture = Picture {
        parties,
        sts,
        centres,
        row_height,
        width,
    };

    // This service's lines: several to one party leave side by side.
    let mut of_party: BTreeMap<usize, Vec<&Line<'_>>> = BTreeMap::new();
    for line in lines.iter().filter(|l| of_sts(l)) {
        let (from, to) = ends(line);
        if let Some(&p) = seat.get(from).or_else(|| seat.get(to)) {
            of_party.entry(p).or_default().push(line);
        }
    }
    let mut fans: Vec<Fan<'_>> = Vec::new();
    for (party, mut group) in of_party {
        group.sort_by(|a, b| locale_compare(a.id(), b.id()));
        let others = group.len() as f64 - 1.0;
        let half = picture.sts.as_ref().map_or(0.0, |s| s.width / 2.0);
        let room = (half - STS_FAN_MARGIN).max(0.0) * 2.0;
        let step = match others {
            0.0 => 0.0,
            n => STS_FAN_SEP.min(room / n),
        };
        for (i, line) in group.into_iter().enumerate() {
            let beside = (i as f64 - others / 2.0) * step;
            fans.push(Fan {
                line,
                party,
                beside,
            });
        }
    }
    let (gap, seats) = (1..=MAX_LABEL_ROWS)
        .find_map(|rows| picture.seat_labels(&fans, rows))
        .unwrap_or_else(|| {
            tracing::warn!(
                "delegation: {} lines out of the issuer could not be \
                 labelled in {} rows without overlapping. They are drawn \
                 anyway; the table under the picture carries the same words.",
                fans.len(),
                MAX_LABEL_ROWS
            );
            (STS_BAND_SEP, HashMap::new())
        });
    let band = match &picture.sts {
        None => 0.0,
        Some(s) if picture.parties.is_empty() => s.height + MARGIN,
        Some(s) => s.height + gap,
    };
    let height = (party_height + band).max(1.0);
    let row = band + MARGIN + row_height / 2.0;
    let placed: Vec<Point> = picture
        .centres
        .iter()
        .map(|&x| Point { x, y: row })
        .collect();
    let berths = berths(&lines, &ways, &seat, &picture, &placed);

    let mut under = String::new();
    let mut over = String::new();
    let mut put = |line: &Line<'_>, d: &str, at: Point| {
        let (l, label) = line.markup(d, at, options.verifies_credentials);
        under += &l;
        over += &label;
    };
    let middle = |a: Point, b: Point| Point {
        x: (a.x + b.x) / 2.0,
        y: (a.y + b.y) / 2.0,
    };
    let bottom = |i: usize| row + picture.parties[i].height / 2.0;
    for (i, (line, way)) in lines.iter().zip(&ways).enumerate() {
        let (from, to) = ends(line);
        let (Some(way), Some(&a), Some(&b)) =
            (way, seat.get(from), seat.get(to))
        else {
            continue;
        };
        match way {
            Way::Straight => {
                let start = picture.parties[a].edge_point(placed[a], placed[b]);
                let end = picture.parties[b].edge_point(placed[b], placed[a]);
                put(line, &path(start, end), middle(start, end));
            }
            Way::Arc(lane) => {
                let (x1, x2) = (berths[&(i, true)], berths[&(i, false)]);
                let (y1, y2) = (bottom(a), bottom(b));
                let apex = band + deepest[*lane];
                let control = round((apex - (y1 + y2) / 8.0) / 0.75);
                let d = format!(
                    "M{0} {1}C{0} {control} {2} {control} {2} {3}",
                    round(x1),
                    round(y1),
                    round(x2),
                    round(y2)
                );
                let x = (x1 + x2) / 2.0;
                put(line, &d, Point { x, y: apex });
            }
        }
    }
    let mut boxes = String::new();
    if let Some(sts) = &picture.sts {
        let centre = Point {
            x: width / 2.0,
            y: MARGIN + sts.height / 2.0,
        };
        for fan in &fans {
            let at = placed[fan.party];
            let aim = Point {
                x: centre.x + fan.beside,
                y: centre.y,
            };
            let theirs = picture.parties[fan.party].edge_point(at, aim);
            let ours = match fan.beside {
                0.0 => sts.edge_point(centre, at),
                _ => sts.crossing(at, aim, centre),
            };
            let out = Some(ends(fan.line).0) == sts_id;
            let (start, end) =
                if out { (ours, theirs) } else { (theirs, ours) };
            let seat = seats.get(fan.line.id()).copied();
            let label = seat.unwrap_or_else(|| middle(start, end));
            put(fan.line, &path(start, end), label);
        }
        boxes += &sts.markup(centre, options.links);
    }
    for (one, at) in picture.parties.iter().zip(&placed) {
        boxes += &one.markup(*at, options.links);
    }
    let label = esc(options.label);
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} \
         {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" \
         aria-label=\"{label}\"><title>{label}</title>{}<g \
         font-family=\"system-ui,-apple-system,Segoe UI,Arial,sans-serif\">\
         {under}{over}{boxes}</g></svg>",
        definitions()
    );
    Drawn { svg, width, height }
}

/// Where each arc leaves and enters a box, so that two never meet: those
/// going left on the left, the deepest lane outermost. By the line's index
/// and whether it is the end the line leaves.
fn berths(
    lines: &[Line<'_>],
    ways: &[Option<Way>],
    seat: &HashMap<&str, usize>,
    picture: &Picture<'_>,
    placed: &[Point],
) -> HashMap<(usize, bool), f64> {
    struct Berth<'a> {
        line: usize,
        leaves: bool,
        rightward: bool,
        lane: usize,
        id: &'a str,
    }
    let mut held: BTreeMap<usize, Vec<Berth<'_>>> = BTreeMap::new();
    for (i, (line, way)) in lines.iter().zip(ways).enumerate() {
        let Some(Way::Arc(lane)) = way else {
            continue;
        };
        let a = seat[text(line.edge, "from")];
        let b = seat[text(line.edge, "to")];
        for (at, other, leaves) in [(a, b, true), (b, a, false)] {
            held.entry(at).or_default().push(Berth {
                line: i,
                leaves,
                rightward: placed[other].x >= placed[at].x,
                lane: *lane,
                id: line.id(),
            });
        }
    }
    let mut out = HashMap::new();
    for (at, mut all) in held {
        all.sort_by(|one, other| {
            let lanes = match one.rightward {
                true => other.lane.cmp(&one.lane),
                false => one.lane.cmp(&other.lane),
            };
            (one.rightward.cmp(&other.rightward))
                .then(lanes)
                .then_with(|| one.id.cmp(other.id))
        });
        let gaps = all.len() as f64 - 1.0;
        let usable = (picture.parties[at].width - BERTH_PAD * 2.0).max(0.0);
        let step = match gaps {
            0.0 => 0.0,
            gaps => BERTH.min(usable / gaps),
        };
        for (i, one) in all.iter().enumerate() {
            let x = placed[at].x - step * gaps / 2.0 + step * i as f64;
            out.insert((one.line, one.leaves), x);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use serde_json::json;

    fn graph(ids: &[&str], lines: &[(&str, &str)]) -> (Json, Json) {
        let mut nodes = vec![json!({ "id": " sts", "kind": "sts" })];
        let mut looks = json!({ " sts": { "shape": "sts", "label": "IYA" } });
        for id in ids {
            nodes.push(json!({ "id": id, "kind": "party" }));
            looks[id] = json!({ "shape": "application", "label": id,
                                "href": "/admin/x?a=1&b=2" });
        }
        let mut edges: Vec<Json> = lines
            .iter()
            .enumerate()
            .map(|(i, (from, to))| {
                json!({ "id": i.to_string(), "from": from, "to": to,
                        "relation": "reaches", "acts": 1, "issued": 1 })
            })
            .collect();
        for id in ids {
            edges.push(json!({ "id": format!("s{id}"), "from": " sts",
                               "to": id, "relation": "issued" }));
        }
        (json!({ "nodes": nodes, "edges": edges }), looks)
    }

    fn drawn(ids: &[&str], lines: &[(&str, &str)], links: bool) -> String {
        let (graph, looks) = graph(ids, lines);
        let options = Options {
            label: "a <picture>",
            links,
            verifies_credentials: true,
        };
        draw(&graph, &looks, &options).svg
    }

    #[test]
    fn a_circle_is_drawn_and_every_line_with_it() {
        let ids = ["c", "a", "b"];
        let lines = [("a", "b"), ("b", "c"), ("c", "a"), ("a", "b")];
        let svg = drawn(&ids, &lines, false);
        assert_eq!(svg.matches("marker-end=").count(), 7);
        assert!(!svg.contains("NaN") && !svg.contains("inf"), "{svg}");
        assert!(roxmltree::Document::parse(&svg).is_ok());
    }

    #[test]
    fn a_party_stands_after_the_one_that_leads_to_it() {
        let ids = ["c", "a", "b"];
        assert_eq!(row_order(&ids, &[("a", "b"), ("b", "c")]), [1, 2, 0]);
        assert_eq!(row_order(&ids, &[]), [0, 1, 2]);
    }

    #[test]
    fn a_long_chain_is_ordered() {
        let names: Vec<String> = (0..20_000).map(|i| i.to_string()).collect();
        let ids: Vec<&str> = names.iter().map(String::as_str).collect();
        let lines: Vec<_> = ids.windows(2).map(|w| (w[0], w[1])).collect();
        assert_eq!(row_order(&ids, &lines).len(), ids.len());
    }

    #[test]
    fn a_name_is_never_markup() {
        let svg = drawn(&["<script>x</script>"], &[], true);
        assert!(!svg.contains("<script"));
        assert!(svg.contains("a &lt;picture&gt;"));
        assert!(svg.contains("href=\"/admin/x?a=1&amp;b=2\""));
        assert!(!drawn(&["a"], &[], false).contains("href"));
    }

    #[test]
    fn a_picture_of_nobody_has_a_size() {
        let (graph, looks) = graph(&[], &[]);
        let options = Options {
            label: "",
            links: false,
            verifies_credentials: false,
        };
        let one = draw(&graph, &looks, &options);
        assert!(one.width > 0.0 && one.height > 0.0);
        let none = draw(&json!({}), &json!({}), &options);
        assert!(none.width > 0.0 && none.height > 0.0);
    }

    #[test]
    fn a_label_is_cut_after_a_separator() {
        assert_eq!(wrap_label("", 10, 2), [""]);
        let two = wrap_label("https://a.example/one/two/three", 12, 2);
        assert_eq!(two.len(), 2);
        assert!(two[1].ends_with('…'));
    }
}
