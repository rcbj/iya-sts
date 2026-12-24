// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A line of a dataset's file, as a row (`csvFields()` and `rowOf()` of
//! `risk/risk_datasets.ts`).

use std::io::{self, BufRead};
use std::net::IpAddr;

use sts_store::risk::address::range;
use sts_store::risk::{AsnRow, GeoRow, ListRow};

use crate::catalogue::{Dataset, Kind};
use crate::properties::MAX_LINE_BYTES;

/// A row of a file read by lines.
#[derive(Clone, Debug, PartialEq)]
pub enum Row {
    Geo(GeoRow),
    Asn(AsnRow),
    List(ListRow),
}

/// What a line was.
// Nearly every line is a row, so a box would be one more allocation each.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Line {
    Row(Row),
    /// The names of the columns.
    Header,
    /// Nothing, or a comment.
    Blank,
    /// Something else, which the import counts.
    Skipped,
}

/// A line's comma-separated fields, a quoted one with its quotes undone.
// Hot path (every line of a file): no span.
pub fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut field)),
            c => field.push(c),
        }
    }
    out.push(field);
    out
}

/// `parseInt(text, 10)`: the number a text begins with.
fn leading_int(text: &str) -> Option<i64> {
    let text = text.trim_start();
    let end = text
        .char_indices()
        .find(|(at, c)| {
            !(c.is_ascii_digit() || (*at == 0 && matches!(c, '-' | '+')))
        })
        .map_or(text.len(), |(at, _)| at);
    text[..end].parse().ok()
}

/// `parseFloat(text)`, a number that is none or without end being none.
fn leading_real(text: &str) -> Option<f64> {
    let text = text.trim();
    let mut end = text.len();
    let plain = text.bytes().position(|b| {
        !(b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
    });
    if let Some(at) = plain {
        end = at;
    }
    // The longest beginning that is a number: a coordinate has few digits.
    while end > 0 {
        if let Ok(number) = text[..end].parse::<f64>() {
            return Some(number).filter(|n| n.is_finite());
        }
        end -= 1;
    }
    None
}

/// Reads the lines of one file. The names of its columns, where it has
/// them, are what the first line said.
#[derive(Debug)]
pub struct Reader {
    format: String,
    kind: Kind,
    category: String,
    columns: Option<Vec<String>>,
}

impl Reader {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(format: &str, of: &Dataset) -> Reader {
        Reader {
            format: format.to_string(),
            kind: of.kind,
            category: of.category.to_string(),
            columns: None,
        }
    }

    // Hot path (every line of a file): no span.
    pub fn line(&mut self, line: &str) -> Line {
        let text = line.strip_suffix('\r').unwrap_or(line);
        let shown = text.trim();
        if shown.is_empty() {
            return Line::Blank;
        }
        if self.format == "ipinfo-lite-csv" && self.columns.is_none() {
            let names = csv_fields(text);
            self.columns =
                Some(names.iter().map(|n| n.trim().to_lowercase()).collect());
            return Line::Header;
        }
        match self.row(text) {
            Some(row) => Line::Row(row),
            None if shown.starts_with(['#', ';']) => Line::Blank,
            None => Line::Skipped,
        }
    }

    fn row(&self, text: &str) -> Option<Row> {
        if self.format == "ip-list" {
            return self.listed(text);
        }
        let fields = csv_fields(text);
        let at = |i: usize| fields.get(i).map_or("", |f| f.trim());
        if self.format == "ipinfo-lite-csv" {
            return self.ipinfo(&fields);
        }
        let (start, end) = range(&format!("{} - {}", at(0), at(1)))?;
        match self.format.as_str() {
            "dbip-asn-csv" => Some(Row::Asn(AsnRow {
                start,
                end,
                asn: leading_int(at(2))?,
                as_org: fields
                    .get(3..)
                    .unwrap_or_default()
                    .join(",")
                    .trim()
                    .to_string(),
                as_domain: String::new(),
            })),
            "dbip-country-csv" => Some(Row::Geo(GeoRow {
                country: at(2).to_string(),
                ..place(start, end)
            })),
            "dbip-city-csv" => Some(Row::Geo(GeoRow {
                continent: at(2).to_string(),
                country: at(3).to_string(),
                subdivision: at(4).to_string(),
                city: at(5).to_string(),
                latitude: leading_real(at(6)),
                longitude: leading_real(at(7)),
                ..place(start, end)
            })),
            _ => None,
        }
    }

    fn listed(&self, text: &str) -> Option<Row> {
        let bare = text.split(['#', ';']).next().unwrap_or("").trim();
        let words = bare.split_whitespace().count();
        let first = bare.split_whitespace().next()?;
        let (start, end) = range(if words > 2 || bare.contains('-') {
            bare
        } else {
            first
        })?;
        Some(Row::List(ListRow {
            start,
            end,
            category: self.category.clone(),
            note: String::new(),
        }))
    }

    fn ipinfo(&self, fields: &[String]) -> Option<Row> {
        let columns = self.columns.as_deref().unwrap_or_default();
        // The last of two columns of one name, as an object keeps it.
        let at = |name: &str| {
            let i = columns.iter().rposition(|c| c == name);
            i.and_then(|i| fields.get(i)).map_or("", |f| f.trim())
        };
        let (start, end) = range(at("network"))?;
        if self.kind != Kind::Asn {
            return Some(Row::Geo(GeoRow {
                country: at("country_code").to_string(),
                continent: at("continent_code").to_string(),
                ..place(start, end)
            }));
        }
        let number = at("asn");
        let bare = match number.get(..2) {
            Some(two) if two.eq_ignore_ascii_case("as") => &number[2..],
            _ => number,
        };
        Some(Row::Asn(AsnRow {
            start,
            end,
            asn: leading_int(bare)?,
            as_org: at("as_name").to_string(),
            as_domain: at("as_domain").to_string(),
        }))
    }
}

fn place(start: IpAddr, end: IpAddr) -> GeoRow {
    GeoRow {
        start,
        end,
        location_id: 0,
        continent: String::new(),
        country: String::new(),
        subdivision: String::new(),
        city: String::new(),
        registered_country: String::new(),
        latitude: None,
        longitude: None,
        accuracy_km: 0,
        anonymous_proxy: false,
        satellite: false,
    }
}

/// The next line without its end, or none at the end of the file. One
/// longer than a row can be is cut there and the rest of it passed over, so
/// a file with no line ends in it takes no more memory than one with them.
// Hot path (every line of a file): no span.
pub fn next_line(from: &mut dyn BufRead) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut read = false;
    loop {
        let held = match from.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if held.is_empty() {
            break;
        }
        read = true;
        let end = held.iter().position(|b| *b == b'\n');
        let part = &held[..end.unwrap_or(held.len())];
        let room = MAX_LINE_BYTES.saturating_sub(line.len());
        line.extend_from_slice(&part[..part.len().min(room)]);
        let used = part.len() + usize::from(end.is_some());
        from.consume(used);
        if end.is_some() {
            break;
        }
    }
    Ok(read.then(|| String::from_utf8_lossy(&line).into_owned()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::catalogue::dataset;

    fn read(format: &str, of: &str, lines: &[&str]) -> Vec<Line> {
        let mut reader = Reader::new(format, dataset(of).unwrap());
        lines.iter().map(|line| reader.line(line)).collect()
    }

    #[test]
    fn fields_are_told_apart_by_commas_outside_quotes() {
        assert_eq!(
            csv_fields(r#"a,"b, ""c""",,d"#),
            ["a", "b, \"c\"", "", "d"]
        );
        assert_eq!(csv_fields(""), [""]);
    }

    #[test]
    fn a_list_s_lines_are_addresses_blocks_and_ranges() {
        let lines = read(
            "ip-list",
            "iplist.tor-exit",
            &[
                "# a comment",
                "192.0.2.7 # one\r",
                "198.51.100.0/24",
                "203.0.113.1 - 203.0.113.9 ; a range",
                "2001:db8::/32 extra",
                "not an address",
                "",
            ],
        );
        let ends: Vec<Option<(String, String)>> = lines
            .iter()
            .map(|l| match l {
                Line::Row(Row::List(r)) => {
                    assert_eq!(r.category, "tor-exit");
                    Some((r.start.to_string(), r.end.to_string()))
                }
                _ => None,
            })
            .collect();
        let pair = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(
            ends,
            [
                None,
                pair("192.0.2.7", "192.0.2.7"),
                pair("198.51.100.0", "198.51.100.255"),
                pair("203.0.113.1", "203.0.113.9"),
                pair("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
                None,
                None,
            ]
        );
        assert_eq!(lines[0], Line::Blank);
        assert_eq!(lines[5], Line::Skipped);
        assert_eq!(lines[6], Line::Blank);
    }

    #[test]
    fn a_header_names_the_columns() {
        let lines = [
            "Network,asn,as_name,as_domain,country_code",
            "192.0.2.0/24,AS64500,\"Example, Inc\",example.net,FR",
            "192.0.2.0/24,none,,,",
        ];
        let asn = read("ipinfo-lite-csv", "asn", &lines);
        assert_eq!(asn[0], Line::Header);
        let Line::Row(Row::Asn(row)) = &asn[1] else {
            panic!("{:?}", asn[1]);
        };
        assert_eq!((row.asn, &*row.as_org), (64500, "Example, Inc"));
        assert_eq!(asn[2], Line::Skipped);
        let geo = read("ipinfo-lite-csv", "geo.country", &lines);
        assert!(matches!(&geo[1], Line::Row(Row::Geo(r)) if r.country == "FR"));
    }

    #[test]
    fn a_coordinate_that_is_no_number_is_none() {
        let line = "192.0.2.0,192.0.2.255,EU,FR,Centre,Orléans,47.9x,east";
        let rows = read("dbip-city-csv", "geo.city", &[line]);
        let Line::Row(Row::Geo(row)) = &rows[0] else {
            panic!("{:?}", rows[0]);
        };
        assert_eq!((row.latitude, row.longitude), (Some(47.9), None));
        assert_eq!(row.city, "Orléans");
    }

    #[test]
    fn a_line_without_an_end_is_cut() {
        let long = [vec![b'x'; MAX_LINE_BYTES * 3], b"\nlast".to_vec()];
        let mut from = io::BufReader::new(io::Cursor::new(long.concat()));
        let first = next_line(&mut from).unwrap().unwrap();
        assert_eq!(first.len(), MAX_LINE_BYTES);
        assert_eq!(next_line(&mut from).unwrap().as_deref(), Some("last"));
        assert_eq!(next_line(&mut from).unwrap(), None);
    }
}
