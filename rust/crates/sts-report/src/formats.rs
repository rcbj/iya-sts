// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A RESULT AS JSON, CSV OR PDF (`report/formats.ts`), byte for byte as Node
//! writes it. Each format is a run of pieces, a row, a line or a PDF object
//! at a time, so a job writes its file without the whole body in memory.
//!
//! A CSV cell a spreadsheet would read as a formula gets a single quote in
//! front (`common/csv_cell.ts`, #2138); a number never does. A PDF is
//! Helvetica in WinAnsi, a value wrapped within its column and cut only past
//! [`CELL_BYTES`]; a report over its page cap is refused before a byte is
//! made.

use serde_json::{json, Value as Json};
use sts_xacml::value::js_number_string as js_number;

use crate::js::{stringify, text};
use crate::properties::{
    AVERAGE_ADVANCE, CELL_BYTES, LINES_PER_PAGE, MARGIN, PAGE_H, PAGE_W, ROW_H,
};
use crate::query::Plan;
use crate::rows::Row;

/// What a PDF's head says beside the plan.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    /// The realm's name.
    pub realm: String,
    /// When it was made.
    pub when: String,
}

/// A result's pieces, in order.
pub type Pieces<'a> = Box<dyn Iterator<Item = String> + Send + 'a>;

/// The media type a format is served as.
#[tracing::instrument(level = "debug")]
pub fn media_of(format: &str) -> &'static str {
    match format {
        "csv" => "text/csv; charset=utf-8",
        "pdf" => "application/pdf",
        _ => "application/json",
    }
}

/// `CsvCell.of()`.
// A hot path, every cell: no span.
pub fn csv_cell(value: &Json) -> String {
    let mut cell = match value {
        Json::Null => String::new(),
        other => text(other),
    };
    let formula = ['=', '+', '-', '@', '\t', '\r', '\0'];
    if !value.is_number() && cell.starts_with(formula) {
        cell.insert(0, '\'');
    }
    if cell.contains([',', '"', '\r', '\n']) {
        cell = format!("\"{}\"", cell.replace('"', "\"\""));
    }
    cell
}

/// `Formats.jsonParts()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn json_parts<'a>(plan: &Plan, rows: &'a [Row]) -> Pieces<'a> {
    let head = format!(
        "{{\"source\":{},\"fields\":{},\"rows\":[",
        stringify(&json!(plan.source)),
        stringify(&json!(plan.fields))
    );
    let each = rows.iter().enumerate().map(|(at, row)| {
        let comma = if at > 0 { "," } else { "" };
        // The row is written as a value without a copy of it.
        let members: Vec<String> = row
            .iter()
            .map(|(k, v)| format!("{}:{}", stringify(&json!(k)), stringify(v)))
            .collect();
        format!("{comma}{{{}}}", members.join(","))
    });
    let end = "],\"truncated\":false}".to_string();
    Box::new(std::iter::once(head).chain(each).chain([end]))
}

/// `Formats.csvParts()`: RFC 4180, each line ending CRLF.
#[tracing::instrument(level = "debug", skip_all)]
pub fn csv_parts<'a>(plan: &'a Plan, rows: &'a [Row]) -> Pieces<'a> {
    let line = |cells: Vec<String>| format!("{}\r\n", cells.join(","));
    let names = plan.fields.iter().map(|f| csv_cell(&json!(f))).collect();
    let each = rows.iter().map(move |row| {
        let cells = plan.fields.iter();
        line(
            cells
                .map(|f| csv_cell(row.get(f).unwrap_or(&Json::Null)))
                .collect(),
        )
    });
    Box::new(std::iter::once(line(names)).chain(each))
}

/// The words around a PDF's table, in the languages WinAnsi can draw.
struct Chrome {
    title: &'static str,
    realm: &'static str,
    language: &'static str,
    generated: &'static str,
    page: &'static str,
}

const fn chrome(words: [&'static str; 5]) -> Chrome {
    let [title, realm, language, generated, page] = words;
    Chrome {
        title,
        realm,
        language,
        generated,
        page,
    }
}

const ENGLISH: Chrome =
    chrome(["Report", "Realm", "Language", "Generated", "Page"]);

fn chrome_for(locale: &str) -> Option<Chrome> {
    let tag = locale.split('-').next().unwrap_or("").to_lowercase();
    Some(chrome(match tag.as_str() {
        "en" => return Some(ENGLISH),
        "es" => ["Informe", "Ámbito", "Idioma", "Generado", "Página"],
        "fr" => ["Rapport", "Domaine", "Langue", "Généré", "Page"],
        "de" => ["Bericht", "Bereich", "Sprache", "Erstellt", "Seite"],
        "fil" => ["Ulat", "Saklaw", "Wika", "Nilikha", "Pahina"],
        "sv" => ["Rapport", "Område", "Språk", "Skapad", "Sida"],
        _ => return None,
    }))
}

/// A PDF string: WinAnsi, `?` for what it cannot draw, and everything out of
/// ASCII written in octal.
fn pdf_string(text: &str) -> String {
    let mut out = String::from("(");
    for c in text.chars() {
        let drawn = matches!(c as u32, 0x20..=0x7e | 0xa0..=0xff);
        match if drawn { c } else { '?' } {
            c @ ('(' | ')' | '\\') => out.extend(['\\', c]),
            c if c.is_ascii() => out.push(c),
            c => out.push_str(&format!("\\{:03o}", c as u32)),
        }
    }
    out.push(')');
    out
}

fn text_at(x: f64, y: i64, size: i64, text: &str) -> String {
    format!(
        "BT /F1 {size} Tf 1 0 0 1 {} {y} Tm {} Tj ET\n",
        js_number(x),
        pdf_string(text)
    )
}

// The lines a value takes in a column (#993): broken at a space where one
// falls within the line, a longer word where the line ends. Never empty.
fn wrapped(value: &str, width: f64, size: f64) -> Vec<String> {
    let fits = (width / (size * AVERAGE_ADVANCE)).floor() as i64 - 1;
    let fits = usize::try_from(fits).unwrap_or(0).max(1);
    let mut chars: Vec<char> = value.chars().collect();
    if chars.len() > CELL_BYTES {
        chars.truncate(CELL_BYTES - 3);
        chars.extend(['.', '.', '.']);
    }
    let capped: String = chars.into_iter().collect();
    let mut lines = Vec::new();
    for paragraph in capped.replace("\r\n", "\n").split(['\r', '\n']) {
        let mut line: Vec<char> = Vec::new();
        for word in paragraph.split(' ') {
            let mut word: Vec<char> = word.chars().collect();
            while word.len() > fits {
                if !line.is_empty() {
                    lines.push(line.drain(..).collect());
                }
                lines.push(word.drain(..fits).collect());
            }
            if line.is_empty() {
                line = word;
            } else if line.len() + 1 + word.len() <= fits {
                line.push(' ');
                line.extend(word);
            } else {
                lines.push(line.drain(..).collect());
                line = word;
            }
        }
        lines.push(line.into_iter().collect());
    }
    lines
}

/// One drawn line of the table: a string for each column.
type Line = Vec<String>;

fn row_lines(cells: &[Vec<String>]) -> Vec<Line> {
    let height = cells.iter().map(Vec::len).max().unwrap_or(0).max(1);
    let line = |at: usize| {
        let each = cells.iter();
        each.map(|c| c.get(at).cloned().unwrap_or_default())
            .collect()
    };
    (0..height).map(line).collect()
}

// The pages the rows need: a row that fits what is left of a page goes
// there, one that does not starts the next, and one taller than a page is
// drawn across as many as it takes. `None` past `most` pages.
fn paginated(
    rows: &[Row],
    fields: &[String],
    width: f64,
    budget: usize,
    most: usize,
) -> Option<Vec<Vec<Line>>> {
    let mut pages: Vec<Vec<Line>> = Vec::new();
    let mut current: Vec<Line> = Vec::new();
    for row in rows {
        let cell = |field: &String| {
            let value = row.get(field).filter(|v| !v.is_null());
            wrapped(&value.map(text).unwrap_or_default(), width, 8.0)
        };
        let mut pending =
            row_lines(&fields.iter().map(cell).collect::<Vec<_>>());
        while !pending.is_empty() {
            if pending.len() <= budget - current.len() {
                current.append(&mut pending);
            } else if current.is_empty() {
                pages.push(pending.drain(..budget).collect());
            } else {
                pages.push(std::mem::take(&mut current));
            }
        }
        if pages.len() > most {
            return None;
        }
    }
    if !current.is_empty() || pages.is_empty() {
        pages.push(current);
    }
    (pages.len() <= most).then_some(pages)
}

struct Laid<'a> {
    plan: &'a Plan,
    meta: Meta,
    fields: Vec<String>,
    width: f64,
    header: Vec<Line>,
    pages: Vec<Vec<Line>>,
}

impl Laid<'_> {
    fn line_at(&self, y: i64, size: i64, line: &Line) -> String {
        let columns = line.iter().enumerate().filter(|(_, c)| !c.is_empty());
        columns
            .map(|(at, cell)| {
                let x = MARGIN as f64 + at as f64 * self.width;
                text_at(x, y, size, cell)
            })
            .collect()
    }

    fn page(&self, at: usize) -> String {
        let locale = self.plan.locale.as_deref().unwrap_or("");
        let known = chrome_for(locale);
        let requested = known.is_none() && !locale.is_empty();
        let labels = known.unwrap_or(ENGLISH);
        let margin = MARGIN as f64;
        let mut y = PAGE_H - MARGIN;
        let title = format!("{} {}", labels.title, self.plan.source);
        let mut out = text_at(margin, y, 14, &title);
        y -= 16;
        let language = if locale.is_empty() { "en" } else { locale };
        let mut said = vec![
            format!("{}: {}", labels.realm, self.meta.realm),
            format!("{}: {language}", labels.language),
            format!("{}: {}", labels.generated, self.meta.when),
        ];
        if requested {
            said.push(format!("Requested language: {locale}"));
        }
        for one in said {
            out.push_str(&text_at(margin, y, 10, &one));
            y -= 14;
        }
        y -= 6;
        let header = self.header.iter().map(|line| (9, line));
        let lines = self.pages[at].iter().map(|line| (8, line));
        for (size, line) in header.chain(lines) {
            out.push_str(&self.line_at(y, size, line));
            y -= ROW_H;
        }
        let number = format!("{} {}/{}", labels.page, at + 1, self.pages.len());
        out.push_str(&text_at(margin, MARGIN, 9, &number));
        out
    }
}

/// `Formats.pdfParts()`: the pieces, or `None` where the rows take more than
/// `most` pages.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pdf_parts<'a>(
    plan: &'a Plan,
    rows: &[Row],
    meta: Meta,
    most: i64,
) -> Option<Pieces<'a>> {
    let mut fields = plan.fields.clone();
    if fields.is_empty() {
        fields.push("count".into());
    }
    let width = (PAGE_W - MARGIN * 2) as f64 / fields.len() as f64;
    let names: Vec<Vec<String>> =
        fields.iter().map(|f| wrapped(f, width, 9.0)).collect();
    let header = row_lines(&names);
    // A taller header takes its lines out of every page's.
    let budget = (LINES_PER_PAGE + 1).saturating_sub(header.len()).max(1);
    let most = usize::try_from(most).unwrap_or(0).max(1);
    let pages = paginated(rows, &fields, width, budget, most)?;
    let laid = Laid {
        plan,
        meta,
        fields,
        width,
        header,
        pages,
    };
    Some(Box::new(PdfPieces::new(laid)))
}

/// The file around the pages: each object as it is made, its offset counted
/// from the bytes before it, then the cross-reference table.
struct PdfPieces<'a> {
    laid: Laid<'a>,
    /// Bytes so far.
    at: usize,
    offsets: Vec<usize>,
    /// The next piece: the head, then the objects, then the table.
    step: usize,
}

impl PdfPieces<'_> {
    fn new(laid: Laid<'_>) -> PdfPieces<'_> {
        tracing::trace!("a PDF of {} columns", laid.fields.len());
        PdfPieces {
            laid,
            at: 0,
            offsets: Vec::new(),
            step: 0,
        }
    }

    fn object(&self, number: usize) -> String {
        let n = self.laid.pages.len();
        let body = match number {
            1 => "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            2 => {
                let kids: Vec<String> =
                    (0..n).map(|i| format!("{} 0 R", 4 + i * 2)).collect();
                format!(
                    "<< /Type /Pages /Kids [{}] /Count {n} >>",
                    kids.join(" ")
                )
            }
            3 => "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
                  /Encoding /WinAnsiEncoding >>"
                .to_string(),
            even if even % 2 == 0 => format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} \
                 {PAGE_H}] /Contents {} 0 R /Resources << /Font << /F1 3 0 \
                 R >> >> >>",
                number + 1
            ),
            _ => {
                let stream = self.laid.page((number - 5) / 2);
                format!(
                    "<< /Length {} >>\nstream\n{stream}endstream",
                    stream.len()
                )
            }
        };
        format!("{number} 0 obj\n{body}\nendobj\n")
    }

    fn table(&self) -> String {
        let size = self.offsets.len() + 1;
        let rows: String = self
            .offsets
            .iter()
            .map(|at| format!("{at:010} 00000 n \n"))
            .collect();
        format!(
            "xref\n0 {size}\n0000000000 65535 f \n{rows}trailer\n<< /Size \
             {size} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            self.at
        )
    }
}

impl Iterator for PdfPieces<'_> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let objects = 3 + self.laid.pages.len() * 2;
        let piece = match self.step {
            0 => "%PDF-1.4\n%\u{e2}\u{e3}\u{cf}\u{d3}\n".to_string(),
            n if n <= objects => {
                self.offsets.push(self.at);
                self.object(n)
            }
            n if n == objects + 1 => self.table(),
            _ => return None,
        };
        self.step += 1;
        self.at += piece.len();
        Some(piece)
    }
}
