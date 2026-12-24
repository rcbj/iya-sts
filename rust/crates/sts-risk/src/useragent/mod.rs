// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A User-Agent, as a browser, a system, a kind of device and whether it
//! says it is automated (`RiskEngine.deviceOf()`).
//!
//! **It has to answer what the Node service's two libraries answer**: each
//! of the names is a feature a person's history is counted under, and the
//! store outlives the cutover. [`table`] is their rules; the few that look
//! around themselves are written out here, since this engine has no such
//! pattern — and since it has none, no User-Agent can make a match take
//! more than linear time.

mod table;

use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};
use serde::Serialize;

use table::{ANDROID, AUTOMATED, BROWSERS};

/// What a User-Agent says of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Device {
    /// `Chrome 141`; empty where nothing was sent.
    pub browser: String,
    /// `macOS Sequoia`, `Windows 10`.
    pub os: String,
    /// `desktop`, `mobile`, `tablet`, `tv`, `bot`, or empty.
    pub device: String,
    /// It names itself as an automated client.
    pub bot: bool,
    /// A User-Agent was sent at all.
    pub present: bool,
}

/// One compiled pattern, matched on bytes and in ASCII, as JavaScript's
/// `\d`, `\w` and `i` are. A pattern that does not compile never matches;
/// the vectors hold every one of them.
fn pattern(text: &str, any_case: bool) -> Option<Regex> {
    RegexBuilder::new(text)
        .case_insensitive(any_case)
        .unicode(false)
        .build()
        .ok()
}

struct Browser {
    name: &'static str,
    test: Option<Regex>,
    android: bool,
    version: Vec<Regex>,
}

/// A system and how it is known: its name, the pattern, whether case
/// matters, and where its version is.
struct System {
    name: &'static str,
    test: Option<Regex>,
    android: bool,
    version: Option<Regex>,
}

struct Rules {
    browsers: Vec<Browser>,
    systems: Vec<System>,
    automated: Option<Regex>,
    /// `bowser`'s last rule: a name and a version by their place alone.
    named: Option<Regex>,
    named_before_detail: Option<Regex>,
    bot_device: Option<Regex>,
    nexus_tablet: Option<Regex>,
    ipad_firefox: Option<Regex>,
    nexus_mobile: Option<Regex>,
    mobile: Option<Regex>,
    television: Option<Regex>,
}

/// (name, pattern, any case, version)
const SYSTEMS: &[(&str, &str, bool, &str)] = &[
    ("Roku", r"Roku/DVP", false, r"Roku/DVP-(\d+\.\d+)"),
    (
        "Windows Phone",
        r"windows phone",
        true,
        r"windows phone (?:os)?\s?(\d+(\.\d+)*)",
    ),
    (
        "Windows",
        r"windows ",
        true,
        r"Windows ((NT|XP)( \d\d?.\d)?)",
    ),
    (
        "iOS",
        r"Macintosh(.*?) FxiOS(.*?)/",
        false,
        r"(?-i:Version/(\d[\d.]+))",
    ),
    ("macOS", r"macintosh", true, r"mac os x (\d+(\.?_?\d+)+)"),
    (
        "iOS",
        r"(ipod|iphone|ipad)",
        true,
        r"os (\d+([_\s]\d+)*) like mac os x",
    ),
    (
        "HarmonyOS",
        r"OpenHarmony",
        true,
        r"OpenHarmony\s+(\d+(\.\d+)*)",
    ),
    ("Android", ANDROID, true, r"android[\s/-](\d+(\.\d+)*)"),
    (
        "WebOS",
        r"(web|hpw)[o0]s",
        true,
        r"(?:web|hpw)[o0]s/(\d+(\.\d+)*)",
    ),
    ("BlackBerry", r"blackberry|\bbb\d+|rim\stablet", true, ""),
    ("Bada", r"bada", true, r"bada/(\d+(\.\d+)*)"),
    ("Tizen", r"tizen", true, r"tizen[/\s](\d+(\.\d+)*)"),
    ("Linux", r"linux", true, ""),
    ("Chrome OS", r"CrOS", false, ""),
    (
        "PlayStation 4",
        r"PlayStation 4",
        false,
        r"PlayStation 4[/\s](\d+(\.\d+)*)",
    ),
];

/// Where a BlackBerry's version is, the first that has one.
const BLACKBERRY: &[&str] = &[
    r"rim\stablet\sos\s(\d+(\.\d+)*)",
    r"blackberry\d+/(\d+([_\s]\d+)*)",
    r"\bbb(\d+)",
];

static BLACKBERRIES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    BLACKBERRY.iter().filter_map(|p| pattern(p, true)).collect()
});

static RULES: LazyLock<Rules> = LazyLock::new(|| Rules {
    browsers: BROWSERS
        .iter()
        .map(|r| Browser {
            name: r.name,
            test: pattern(r.test, true),
            android: r.test == ANDROID,
            version: r
                .version
                .iter()
                .filter_map(|v| pattern(v, true))
                .collect(),
        })
        .collect(),
    systems: SYSTEMS
        .iter()
        .map(|(name, test, any_case, version)| System {
            name,
            test: pattern(test, *any_case),
            android: *test == ANDROID,
            version: if version.is_empty() {
                None
            } else {
                pattern(version, true)
            },
        })
        .collect(),
    automated: pattern(
        &AUTOMATED
            .iter()
            .map(|p| format!("(?:{p})"))
            .collect::<Vec<_>>()
            .join("|"),
        true,
    ),
    named: pattern(r"^(.*)/(.*) ", true),
    named_before_detail: pattern(r"^(.*)/(.*)[ \t]\((.*)", true),
    bot_device: pattern(
        concat!(
            "googlebot|linespider|amazonbot|gptbot|chatgpt-user|",
            "oai-searchbot|baiduspider|bingbot|duckduckbot|claudebot|",
            "claude-web|claude-user|claude-searchbot|omgilibot|",
            "webzio-extended|diffbot|perplexitybot|perplexity-user|",
            "youbot|ia_archiver|meta-webindexer|meta-externalads|",
            "meta-externalagent|meta-externalfetcher|",
            "facebookexternalhit|facebookcatalog|slackbot|",
            "slack-imgproxy|yahoo|yandexbot|yandexmobilebot|pingdom"
        ),
        true,
    ),
    nexus_tablet: pattern(r"nexus\s*(?:7|8|9|10)", true),
    ipad_firefox: pattern(r"Macintosh(.*?) FxiOS(.*?)/", false),
    nexus_mobile: pattern(r"nexus\s*[0-6]|galaxy nexus", true),
    mobile: pattern(r"[^-]mobi", true),
    television: pattern(r"smart-?tv|netcast", true),
});

/// The User-Agent as the bytes its characters are: a header's are one byte
/// each. A character that is none is a mark no rule names.
struct Agent {
    text: Vec<u8>,
    lower: Vec<u8>,
}

impl Agent {
    fn new(user_agent: &str) -> Agent {
        let text: Vec<u8> = user_agent
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
            .collect();
        let lower = text.to_ascii_lowercase();
        Agent { text, lower }
    }

    fn is(&self, rule: &Option<Regex>) -> bool {
        rule.as_ref().is_some_and(|r| r.is_match(&self.text))
    }

    fn says(&self, lower: &str) -> bool {
        self.places(lower).next().is_some()
    }

    /// Where each occurrence of a lower-case text begins, overlapping ones
    /// included.
    fn places<'a>(
        &'a self,
        lower: &'a str,
    ) -> impl Iterator<Item = usize> + 'a {
        self.lower
            .windows(lower.len().max(1))
            .enumerate()
            .filter(move |(_, w)| *w == lower.as_bytes())
            .map(|(at, _)| at)
    }

    fn group(&self, rule: &Regex, group: usize) -> String {
        rule.captures(&self.text)
            .and_then(|c| c.get(group))
            .map(|m| m.as_bytes().iter().map(|b| char::from(*b)).collect())
            .unwrap_or_default()
    }

    /// `android`, and not `like android`.
    fn is_android(&self) -> bool {
        self.says("android") && !self.says("like android")
    }

    fn browser(&self) -> (String, String) {
        for one in &RULES.browsers {
            let is = if one.android {
                self.is_android()
            } else {
                self.is(&one.test)
            };
            if is {
                let version = one
                    .version
                    .iter()
                    .map(|v| self.group(v, 1))
                    .find(|v| !v.is_empty())
                    .unwrap_or_default();
                return (one.name.to_string(), version);
            }
        }
        let by_place = if self.text.contains(&b'(') {
            &RULES.named_before_detail
        } else {
            &RULES.named
        };
        by_place
            .as_ref()
            .map(|r| (self.group(r, 1), self.group(r, 2)))
            .unwrap_or_default()
    }

    /// The system, its version and the name of that version.
    fn system(&self) -> (String, String, String) {
        for one in &RULES.systems {
            let is = if one.android {
                self.is_android()
            } else {
                self.is(&one.test)
            };
            if !is {
                continue;
            }
            let mut version = match &one.version {
                Some(v) => self.group(v, 1),
                None if one.name == "BlackBerry" => BLACKBERRIES
                    .iter()
                    .map(|v| self.group(v, 1))
                    .find(|v| !v.is_empty())
                    .unwrap_or_default(),
                None => String::new(),
            };
            if one.name == "macOS" || one.name == "iOS" {
                version = version
                    .chars()
                    .map(|c| match c {
                        '_' => '.',
                        c if c.is_ascii_whitespace() => '.',
                        c => c,
                    })
                    .collect();
            }
            let named = match one.name {
                "Windows" => windows_name(&version),
                "macOS" => macos_name(&version),
                "Android" => android_name(&version),
                _ => "",
            };
            return (one.name.to_string(), version, named.to_string());
        }
        <(String, String, String)>::default()
    }

    fn device(
        &self,
        browser: &str,
        os: &str,
        os_version: &str,
    ) -> &'static str {
        if self.is(&RULES.bot_device) {
            return "bot";
        }
        if self.says("huawei") {
            return "mobile";
        }
        // `tablet(?! pc)`.
        let a_tablet = self
            .places("tablet")
            .any(|at| !self.lower[at + 6..].starts_with(b" pc"));
        if self.is(&RULES.nexus_tablet)
            || self.says("ipad")
            || self.is(&RULES.ipad_firefox)
            || self.says("kftt build")
            || self.says("silk")
            || a_tablet
        {
            return "tablet";
        }
        let a_phone = (self.says("ipod") || self.says("iphone"))
            && !(self.says("like ipod") || self.says("like iphone"));
        if a_phone
            || self.is(&RULES.nexus_mobile)
            || self.says("nokia")
            || self.is(&RULES.mobile)
            || browser.eq_ignore_ascii_case("blackberry")
            || browser.eq_ignore_ascii_case("bada")
            || browser == "windows phone"
        {
            return "mobile";
        }
        if os == "Android" {
            let major = os_version
                .split('.')
                .next()
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0);
            return if major >= 3.0 { "tablet" } else { "mobile" };
        }
        if self.is(&RULES.television) {
            return "tv";
        }
        match os {
            "macOS" | "Windows" | "Linux" => "desktop",
            "PlayStation 4" | "Roku" => "tv",
            _ => "",
        }
    }

    /// `isbot()`.
    fn is_automated(&self) -> bool {
        self.is(&RULES.automated) || self.is_automated_by_context()
    }

    /// The six patterns that look around themselves.
    fn is_automated_by_context(&self) -> bool {
        let before = |at: usize, text: &[u8]| self.lower[..at].ends_with(text);
        let after = |at: usize, text: &[u8]| self.lower[at..].starts_with(text);
        // (?:^|[^g])news(?!sapphire)
        self.places("news")
            .any(|at| !before(at, b"g") && !after(at + 4, b"sapphire"))
            // (?<! channel/|google/)google(?!(?:wv|app|/google| pixel))
            || self.places("google").any(|at| {
                !before(at, b" channel/")
                    && !before(at, b"google/")
                    && ![&b"wv"[..], b"app", b"/google", b" pixel"]
                        .iter()
                        .any(|t| after(at + 6, t))
            })
            // (?<! cu)bots?(?:\b|_)
            || self.places("bot").any(|at| {
                !before(at, b" cu")
                    && (self.ends_word(at + 3)
                        || (after(at + 3, b"s") && self.ends_word(at + 4)))
            })
            // (?<!cam)scan
            || self.places("scan").any(|at| !before(at, b"cam"))
            // (?<!lib)http
            || self.places("http").any(|at| !before(at, b"lib"))
            // java(?!;)
            || self.places("java").any(|at| !after(at + 4, b";"))
    }

    /// `(?:\b|_)` after a letter: anything but a letter or a digit.
    fn ends_word(&self, at: usize) -> bool {
        self.lower
            .get(at)
            .is_none_or(|b| !b.is_ascii_alphanumeric())
    }
}

fn windows_name(version: &str) -> &'static str {
    match version {
        "NT" => "NT",
        "XP" | "NT 5.1" => "XP",
        "NT 5.0" => "2000",
        "NT 5.2" => "2003",
        "NT 6.0" => "Vista",
        "NT 6.1" => "7",
        "NT 6.2" => "8",
        "NT 6.3" => "8.1",
        "NT 10.0" => "10",
        _ => "",
    }
}

/// The first two numbers of a version, nought where there is none.
fn first_two(version: &str) -> (u64, u64) {
    let mut numbers = version.split('.').map(|part| {
        part.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u64>()
            .unwrap_or(0)
    });
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

fn macos_name(version: &str) -> &'static str {
    match first_two(version) {
        (10, 5) => "Leopard",
        (10, 6) => "Snow Leopard",
        (10, 7) => "Lion",
        (10, 8) => "Mountain Lion",
        (10, 9) => "Mavericks",
        (10, 10) => "Yosemite",
        (10, 11) => "El Capitan",
        (10, 12) => "Sierra",
        (10, 13) => "High Sierra",
        (10, 14) => "Mojave",
        (10, 15) => "Catalina",
        (11, _) => "Big Sur",
        (12, _) => "Monterey",
        (13, _) => "Ventura",
        (14, _) => "Sonoma",
        (15, _) => "Sequoia",
        _ => "",
    }
}

fn android_name(version: &str) -> &'static str {
    match first_two(version) {
        (1, 5) => "Cupcake",
        (1, minor) if minor >= 6 => "Donut",
        (2, minor) if minor < 2 => "Eclair",
        (2, 2) => "Froyo",
        (2, _) => "Gingerbread",
        (3, _) => "Honeycomb",
        (4, 0) => "Ice Cream Sandwich",
        (4, minor) if minor < 4 => "Jelly Bean",
        (4, _) => "KitKat",
        (5, _) => "Lollipop",
        (6, _) => "Marshmallow",
        (7, _) => "Nougat",
        (8, _) => "Oreo",
        (9, _) => "Pie",
        _ => "",
    }
}

impl Device {
    /// `RiskEngine.deviceOf(userAgent)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn of(user_agent: &str) -> Device {
        if user_agent.is_empty() {
            return Device::default();
        }
        let agent = Agent::new(user_agent);
        let (name, version) = agent.browser();
        let (os, os_version, os_named) = agent.system();
        let device = agent.device(&name, &os, &os_version);
        let major = version.split('.').next().unwrap_or("");
        let detail = if os_named.is_empty() {
            &os_version
        } else {
            &os_named
        };
        let joined = |name: &str, detail: &str| {
            if name.is_empty() || detail.is_empty() {
                name.to_string()
            } else {
                format!("{name} {detail}")
            }
        };
        Device {
            browser: joined(&name, major),
            os: joined(&os, detail),
            device: device.to_string(),
            bot: agent.is_automated(),
            present: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::table::COMMON;
    use super::*;

    #[test]
    fn every_pattern_of_the_table_compiles() {
        for rule in BROWSERS {
            assert!(pattern(rule.test, true).is_some(), "{}", rule.test);
            for v in rule.version {
                assert!(pattern(v, true).is_some(), "{v}");
            }
        }
        for (name, test, any_case, version) in SYSTEMS {
            assert!(pattern(test, *any_case).is_some(), "{name}");
            assert!(pattern(version, true).is_some(), "{name}");
        }
        assert_eq!(BLACKBERRIES.len(), BLACKBERRY.len());
        assert!(pattern(COMMON, true).is_some());
        let r = &*RULES;
        for one in [
            &r.automated,
            &r.named,
            &r.named_before_detail,
            &r.bot_device,
            &r.nexus_tablet,
            &r.ipad_firefox,
            &r.nexus_mobile,
            &r.mobile,
            &r.television,
        ] {
            assert!(one.is_some());
        }
    }
}
