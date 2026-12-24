// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a User-Agent is recognised by. Data; [`super`] reads it.
//!
//! The browsers are those of `bowser` 2.14.1, in its order, because the
//! first that matches is the answer and a name is a feature a person's
//! history is counted under: a different one would make every known browser
//! a new one at the cutover. The automated clients are those of `isbot`
//! 5.2.2. **A newer version of either on the Node side is a change here.**
//! `bowser`'s Brave is not in the list: it is known by a client hint alone,
//! and neither service asks for one.
//!
//! `bowser` is Copyright 2015, Dustin Diaz, under the MIT License:
//!
//! > Permission is hereby granted, free of charge, to any person obtaining a
//! > copy of this software and associated documentation files (the
//! > "Software"), to deal in the Software without restriction, including
//! > without limitation the rights to use, copy, modify, merge, publish,
//! > distribute, sublicense, and/or sell copies of the Software, and to
//! > permit persons to whom the Software is furnished to do so, subject to
//! > the following conditions:
//! >
//! > The above copyright notice and this permission notice shall be included
//! > in all copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
//! > OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! > MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
//! > IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
//! > CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//! > TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//! > SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
//!
//! `isbot` is under the Unlicense, which asks for nothing.

/// A browser: its name, what says it is one, and where its version is
/// looked for, the first place that has one being the answer.
pub(super) struct Rule {
    pub name: &'static str,
    pub test: &'static str,
    pub version: &'static [&'static str],
}

/// `commonVersionIdentifier`.
pub(super) const COMMON: &str = r"version/(\d+(\.?_?\d+)+)";

/// The rule a pattern cannot say: `android`, and not `like android`.
pub(super) const ANDROID: &str = "android";

pub(super) const BROWSERS: &[Rule] = &[
    Rule {
        name: "GPTBot",
        test: r"gptbot",
        version: &[r"gptbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "ChatGPT-User",
        test: r"chatgpt-user",
        version: &[r"chatgpt-user/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "OAI-SearchBot",
        test: r"oai-searchbot",
        version: &[r"oai-searchbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "ClaudeBot",
        test: r"claudebot|claude-web|claude-user|claude-searchbot",
        version: &[
            concat!(
                r"(?:claudebot|claude-web|claude-user|",
                r"claude-searchbot)/(\d+(\.\d+)+)"
            ),
            COMMON,
        ],
    },
    Rule {
        name: "Omgilibot",
        test: r"omgilibot|webzio-extended",
        version: &[r"(?:omgilibot|webzio-extended)/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Diffbot",
        test: r"diffbot",
        version: &[r"diffbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "PerplexityBot",
        test: r"perplexitybot",
        version: &[r"perplexitybot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Perplexity-User",
        test: r"perplexity-user",
        version: &[r"perplexity-user/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "YouBot",
        test: r"youbot",
        version: &[r"youbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Meta-WebIndexer",
        test: r"meta-webindexer",
        version: &[r"meta-webindexer/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Meta-ExternalAds",
        test: r"meta-externalads",
        version: &[r"meta-externalads/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Meta-ExternalAgent",
        test: r"meta-externalagent",
        version: &[r"meta-externalagent/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Meta-ExternalFetcher",
        test: r"meta-externalfetcher",
        version: &[r"meta-externalfetcher/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "Googlebot",
        test: r"googlebot",
        version: &[r"googlebot/(\d+(\.\d+))", COMMON],
    },
    Rule {
        name: "Linespider",
        test: r"linespider",
        version: &[r"(?:linespider)(?:-[-\w]+)?[\s/](\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "AmazonBot",
        test: r"amazonbot",
        version: &[r"amazonbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "BingCrawler",
        test: r"bingbot",
        version: &[r"bingbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "BaiduSpider",
        test: r"baiduspider",
        version: &[r"baiduspider/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "DuckDuckBot",
        test: r"duckduckbot",
        version: &[r"duckduckbot/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "InternetArchiveCrawler",
        test: r"ia_archiver",
        version: &[r"ia_archiver/(\d+(\.\d+)+)", COMMON],
    },
    Rule {
        name: "FacebookExternalHit",
        test: r"facebookexternalhit|facebookcatalog",
        version: &[],
    },
    Rule {
        name: "SlackBot",
        test: r"slackbot|slack-imgProxy",
        version: &[
            r"(?:slackbot|slack-imgproxy)(?:-[-\w]+)?[\s/](\d+(\.\d+)+)",
            COMMON,
        ],
    },
    Rule {
        name: "YahooSlurp",
        test: r"yahoo!?[\s/]*slurp",
        version: &[],
    },
    Rule {
        name: "YandexBot",
        test: r"yandexbot|yandexmobilebot",
        version: &[],
    },
    Rule {
        name: "PingdomBot",
        test: r"pingdom",
        version: &[],
    },
    Rule {
        name: "Opera",
        test: r"opera",
        version: &[COMMON, r"(?:opera)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Opera",
        test: r"opr/|opios",
        version: &[r"(?:opr|opios)[\s/](\S+)", COMMON],
    },
    Rule {
        name: "Samsung Internet for Android",
        test: r"SamsungBrowser",
        version: &[COMMON, r"(?:SamsungBrowser)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "NAVER Whale Browser",
        test: r"Whale",
        version: &[COMMON, r"(?:whale)[\s/](\d+(?:\.\d+)+)"],
    },
    Rule {
        name: "Pale Moon",
        test: r"PaleMoon",
        version: &[COMMON, r"(?:PaleMoon)[\s/](\d+(?:\.\d+)+)"],
    },
    Rule {
        name: "MZ Browser",
        test: r"MZBrowser",
        version: &[r"(?:MZBrowser)[\s/](\d+(?:\.\d+)+)", COMMON],
    },
    Rule {
        name: "Focus",
        test: r"focus",
        version: &[r"(?:focus)[\s/](\d+(?:\.\d+)+)", COMMON],
    },
    Rule {
        name: "Swing",
        test: r"swing",
        version: &[r"(?:swing)[\s/](\d+(?:\.\d+)+)", COMMON],
    },
    Rule {
        name: "Opera Coast",
        test: r"coast",
        version: &[COMMON, r"(?:coast)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Opera Touch",
        test: r"opt/\d+(?:.?_?\d+)+",
        version: &[r"(?:opt)[\s/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "Yandex Browser",
        test: r"yabrowser",
        version: &[r"(?:yabrowser)[\s/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "UC Browser",
        test: r"ucbrowser",
        version: &[COMMON, r"(?:ucbrowser)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Maxthon",
        test: r"Maxthon|mxios",
        version: &[COMMON, r"(?:Maxthon|mxios)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Epiphany",
        test: r"epiphany",
        version: &[COMMON, r"(?:epiphany)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Puffin",
        test: r"puffin",
        version: &[COMMON, r"(?:puffin)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Sleipnir",
        test: r"sleipnir",
        version: &[COMMON, r"(?:sleipnir)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "K-Meleon",
        test: r"k-meleon",
        version: &[COMMON, r"(?:k-meleon)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "WeChat",
        test: r"micromessenger",
        version: &[r"(?:micromessenger)[\s/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "QQ Browser Lite",
        test: r"qqbrowserlite",
        version: &[r"(?:qqbrowserlite|qqbrowser)[/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "QQ Browser",
        test: r"qqbrowser",
        version: &[r"(?:qqbrowserlite|qqbrowser)[/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "Internet Explorer",
        test: r"msie|trident",
        version: &[r"(?:msie |rv:)(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Microsoft Edge",
        test: r"\sedg/",
        version: &[r"\sedg/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Microsoft Edge",
        test: r"edg([ea]|ios)",
        version: &[r"edg(?:[ea]|ios)/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Vivaldi",
        test: r"vivaldi",
        version: &[r"vivaldi/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "SeaMonkey",
        test: r"seamonkey",
        version: &[r"seamonkey/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Sailfish",
        test: r"sailfish",
        version: &[r"sailfish\s?browser/(\d+(\.\d+)?)"],
    },
    Rule {
        name: "Amazon Silk",
        test: r"silk",
        version: &[r"silk/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "PhantomJS",
        test: r"phantom",
        version: &[r"phantomjs/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "SlimerJS",
        test: r"slimerjs",
        version: &[r"slimerjs/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "BlackBerry",
        test: r"blackberry|\bbb\d+|rim\stablet",
        version: &[COMMON, r"blackberry[\d]+/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "WebOS Browser",
        test: r"(web|hpw)[o0]s",
        version: &[COMMON, r"w(?:eb)?[o0]sbrowser/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Bada",
        test: r"bada",
        version: &[r"dolfin/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Tizen",
        test: r"tizen",
        version: &[r"(?:tizen\s?)?browser/(\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "QupZilla",
        test: r"qupzilla",
        version: &[r"(?:qupzilla)[\s/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "LibreWolf",
        test: r"librewolf",
        version: &[r"(?:librewolf)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Firefox",
        test: r"firefox|iceweasel|fxios",
        version: &[r"(?:firefox|iceweasel|fxios)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Electron",
        test: r"electron",
        version: &[r"(?:electron)/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Sogou Browser",
        test: r"sogoumobilebrowser|metasr|se 2\.[x]",
        version: &[
            r"(?:sogoumobilebrowser)[\s/](\d+(\.?_?\d+)+)",
            r"(?:chrome|crios|crmo)/(\d+(\.?_?\d+)+)",
            r"se ([\d.]+)x",
        ],
    },
    Rule {
        name: "Miui",
        test: r"MiuiBrowser",
        version: &[r"(?:MiuiBrowser)[\s/](\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "DuckDuckGo",
        test: r"\sDdg/[\d.]+$",
        version: &[r"\sDdg/([\d.]+)$"],
    },
    Rule {
        name: "Chromium",
        test: r"chromium",
        version: &[r"(?:chromium)[\s/](\d+(\.?_?\d+)+)", COMMON],
    },
    Rule {
        name: "Chrome",
        test: r"chrome|crios|crmo",
        version: &[r"(?:chrome|crios|crmo)/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Google Search",
        test: r"GSA",
        version: &[r"(?:GSA)/(\d+(\.?_?\d+)+)"],
    },
    Rule {
        name: "Android Browser",
        test: ANDROID,
        version: &[COMMON],
    },
    Rule {
        name: "PlayStation 4",
        test: r"playstation 4",
        version: &[COMMON],
    },
    Rule {
        name: "Safari",
        test: r"safari|applewebkit",
        version: &[COMMON],
    },
];

/// `isbot`'s patterns, without the few that look around themselves.
pub(super) const AUTOMATED: &[&str] = &[
    r" daum[ /]",
    r" deusu/",
    r"24x7",
    r";\s\w+;$",
    r"@[a-z][\w-]+\.",
    r"\(\)",
    r"\.com\b",
    r"\b\w+/1\.0;",
    r"\bbw/",
    r"\bdlc\b",
    r"\bort/",
    r"\bperl\b",
    r"\btime/",
    r"\|",
    r"^[<\(;]",
    r"^[\w \.\-\(?:\):%]+(?:/v?\d+(?:\.\d+)?(?:\.\d{1,10})*?)?(?:,|$)",
    r"^[\w\-]+/[\w]+$",
    r"^[^ ]{50,}$",
    r"^\d+\b",
    r"^\w*search\b",
    r"^\w+/[\w\(\)]*$",
    r"^\w+/\d\.\d\s\([\w@]+\)$",
    r"^active",
    r"^ad muncher",
    r"^amaya",
    r"^apache/",
    r"^avsdevicesdk/",
    r"^azure",
    r"^biglotron",
    r"^blackbox exporter",
    r"^bot",
    r"^clamav[ /]",
    r"^claude-code/",
    r"^client/",
    r"^cobweb/",
    r"^custom",
    r"^ddg[_-]android",
    r"^discourse",
    r"^dispatch/\d",
    r"^downcast/",
    r"^duckduckgo",
    r"^email",
    r"^exodusmovement",
    r"^facebook",
    r"^getright/",
    r"^gozilla/",
    r"^hobbit",
    r"^hotzonu",
    r"^hwcdn/",
    r"^igetter/",
    r"^jeode/",
    r"^jetty/",
    r"^jigsaw",
    r"^microsoft bits",
    r"^movabletype",
    r"^mozilla/\d\.\d\s[\w\.-]+$",
    r"^mozilla/\d\.\d\s\((?:compatible;)?(?:\s?[\w.-]+/\d+\.\d+)?\)$",
    r"^navermailapp",
    r"^netsurf",
    r"^offline",
    r"^openai/",
    r"^owler",
    r"^php",
    r"^postman",
    r"^ps_daily/",
    r"^python",
    r"^rank",
    r"^read",
    r"^reed",
    r"^remove\.bg/",
    r"^rest",
    r"^rss",
    r"^snapchat",
    r"^sora ",
    r"^space bison",
    r"^stape/",
    r"^svn",
    r"^swcd ",
    r"^taringa",
    r"^thumbor/",
    r"^track",
    r"^w3c",
    r"^webbandit/",
    r"^webcopier",
    r"^wget",
    r"^whatsapp",
    r"^wordpress",
    r"^xenu link sleuth",
    r"^yahoo",
    r"^yandex",
    r"^zdm/\d",
    r"^zoom marketplace/",
    r"abuse",
    r"advisor",
    r"agent\b",
    r"analyzer",
    r"archive",
    r"ask jeeves/teoma",
    r"attracta",
    r"audit",
    r"bluecoat drtr",
    r"browsex",
    r"burpcollaborator",
    r"capture",
    r"catch",
    r"check\b",
    r"checker",
    r"chrome-lighthouse",
    r"chromeframe",
    r"classifier",
    r"cloudflare",
    r"collapsify\b",
    r"convertify",
    r"cookiehubverify/",
    r"crawl",
    r"cursor/",
    r"cypress/",
    r"dareboost",
    r"datanyze",
    r"dejaclick",
    r"detect",
    r"discovery",
    r"dmbrowser",
    r"download",
    r"exaleadcloudview",
    r"feed",
    r"firephp",
    r"foregenix",
    r"functionize",
    r"grab",
    r"hardenize\b",
    r"headless",
    r"hotjar",
    r"httrack",
    r"hubspot marketing grader",
    r"ibisbrowser",
    r"infrawatch",
    r"insight",
    r"inspect",
    r"iplabel",
    r"library",
    r"linkcheck",
    r"linktiger",
    r"mail\.ru/",
    r"manager",
    r"manus-user/",
    r"marketgoo/",
    r"measure",
    r"monitor\b",
    r"neustar wpm",
    r"node\b",
    r"nutch",
    r"offbyone",
    r"openvas",
    r"optimize",
    r"pageburst",
    r"pagespeed",
    r"parser",
    r"phantomjs",
    r"pingdom",
    r"playwright",
    r"powermarks",
    r"preview",
    r"productfinder",
    r"prospectingstudio",
    r"proxy",
    r"ptst[ /]\d",
    r"radar",
    r"readable/",
    r"retriever",
    r"rexx;",
    r"rigor",
    r"rss\b",
    r"scrape",
    r"securityheaders",
    r"selenium",
    r"server",
    r"silktide",
    r"sindup/",
    r"sogou",
    r"sparkler/",
    r"speedcurve",
    r"spider",
    r"splash",
    r"statuscake",
    r"supercleaner",
    r"synapse",
    r"synthetic",
    r"testlocally",
    r"tools",
    r"torrent",
    r"transcoder",
    r"url",
    r"validator",
    r"virtuoso",
    r"wappalyzer",
    r"watchtowr",
    r"webglance",
    r"webkit2png",
    r"whatcms/",
    r"xtate/",
];
