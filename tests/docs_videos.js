// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/docs_videos.js
//
// ---------------------------------------------------------------------------
// EVERY DOCUMENTATION VIDEO IS DRAWN BY ONE INCLUDE, AND IT NAMES A VIDEO
// THAT CAN BE PLAYED (rcbj, 2026-12-21: the videos are on YouTube, @iyasec).
//
// The latest version's pages (docs/v1.2.x/) play a video through
// `_includes/video.html` and link to it through `_includes/video-link.html`,
// both keyed by the video's file name in `_data/videos.yml`, which
// `tests/tools/video-ids.js` writes from the uploader's manifest. Held here:
//
//   * no page carries a <video> tag, a YouTube <iframe> or a link into
//     `videos/` of its own, so every player changes in one place;
//   * every include names a video that has a YouTube id or, while
//     MP4_FALLBACK is true, an MP4 under docs/v1.2.x/videos/, and states a
//     length in the pages' form;
//   * every entry of the data file is a video a page uses, with an id in
//     YouTube's form, and the file is exactly what the tool writes;
//   * the tool's refusals, and the include's player: privacy-enhanced,
//     lazy, a title, a narrow `allow`, the referrer policy.
//
// A frozen version's pages are not checked (docs/CLAUDE.md, *The versioned
// site*).
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const YAML = require('yaml');
const tool = require('./tools/video-ids.js');

const log = require('bunyan').createLogger({ name: 'docs_videos',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const DOCS = path.join(ROOT, 'docs', 'v1.2.x');
const VIDEOS = path.join(DOCS, 'videos');
const DATA = path.join(ROOT, 'docs', '_data', 'videos.yml');
const INCLUDES = path.join(ROOT, 'docs', '_includes');

// True while the MP4s are still in the repository, and a video with no
// YouTube id yet is drawn from its MP4. False once they are removed: then
// every include must name a video with an id.
const MP4_FALLBACK = true;

const INCLUDE = /\{%-?\s*include\s+(video(?:-link)?\.html)\s+([^%]*?)\s*-?%\}/g;
const ARGUMENT = /(\w+)="([^"]*)"/g;
const LENGTH = /^\d+ min \d\d? s$/;

/** Every markdown page of the latest version, outside the generated trees. */
function pages() {
  log.debug("Entering pages().");
  /** @type {string[]} */
  const found = [];
  const walk = function (dir) {
    log.debug("Entering walk().");
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (['api', 'openapi', 'videos'].indexOf(entry.name) < 0) {
          walk(full);
        }
      } else if (entry.name.endsWith('.md')) {
        found.push(full);
      }
    });
    log.debug("Leaving walk().");
  };
  walk(DOCS);
  log.debug("Leaving pages().");
  return found.sort();
}

/** The includes on one page, as `{ include, file, length, where }`. */
function includesOf(file) {
  log.debug("Entering includesOf().");
  const text = fs.readFileSync(file, 'utf8');
  const found = [];
  let m;
  INCLUDE.lastIndex = 0;
  while ((m = INCLUDE.exec(text)) !== null) {
    /** @type {Record<string, string>} */
    const args = {};
    let a;
    ARGUMENT.lastIndex = 0;
    while ((a = ARGUMENT.exec(m[2])) !== null) {
      args[a[1]] = a[2];
    }
    found.push({ include: m[1], file: args.file, length: args.length,
                 where: path.relative(ROOT, file) });
  }
  log.debug("Leaving includesOf().");
  return found;
}

function checkPages(t, data) {
  log.debug("Entering checkPages().");
  const used = {};
  let players = 0;
  pages().forEach(function (file) {
    const rel = path.relative(ROOT, file);
    const text = fs.readFileSync(file, 'utf8');
    t.check(!/<video[\s>]/i.test(text),
            rel + ' carries no <video> tag of its own (use video.html)');
    // An <iframe> in prose (front-channel logout's) is an example; a
    // YouTube one is a player.
    t.check(!/<iframe[^>]*youtube/i.test(text),
            rel + ' carries no YouTube <iframe> of its own (use video.html)');
    t.check(!/\]\(videos\/|src="videos\//.test(text),
            rel + ' links into videos/ only through the includes');
    includesOf(file).forEach(function (one) {
      const name = one.file || '';
      const hasId = !!(data[name] && data[name].id);
      const hasMp4 = MP4_FALLBACK && /^[a-z0-9-]+\.mp4$/.test(name) &&
        fs.existsSync(path.join(VIDEOS, name));
      t.check(hasId || hasMp4, one.where + ': ' + one.include + ' names ' +
              JSON.stringify(name) + ', which has ' +
              (MP4_FALLBACK ? 'a YouTube id or an MP4' : 'a YouTube id'));
      used[name] = true;
      if (one.include === 'video.html') {
        players += 1;
        t.check(LENGTH.test(one.length || ''), one.where + ': the player ' +
                'for ' + name + ' states its length ("N min M s")');
      }
    });
  });
  t.check(players > 0, 'the pages play at least one video');
  log.debug("Leaving checkPages().");
  return used;
}

function checkData(t, data, used) {
  log.debug("Entering checkData().");
  const text = fs.readFileSync(DATA, 'utf8');
  t.check(text.indexOf('SPDX-License-Identifier: BUSL-1.1') >= 0,
          'the data file carries its SPDX lines');
  Object.keys(data).forEach(function (name) {
    const row = data[name] || {};
    t.check(tool.ID_PATTERN.test(String(row.id || '')),
            name + ' has an id in YouTube\'s form');
    t.check(typeof row.title === 'string' && row.title.length > 0,
            name + ' has a title, the player\'s title for a screen reader');
    t.check(!!used[name], name + ' is a video a page plays or links to');
  });
  const rows = Object.keys(data).map(function (name) {
    return { file: name, id: data[name].id, title: data[name].title };
  }).sort(function (a, b) {
    return a.file < b.file ? -1 : (a.file > b.file ? 1 : 0);
  });
  let same = false;
  try {
    same = tool.render(text, rows) === text;
  } catch (e) {
    log.debug("Caught in checkData(): " + ((e && e.message) || e));
  }
  t.check(same, 'docs/_data/videos.yml is what tests/tools/video-ids.js ' +
          'writes (run it rather than editing the entries)');
  if (MP4_FALLBACK && fs.existsSync(VIDEOS)) {
    fs.readdirSync(VIDEOS).filter(function (name) {
      return name.endsWith('.mp4');
    }).forEach(function (name) {
      t.check(!!used[name], 'videos/' + name + ' is played by a page');
    });
  }
  log.debug("Leaving checkData().");
}

function checkTool(t) {
  log.debug("Entering checkTool().");
  const refused = function (manifest) {
    log.debug("Entering refused().");
    try {
      tool.entries(manifest);
    } catch (e) {
      log.debug("Caught in refused(): " + ((e && e.message) || e));
      log.debug("Leaving refused().");
      return true;
    }
    log.debug("Leaving refused().");
    return false;
  };
  const good = { a: { file: 'b.mp4', id: 'abcdefghijk', title: 'B' },
                 b: { file: 'videos/a.mp4', id: 'ABC_EFG-IJK', title: 'A' } };
  const rows = tool.entries(good);
  t.check(rows.length === 2 && rows[0].file === 'a.mp4' &&
          rows[1].file === 'b.mp4', 'the rows are sorted by file name, ' +
          'with any folder dropped');
  t.check(refused({ a: { file: 'a.mp4', id: 'short', title: '' } }),
          'an id not in YouTube\'s form is refused');
  t.check(refused({ a: { file: 'a.mp4', id: 'abcdefghij"', title: '' } }),
          'an id with a quote is refused');
  t.check(refused({ a: { file: 'A b.mp4', id: 'abcdefghijk', title: '' } }),
          'a file name that is not a plain name.mp4 is refused');
  t.check(refused({ a: { file: 'a.mp4', id: 'abcdefghijk', title: '' },
                    b: { file: 'a.mp4', id: 'abcdefghijl', title: '' } }),
          'one file with two ids is refused');
  t.check(refused([]), 'a manifest that is not an object is refused');
  const header = '# kept\n' + tool.MARKER + '\nold: x\n';
  const out = tool.render(header, rows);
  t.check(out.indexOf('# kept\n' + tool.MARKER + '\na.mp4:\n') === 0 &&
          out.indexOf('old:') < 0,
          'the header is kept and everything below the marker replaced');
  let noMarker = false;
  try {
    tool.render('# no marker\n', rows);
  } catch (e) {
    log.debug("Caught in checkTool(): " + ((e && e.message) || e));
    noMarker = true;
  }
  t.check(noMarker, 'a data file without the marker is refused');
  const parsed = YAML.parse(tool.render(header, [{ file: 'a.mp4',
    id: 'abcdefghijk', title: 'Quote " and colon: | pipe' }]));
  t.check(parsed['a.mp4'].title === 'Quote " and colon: | pipe',
          'a title is written as a YAML string that reads back the same');
  log.debug("Leaving checkTool().");
}

function checkIncludes(t) {
  log.debug("Entering checkIncludes().");
  const player = fs.readFileSync(path.join(INCLUDES, 'video.html'), 'utf8');
  const body = player.split('{%- endcomment -%}')[1] || '';
  const frame = (/<iframe[^\n]*<\/iframe>/.exec(body) || [''])[0];
  t.check(frame.indexOf('src="https://www.youtube-nocookie.com/embed/') >= 0,
          'the player is YouTube\'s privacy-enhanced one');
  t.check(/ title="\{\{/.test(frame) && / loading="lazy"/.test(frame) &&
          / allowfullscreen/.test(frame) &&
          / referrerpolicy="strict-origin-when-cross-origin"/.test(frame),
          'the player has a title, loads lazily, allows full screen and ' +
          'sends the origin only');
  t.check(/ allow="encrypted-media; picture-in-picture; fullscreen"/
    .test(frame), 'the player is allowed what playback needs and no more');
  t.check(MP4_FALLBACK ? body.indexOf('<video ') >= 0 :
            body.indexOf('<video') < 0 && body.indexOf('.mp4') < 0,
          MP4_FALLBACK ? 'a video with no id is drawn from its MP4' :
            'the player has no MP4 fallback left');
  const link = fs.readFileSync(path.join(INCLUDES, 'video-link.html'),
                               'utf8');
  t.check(link.indexOf('(https://www.youtube.com/watch?v={{') >= 0,
          'the link goes to the video on YouTube');
  const scss = fs.readFileSync(path.join(ROOT, 'docs', 'assets',
                                         'main.scss'), 'utf8');
  t.check(scss.indexOf('.video-embed {') >= 0 &&
          scss.indexOf('aspect-ratio: 1280 / 1040;') >= 0,
          'the player keeps the recordings\' shape');
  log.debug("Leaving checkIncludes().");
}

function run(t) {
  log.debug("Entering run().");
  const data = YAML.parse(fs.readFileSync(DATA, 'utf8')) || {};
  const used = checkPages(t, data);
  checkData(t, data, used);
  checkTool(t);
  checkIncludes(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'docs_videos',
  describe: 'every documentation video is drawn by one include, from a ' +
            'YouTube id in docs/_data/videos.yml',
  run: run
};
