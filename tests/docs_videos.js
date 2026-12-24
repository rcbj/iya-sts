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
// The pages of the two live versions (docs/v1.3.x/, the latest, and
// docs/v1.2.x/, the 1.2.x line, which is kept the same on its branch) play
// a video through `_includes/video.html` and link to it through
// `_includes/video-link.html`, both keyed by the video's file name in
// `_data/videos.yml`, which `tests/tools/video-ids.js` writes from the
// uploader's manifest. Held here, in each folder:
//
//   * no page carries a <video> tag, a YouTube <iframe> or a link into
//     `videos/` of its own, so every player changes in one place — except
//     the pages OWN_PLAYER names;
//   * every include names a video that has a YouTube id, or is one of the
//     six YubiKey videos (MP4_ONLY) and its MP4 is in the folder's videos/,
//     and the player states a length in the pages' form. Anything else
//     without an id fails, naming the include;
//   * every MP4 in a folder's videos/ is played by a page of that folder,
//     and once MP4S_REMOVED is true, none has a YouTube id;
//   * every entry of the data file is a video a page uses, with an id in
//     YouTube's form, and the file is exactly what the tool writes;
//   * the tool's refusals, and the include's player: privacy-enhanced,
//     lazy, a title, a narrow `allow`, the referrer policy, and the MP4
//     fallback the YubiKey videos play from.
//
// A frozen version's pages are not checked (docs/CLAUDE.md, *The versioned
// site*), but it may not grow a videos/ folder.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const YAML = require('yaml');
const tool = require('./tools/video-ids.js');

const log = require('bunyan').createLogger({ name: 'docs_videos',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
// The live versions, each checked on its own: a page plays the MP4 in its
// own folder's videos/, and the 1.2.x line is published from the same
// pages on its branch.
const FOLDERS = ['v1.3.x', 'v1.2.x'];
const DATA = path.join(ROOT, 'docs', '_data', 'videos.yml');
const INCLUDES = path.join(ROOT, 'docs', '_includes');

// The six YubiKey videos are NOT on YouTube (rcbj's decision): they keep
// their MP4s and the includes draw them from it. No other video may be
// without an id.
const MP4_ONLY = [
  '01-register-pqc-yubikey.mp4',
  '02-algorithm-ordering.mp4',
  '03-passkey-reporting.mp4',
  '04-dual-registration.mp4',
  '05-post-login-upgrade.mp4',
  '06-enforcement.mp4'
];

// A page that still carries a player of its own, and the one MP4 it may
// play. introduction-video.md (#3196) came after the switch and its video
// is not uploaded; it is left as it was written until it is.
/** @type {Record<string, string>} */
const OWN_PLAYER = {
  'introduction-video.md': 'introducing-iya-sts.mp4'
};

// False while the MP4s of the uploaded videos are still in the
// repository. True once they are removed: then an MP4 with a YouTube id
// under a videos/ folder fails.
const MP4S_REMOVED = false;

const INCLUDE = /\{%-?\s*include\s+(video(?:-link)?\.html)\s+([^%]*?)\s*-?%\}/g;
const ARGUMENT = /(\w+)="([^"]*)"/g;
const LENGTH = /^\d+ min \d\d? s$/;

/** Every markdown page of one version, outside the generated trees. */
function pages(docs) {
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
  walk(docs);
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

function checkPages(t, data, folder, used) {
  log.debug("Entering checkPages().");
  const docs = path.join(ROOT, 'docs', folder);
  const videos = path.join(docs, 'videos');
  /** @type {Record<string, boolean>} */
  const played = {};
  let players = 0;
  pages(docs).forEach(function (file) {
    const rel = path.relative(ROOT, file);
    const text = fs.readFileSync(file, 'utf8');
    const own = OWN_PLAYER[path.relative(docs, file)];
    if (own) {
      const named = (text.match(/videos\/[a-z0-9-]+\.mp4/g) || [])
        .filter(function (ref, at, all) {
          return all.indexOf(ref) === at;
        });
      t.check(named.length === 1 && named[0] === 'videos/' + own &&
              fs.existsSync(path.join(videos, own)),
              rel + ' plays only videos/' + own + ', which is there');
      played[own] = true;
      return;
    }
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
      const hasMp4 = MP4_ONLY.indexOf(name) >= 0 &&
        fs.existsSync(path.join(videos, name));
      t.check(hasId || hasMp4, one.where + ': ' + one.include + ' names ' +
              JSON.stringify(name) + ', which has a YouTube id in ' +
              'docs/_data/videos.yml' + (MP4_ONLY.indexOf(name) >= 0 ?
                ' or its MP4 in docs/' + folder + '/videos/' : ''));
      used[name] = true;
      played[name] = true;
      if (one.include === 'video.html') {
        players += 1;
        t.check(LENGTH.test(one.length || ''), one.where + ': the player ' +
                'for ' + name + ' states its length ("N min M s")');
      }
    });
  });
  t.check(players > 0, 'the pages of docs/' + folder + '/ play at least ' +
          'one video');
  checkMp4s(t, data, folder, played);
  log.debug("Leaving checkPages().");
}

/** What is left in one version's videos/ folder. */
function checkMp4s(t, data, folder, played) {
  log.debug("Entering checkMp4s().");
  const videos = path.join(ROOT, 'docs', folder, 'videos');
  const there = fs.existsSync(videos) ? fs.readdirSync(videos) : [];
  there.forEach(function (name) {
    const where = 'docs/' + folder + '/videos/' + name;
    t.check(!!played[name], where + ' is played by a page of docs/' +
            folder + '/');
    if (MP4S_REMOVED) {
      t.check(!(data[name] && data[name].id), where + ' is not in the ' +
              'repository: it is on YouTube');
    }
  });
  log.debug("Leaving checkMp4s().");
}

/** A frozen version keeps the videos/ folder it was frozen without. */
function checkFrozen(t) {
  log.debug("Entering checkFrozen().");
  fs.readdirSync(path.join(ROOT, 'docs')).forEach(function (folder) {
    if (/^v\d/.test(folder) && FOLDERS.indexOf(folder) < 0) {
      t.check(!fs.existsSync(path.join(ROOT, 'docs', folder, 'videos')),
              'docs/' + folder + '/ has no videos/ folder');
    }
  });
  log.debug("Leaving checkFrozen().");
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
  t.check(body.indexOf('<video controls preload="metadata" width="100%" ' +
                       'src="videos/{{ include.file }}"></video>') >= 0,
          'a video with no id (a YubiKey one) is drawn from its MP4');
  const link = fs.readFileSync(path.join(INCLUDES, 'video-link.html'),
                               'utf8');
  t.check(link.indexOf('(https://www.youtube.com/watch?v={{') >= 0,
          'the link goes to the video on YouTube');
  t.check(link.indexOf('(videos/{{ include.file }})') >= 0,
          'a video with no id (a YubiKey one) is linked to its MP4');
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
  /** @type {Record<string, boolean>} */
  const used = {};
  FOLDERS.forEach(function (folder) {
    checkPages(t, data, folder, used);
  });
  checkFrozen(t);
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
