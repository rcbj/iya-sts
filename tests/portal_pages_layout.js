// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/portal_pages_layout.js
//
// ---------------------------------------------------------------------------
// SERVER CONFIGURATION > PORTAL PAGES IS THE USER PORTAL'S COLUMN (#2452).
//
// The page used to be one table of show switches. It is now the sidebar a
// person sees: a section, then each page, and that page's settings in the
// frame. A later portalPages.<key>.* belongs in the same frame. The longest
// page key wins, so accessRequest does not take accessRequests. A setting
// no page names is still drawn, under Other. With no tree the flat settings
// block is drawn, and every control is still there. Reading the tree does
// not change the portal's own list.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const PortalKit = require('../portal/web_portal_kit');
const PortalAgentTabs = require('../portal/web_agent_tabs');
const PortalShell = require('../portal/web_portal_shell');
const PortalPages = require('../admin-ui/web_portal_pages');
const portalPagesAdmin = require('../admin-ui/portal_pages_admin');
const consolePage = require('./tools/console_page')
  .consolePage(require('path').join(__dirname, '..'));
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'portal_pages_layout',
  level: process.env.LOG_LEVEL || 'info' });

// The column, as the page's tree states it, taken from the portal's list.
function columnOf(nav) {
  log.debug("Entering columnOf().");
  const out = (nav || []).map(function (section) {
    return {
      key: section.key,
      title: section.title,
      what: section.what,
      pages: (section.items || []).reduce(function (all, item) {
        return all.concat(item, item.path === PortalAgentTabs.HOME
          ? PortalAgentTabs.TABS : []);
      }, []).map(function (item) {
        return {
          key: PortalShell.offerKeyOf(item.path),
          path: item.path,
          label: item.label,
          heading: item.heading,
          slug: PortalKit.navSlug(item.path)
        };
      })
    };
  });
  log.debug("Leaving columnOf().");
  return out;
}

// One bool setting, enough for the row to draw a named control.
function setting(key) {
  log.debug("Entering setting().");
  const row = {
    key: key, type: 'bool', text: 'true', editable: true,
    label: key, description: key
  };
  log.debug("Leaving setting().");
  return row;
}

// The translator the synthetic draws use: catalog keys come back as
// themselves, so a title is the English the tree sent.
function translator() {
  log.debug("Entering translator().");
  const t = {
    html: function (key) { return key; },
    text: function (key) { return key; },
    has: function () { return false; },
    date: function () { return 'date'; }
  };
  log.debug("Leaving translator().");
  return t;
}

// The page frame, from its marker through the section that closes it.
// The marker includes the closing quote, so accessRequest is not a prefix
// of accessRequests.
function frameOf(html, key) {
  log.debug("Entering frameOf().");
  const mark = 'data-portal-page="' + key + '"';
  const at = html.indexOf(mark);
  if (at < 0) {
    log.debug("Leaving frameOf(). missing");
    return '';
  }
  const end = html.indexOf('</section>', at);
  const frame = html.slice(at, end < 0 ? html.length : end);
  log.debug("Leaving frameOf().");
  return frame;
}

// One section, from its marker through the next section's marker.
function sectionSlice(html, key) {
  log.debug("Entering sectionSlice().");
  const mark = 'data-portal-section="' + key + '"';
  const at = String(html || '').indexOf(mark);
  if (at < 0) {
    log.debug("Leaving sectionSlice(). missing");
    return '';
  }
  const next = html.indexOf('data-portal-section="', at + mark.length);
  const slice = html.slice(at, next < 0 ? html.length : next);
  log.debug("Leaving sectionSlice().");
  return slice;
}

// How many times a form starts. The page owes one.
function formsOf(html) {
  log.debug("Entering formsOf().");
  const n = String(html || '').split('<form').length - 1;
  log.debug("Leaving formsOf(). " + n);
  return n;
}

// A view whose settings are the cases the assignment has to keep apart,
// on the column the portal actually has.
function synthetic(tree) {
  log.debug("Entering synthetic().");
  const view = {
    settings: {
      groups: [{
        group: 'Portal pages',
        settings: [
          setting('portalPages.overview'),
          setting('portalPages.overview.banner'),
          setting('portalPages.accessRequests'),
          setting('portalPages.accessRequests.note'),
          setting('portalPages.accessRequest'),
          setting('portalPages.notAPage')
        ]
      }],
      context: { configFile: 'env/local.js' },
      sharedWith: {}
    },
    tree: tree
  };
  log.debug("Leaving synthetic().");
  return view;
}

async function run(t) {
  log.debug("Entering run().");
  const before = JSON.stringify(PortalKit.NAV);
  const want = columnOf(PortalKit.NAV);

  t.log.info('=== 1. the tree is the sidebar, and the list is unchanged ===');
  const fromAdmin = portalPagesAdmin.PortalPagesAdmin.tree();
  t.equal(JSON.stringify(fromAdmin), JSON.stringify(want),
          '1. PortalPagesAdmin.tree() follows the portal column');
  t.equal(JSON.stringify(PortalKit.NAV), before,
          '1. and reading it does not change the portal list');

  const keys = [];
  want.forEach(function (section) {
    section.pages.forEach(function (page) {
      keys.push(page.key);
    });
  });
  t.equal(keys.length, 41,
          '1. the column has the forty-one pages, the tabs of Agents among them');
  t.equal(new Set(keys).size, keys.length,
          '1. and each page key is its own');

  const drawn = await consolePage.draw('/admin/portal-pages', {});
  t.equal(drawn.status, HttpStatus.OK,
          '1. GET /admin/portal-pages can be drawn');
  t.equal(JSON.stringify(drawn.json && drawn.json.tree),
          JSON.stringify(want),
          '1. and the answer\'s tree is that column');
  t.equal(JSON.stringify(PortalKit.NAV), before,
          '1. drawing the page does not change the portal list');

  t.log.info('=== 2. each page\'s show switch is inside its frame ===');
  const html = drawn.html || '';
  t.equal(formsOf(html), 1, '2. the page is one form');
  const sectionAt = [];
  let cursor = 0;
  const sectionOrder = want.every(function (section) {
    const mark = 'data-portal-section="' + section.key + '"';
    const at = html.indexOf(mark, cursor);
    sectionAt.push(section.key + '@' + at);
    if (at < 0) {
      return false;
    }
    cursor = at + mark.length;
    return true;
  });
  t.check(sectionOrder,
          '2. the sections are the column\'s, in its order',
          sectionAt.join(' '));
  t.check(html.indexOf('data-portal-section="other"') < 0,
          '2. nothing is left over when every setting names a page');

  const outside = [];
  const missing = [];
  want.forEach(function (section) {
    section.pages.forEach(function (page) {
      const frame = frameOf(html, page.key);
      const name = 'name="portalPages.' + page.key + '"';
      if (!frame) {
        missing.push(page.key);
        return;
      }
      if (frame.indexOf(name) < 0) {
        outside.push(page.key);
      }
      if (frame.indexOf('<h4>' + page.label + '</h4>') < 0) {
        outside.push(page.key + ' label');
      }
      if (frame.indexOf('<code>' + page.path + '</code>') < 0) {
        outside.push(page.key + ' path');
      }
    });
  });
  t.check(missing.length === 0,
          '2. every column page is a frame', missing.join(', '));
  t.check(outside.length === 0,
          '2. and its show switch, label and path are in that frame',
          outside.join(', '));

  const applications = frameOf(html, 'applications');
  const ownedApplications = frameOf(html, 'ownedApplications');
  t.check(applications.indexOf('<code>/portal/applications</code>') >= 0 &&
          applications.indexOf('/portal/owned/applications') < 0 &&
          ownedApplications.indexOf(
            '<code>/portal/owned/applications</code>') >= 0,
          '2. the two Applications pages are told apart by their paths',
          'applications ' + (applications.indexOf('/portal/applications')) +
          ', owned ' +
          ownedApplications.indexOf('/portal/owned/applications'));

  t.check(html.indexOf('<details class="fold"') >= 0 &&
          html.indexOf('class="fold" open') < 0,
          '2. every section starts collapsed');
  const sectionSwitches = ['owned', 'sharing', 'signIn'].filter(
    function (key) {
      const slice = sectionSlice(html, key);
      const name = 'name="portalPages.section.' + key + '"';
      const control = slice.indexOf(name);
      const page = slice.indexOf('data-portal-page=');
      return control < 0 || page < 0 || control > page;
    });
  t.check(sectionSwitches.length === 0,
          '2. Resources I own, Sharing and How I sign in each have a ' +
          'switch before their pages',
          sectionSwitches.join(', '));
  const overviewFrame = frameOf(html, 'overview');
  t.check(html.indexOf('name="portalPages.section.account"') < 0 &&
          overviewFrame.indexOf(
            'name="portalPages.overview.updateCore"') >= 0 &&
          overviewFrame.indexOf(
            'name="portalPages.overview.updateExtended"') >= 0,
          '2. Your account has no section switch, and Overview holds the ' +
          'two directory-attribute switches');

  t.log.info('=== 3. a later setting lands on its page; a stranger does ' +
             'not ===');
  const pages = [];
  want.forEach(function (section) {
    section.pages.forEach(function (page) {
      pages.push(page);
    });
  });
  t.equal(PortalPages.pageKeyFor('portalPages.overview.banner', pages),
          'overview',
          '3. portalPages.overview.banner belongs to overview');
  t.equal(PortalPages.pageKeyFor('portalPages.accessRequests.note', pages),
          'accessRequests',
          '3. portalPages.accessRequests.note belongs to accessRequests');
  t.equal(PortalPages.pageKeyFor('portalPages.accessRequest', pages),
          'accessRequest',
          '3. portalPages.accessRequest stays accessRequest');
  t.equal(PortalPages.pageKeyFor('portalPages.accessRequests', pages),
          'accessRequests',
          '3. portalPages.accessRequests stays accessRequests');
  t.equal(PortalPages.pageKeyFor('portalPages.notAPage', pages), '',
          '3. a key no page has belongs to none');
  t.equal(PortalPages.pageKeyFor('portalPages.section.owned', pages), '',
          '3. a section switch is not a page key');
  t.equal(PortalPages.pageKeyFor('something.else', pages), '',
          '3. a key outside the group belongs to none');

  const extra = PortalPages.render(synthetic(want),
    { t: translator() });
  t.equal(formsOf(extra), 1, '3. the column is still one form');
  const overview = frameOf(extra, 'overview');
  const requests = frameOf(extra, 'accessRequests');
  const request = frameOf(extra, 'accessRequest');
  const otherAt = extra.indexOf('data-portal-section="other"');
  const other = otherAt < 0 ? '' : extra.slice(otherAt);
  t.check(overview.indexOf('name="portalPages.overview"') >= 0 &&
          overview.indexOf('name="portalPages.overview.banner"') >= 0,
          '3. overview holds its show switch and a later setting',
          overview.indexOf('portalPages.overview.banner'));
  t.check(requests.indexOf('name="portalPages.accessRequests"') >= 0 &&
          requests.indexOf('name="portalPages.accessRequests.note"') >= 0 &&
          requests.indexOf('name="portalPages.accessRequest"') < 0,
          '3. accessRequests does not take accessRequest');
  t.check(request.indexOf('name="portalPages.accessRequest"') >= 0 &&
          request.indexOf('name="portalPages.accessRequests"') < 0,
          '3. accessRequest does not take accessRequests');
  t.check(other.indexOf('name="portalPages.notAPage"') >= 0 &&
          frameOf(extra, 'overview').indexOf('notAPage') < 0,
          '3. a setting no page names is drawn under Other');

  t.log.info('=== 4. no tree still draws every control ===');
  const flat = PortalPages.render({
    settings: synthetic(want).settings
  }, { t: translator() });
  t.check(flat.indexOf('data-portal-page=') < 0 &&
          flat.indexOf('data-portal-section=') < 0,
          '4. an answer with no tree is the flat settings block');
  const flatMissing = [
    'portalPages.overview', 'portalPages.overview.banner',
    'portalPages.accessRequests', 'portalPages.accessRequests.note',
    'portalPages.accessRequest', 'portalPages.notAPage'
  ].filter(function (key) {
    return flat.indexOf('name="' + key + '"') < 0;
  });
  t.check(flatMissing.length === 0,
          '4. and it still draws every control', flatMissing.join(', '));
  t.equal(formsOf(flat), 1, '4. and still one form');

  const emptied = PortalPages.render(synthetic([]), { t: translator() });
  const emptiedMissing = [
    'portalPages.overview', 'portalPages.notAPage'
  ].filter(function (key) {
    return emptied.indexOf('name="' + key + '"') < 0;
  });
  t.check(emptied.indexOf('data-portal-page=') < 0 &&
          emptied.indexOf('data-portal-section="other"') >= 0 &&
          emptiedMissing.length === 0,
          '4. an empty column draws the settings under Other',
          emptiedMissing.join(', '));
  t.equal(JSON.stringify(PortalKit.NAV), before,
          '4. the portal list is the one the test started with');

  log.debug("Leaving run().");
}

module.exports = {
  name: 'portal_pages_layout',
  describe: 'Portal pages is drawn as the user portal\'s column (#2452).',
  run: run
};
