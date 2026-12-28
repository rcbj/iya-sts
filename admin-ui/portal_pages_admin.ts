// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: admin-ui/portal_pages_admin.ts
// ---------------------------------------------------------------------------
// Server configuration > Portal pages (#2452): one show switch per column
// page of the user portal, drawn as that portal's sidebar. Each page is a
// frame, so a later setting for that page (`portalPages.<key>.*`) has a
// home under the same heading a person sees. Off hides that page even
// when the person holds a credential that would keep it. On does not
// bring back a page a protocol switch has turned off, and hiding the page
// does not turn the protocol off. The form is one set-many post to
// POST /admin/config.
//
// `tree` is `portal/web_portal_kit.ts`'s `NAV`, the one page list, with
// each page's `offers.pages` key from `web_portal_shell.ts`. The renderer
// does not require that kit: its stylesheet would land in the admin
// bundle. This require is the server reading `NAV`, which the kit's
// header allows.
//
// Rule 7: `GET /admin-api/portal-pages` answers `view()`.
// ---------------------------------------------------------------------------

import admin = require('./admin');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import PortalKit = require('../portal/web_portal_kit');
import PortalAgentTabs = require('../portal/web_agent_tabs');
import PortalShell = require('../portal/web_portal_shell');

type Json = any;

const log = helpers.log;

/** The console path of Server configuration > Portal pages. */
const PAGE = '/admin/portal-pages';

interface PortalPagesAdminDeps {
  admin: typeof admin;
}

class PortalPagesAdmin {
  constructor(private readonly deps: PortalPagesAdminDeps) {}

  /**
   * The module's production collaborators.
   *
   * @returns the dependencies
   */
  static defaultDeps(): PortalPagesAdminDeps {
    log.debug("Entering PortalPagesAdmin.defaultDeps().");
    log.debug("Leaving PortalPagesAdmin.defaultDeps().");
    return { admin: admin };
  }

  /**
   * The user portal's sidebar, in the column's order, for the page to
   * draw, with the tabs of Agents after it. `NAV` is not changed.
   *
   * @returns the sections, each `{ key, title, what, pages }`
   */
  static tree(): Json[] {
    log.debug("Entering PortalPagesAdmin.tree().");
    const out = PortalKit.NAV.map(function (section: Json): Json {
      return {
        key: section.key,
        title: section.title,
        what: section.what,
        // The tabs of Agents have a switch each, as pages do (#3272).
        pages: (section.items || []).reduce(function (all: Json[],
                                                      item: Json): Json[] {
          return all.concat(item, item.path === PortalAgentTabs.HOME
            ? PortalAgentTabs.TABS : []);
        }, []).map(function (item: Json): Json {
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
    log.debug("Leaving PortalPagesAdmin.tree().");
    return out;
  }

  /**
   * What the page and `GET /admin-api/portal-pages` answer.
   *
   * @returns the view
   */
  view(): Json {
    log.debug("Entering PortalPagesAdmin.view().");
    const out = {
      settings: this.deps.admin.configSettingsJson(PAGE),
      tree: PortalPagesAdmin.tree()
    };
    log.debug("Leaving PortalPagesAdmin.view().");
    return out;
  }

  /**
   * Registers nothing of its own: the page is drawn from the management API.
   *
   * @returns nothing
   */
  registerRoutes(): void {
    log.debug("Entering PortalPagesAdmin.registerRoutes().");
    log.debug("Leaving PortalPagesAdmin.registerRoutes().");
  }
}

const slot = new InstanceSlot<PortalPagesAdmin>(
  'admin-ui/portal_pages_admin',
  () => new PortalPagesAdmin(PortalPagesAdmin.defaultDeps()),
  null,
  helpers.log);
slot.buildNowUnlessDeferred();

/**
 * Server configuration > Portal pages, `/admin/portal-pages`.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  PortalPagesAdmin: PortalPagesAdmin,
  installInstance: (instance: PortalPagesAdmin): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  PAGE: PAGE,
  view: slot.forward('view')
};
