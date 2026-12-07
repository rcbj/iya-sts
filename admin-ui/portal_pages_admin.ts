// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: admin-ui/portal_pages_admin.ts
// ---------------------------------------------------------------------------
// Server configuration > Portal pages (#2452): one checkbox per column page
// of the user portal. Off hides that page even when the person holds a
// credential that would keep it. On does not bring back a page a protocol
// switch has turned off, and hiding the page does not turn the protocol
// off. The form is the settings form; it posts set-many to POST /admin/config.
//
// Rule 7: `GET /admin-api/portal-pages` answers `view()`.
// ---------------------------------------------------------------------------

import admin = require('./admin');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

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
   * What the page and `GET /admin-api/portal-pages` answer.
   *
   * @returns the view
   */
  view(): Json {
    log.debug("Entering PortalPagesAdmin.view().");
    const out = {
      settings: this.deps.admin.configSettingsJson(PAGE)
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
