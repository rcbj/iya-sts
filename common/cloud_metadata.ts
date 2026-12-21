// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cloud_metadata.ts
//
// ---------------------------------------------------------------------------
// THE CLOUD METADATA NAMES AND ADDRESSES, ONCE (#2480, 2026-12-07).
//
// A cloud provider answers a request from inside an instance, a task or a pod
// at a fixed address with that workload's credentials. An outbound request
// whose URL a caller supplied (a `jwks_uri`, a `request_uri`, a back-channel
// logout URI, a CRL address in a certificate) must never reach one, or the
// caller reads the deployment's cloud credentials through this service.
//
// Until #2480 the list was one address and four names, written twice
// (`federation/federation_http.ts`'s `metadataHost()` and
// `common/audit_export.ts`'s `isMetadata()`). That was enough while product
// refused every link-local and private address; since #2449 product dials
// them when `security.outboundAllowedHosts` admits it, and this list is then
// the only thing between a caller's URL and the credentials endpoints below.
// Both callers read this module now, so the list cannot drift between them.
//
// **EVERY ENTRY CARRIES ITS SOURCE**, and an address is here only when its
// provider documents it as a metadata or credentials endpoint:
//
//   169.254.169.254   Amazon EC2 IMDS, Google Compute Engine, Azure IMDS,
//                     Oracle Cloud Infrastructure, OpenStack, DigitalOcean
//                     and others: the common instance metadata address.
//   169.254.170.2     Amazon ECS task metadata (v2-v4) and the task-role
//                     credentials endpoint
//                     (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI) —
//                     docs.aws.amazon.com/AmazonECS/latest/developerguide/
//                     task-iam-roles.html. `deploy/aws` runs on ECS.
//   169.254.170.23    Amazon EKS Pod Identity agent, IPv4 —
//   fd00:ec2::23      and IPv6 — docs.aws.amazon.com/eks/latest/userguide/
//                     pod-id-agent-setup.html
//   fd00:ec2::254     Amazon EC2 IMDS over IPv6 (Nitro) —
//                     docs.aws.amazon.com/AWSEC2/latest/UserGuide/
//                     instancedata-data-retrieval.html
//   fd20:ce::254      Google Compute Engine metadata, IPv6-only instances —
//                     cloud.google.com/compute/docs/metadata/
//                     querying-metadata
//   100.100.100.200   Alibaba Cloud ECS instance metadata —
//                     alibabacloud.com/help/en/ecs/
//                     overview-of-ecs-instance-metadata
//   192.0.0.192       Oracle Cloud Infrastructure Compute Classic metadata —
//                     docs.oracle.com/en/cloud/iaas/compute-iaas-cloud/
//                     stcsg/retrieving-instance-metadata.html
//   168.63.129.16     Azure WireServer, which serves an instance's goal
//                     state and extension settings to the guest agent —
//                     learn.microsoft.com/azure/virtual-network/
//                     what-is-ip-address-168-63-129-16
//
// and the names `metadata.google.internal` (GCE), `metadata.azure.com`
// (Azure), `instance-data` and `instance-data.ec2.internal` (EC2) and
// `metadata.tencentyun.com` (Tencent Cloud CVM —
// tencentcloud.com/document/product/213/4934), each with any name below it.
//
// **DELIBERATELY NOT HERE**, because they are not metadata: 169.254.169.253
// and fd00:ec2::253 (the Amazon VPC DNS resolver) and 169.254.169.123 and
// fd00:ec2::123 (Amazon Time Sync). Tencent's address behind its name is not
// published by Tencent as a fixed address, so only the name is listed; the
// address it resolves to is caught by the private-address rules, and by the
// name here.
//
// **EVERY SPELLING IS ONE ADDRESS.** A host arrives bracketed, with a zone id
// (`fd00:ec2::254%eth0`), with a trailing dot, in upper case, as an IPv6
// address with the IPv4 inside it — mapped (`::ffff:a9fe:a9fe`, and written
// out in full), compatible (`::169.254.169.254`), SIIT-translated
// (`::ffff:0:a9fe:a9fe`), NAT64 (`64:ff9b::a9fe:a9fe`, RFC 6052) or 6to4
// (`2002:a9fe:a9fe::`, RFC 3056) — or as one of the IPv4 shorthands
// (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`) that the WHATWG URL
// parser and the C library's resolver both accept. Each is reduced to the
// canonical address before it is compared. A NAT64 or 6to4 address may not
// route to the metadata service on a given network; it is refused anyway,
// because whether it does is the network's business and the cost of refusing
// it is nothing.
//
// **THIS IS ONE HALF.** The other is that the caller checks the address a
// name RESOLVES to and pins the connection to it (`vetHost()`), so a name an
// attacker controls cannot answer 169.254.170.2 at connect time after
// answering something else when it was checked.
//
// A LEAF (rule 3): it requires `net` and `bunyan` and nothing of this
// service, so both callers may require it from anywhere. A STATIC UTILITY
// CLASS (#50's rule for small helpers); it holds no state.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import net = require('net');

const log = bunyan.createLogger({ name: 'sts-cloud-metadata' });

// The names, each matched exactly or as the parent of a longer name.
const NAMES: readonly string[] = Object.freeze([
  'metadata.google.internal', 'metadata.azure.com', 'instance-data',
  'instance-data.ec2.internal', 'metadata.tencentyun.com']);

// The IPv4 addresses, dotted, as `CloudMetadata.ipv4Of()` writes them.
const IPV4: readonly string[] = Object.freeze([
  '169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200',
  '192.0.0.192', '168.63.129.16']);

// The IPv6 addresses, as `CloudMetadata.hextets()` keys them (eight groups,
// four hex digits each), so a compressed, expanded or upper-case spelling
// compares equal.
const IPV6: readonly string[] = Object.freeze([
  'fd00:0ec2:0000:0000:0000:0000:0000:0254',
  'fd00:0ec2:0000:0000:0000:0000:0000:0023',
  'fd20:00ce:0000:0000:0000:0000:0000:0254']);

/**
 * The cloud metadata names and addresses, and the one test of a host against
 * them. A static utility class; it holds no state.
 */
class CloudMetadata {
  static readonly NAMES = NAMES;
  static readonly IPV4 = IPV4;
  static readonly IPV6 = IPV6;

  /**
   * A host with surrounding space, brackets, a zone id and a trailing dot
   * removed, in lower case.
   *
   * @param host - the host name or address
   * @returns the bare host
   */
  static bare(host: unknown): string {
    log.debug("Entering CloudMetadata.bare().");
    const bare = String(host == null ? '' : host).trim()
      .replace(/^\[|\]$/g, '').replace(/%.*$/, '').replace(/\.$/, '')
      .toLowerCase();
    log.debug("Leaving CloudMetadata.bare().");
    return bare;
  }

  /**
   * An IPv6 address as eight 16-bit numbers, or null when it is not one.
   * A trailing dotted IPv4 part is accepted, as RFC 4291 writes it.
   *
   * @param text - the bare address
   * @returns the eight groups, or null
   */
  static hextets(text: string): number[] | null {
    log.debug("Entering CloudMetadata.hextets().");
    if (!net.isIPv6(text)) {
      log.debug("Leaving CloudMetadata.hextets(). Not IPv6.");
      return null;
    }
    let body = text;
    const tail: number[] = [];
    const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(body);
    if (dotted) {
      const four = dotted[1].split('.').map(Number);
      tail.push((four[0] << 8) | four[1], (four[2] << 8) | four[3]);
      body = body.slice(0, body.length - dotted[1].length);
      // `::1.2.3.4` leaves `::`; `0:0:0:0:0:ffff:1.2.3.4` leaves a colon.
      if (/[^:]:$/.test(body)) {
        body = body.slice(0, -1);
      }
    }
    const halves = body.split('::');
    const groups = function (part: string): number[] {
      log.debug("Entering groups().");
      log.debug("Leaving groups().");
      return part ? part.split(':').map(function (one) {
        return parseInt(one, 16);
      }) : [];
    };
    const head = groups(halves[0]);
    const rest = halves.length > 1 ? groups(halves[1]) : [];
    const fill = 8 - tail.length - head.length - rest.length;
    const zeros: number[] = [];
    for (let i = 0; i < fill && halves.length > 1; i++) {
      zeros.push(0);
    }
    const all = head.concat(zeros, rest, tail);
    log.debug("Leaving CloudMetadata.hextets().");
    return all.length === 8 ? all : null;
  }

  /**
   * The IPv4 address an IPv6 address carries in place of one, dotted, or ''.
   * IPv4-mapped (`::ffff:0:0/96`), SIIT-translated (`::ffff:0:0:0/96`) and
   * IPv4-compatible (`::/96`, but not `::` or `::1`) count always; with
   * `translated`, so do NAT64's well-known prefix (`64:ff9b::/96`, RFC 6052)
   * and 6to4 (`2002::/16`, RFC 3056), whose IPv4 address a gateway reaches.
   *
   * @param text - the bare IPv6 address
   * @param translated - whether NAT64 and 6to4 count
   * @returns the dotted IPv4 address, or ''
   */
  static ipv4Inside(text: string, translated: boolean): string {
    log.debug("Entering CloudMetadata.ipv4Inside().");
    const h = CloudMetadata.hextets(text);
    if (!h) {
      log.debug("Leaving CloudMetadata.ipv4Inside(). Not IPv6.");
      return '';
    }
    const dotted = function (high: number, low: number): string {
      log.debug("Entering dotted().");
      log.debug("Leaving dotted().");
      return [high >> 8, high & 255, low >> 8, low & 255].join('.');
    };
    const zero = function (from: number, to: number): boolean {
      log.debug("Entering zero().");
      for (let i = from; i < to; i++) {
        if (h[i] !== 0) {
          log.debug("Leaving zero(). No.");
          return false;
        }
      }
      log.debug("Leaving zero(). Yes.");
      return true;
    };
    let inside = '';
    if (zero(0, 5) && h[5] === 0xffff) {
      inside = dotted(h[6], h[7]);
    } else if (zero(0, 4) && h[4] === 0xffff && h[5] === 0) {
      inside = dotted(h[6], h[7]);
    } else if (zero(0, 6) && !(h[6] === 0 && h[7] <= 1)) {
      inside = dotted(h[6], h[7]);
    } else if (translated && h[0] === 0x64 && h[1] === 0xff9b &&
               zero(2, 6)) {
      inside = dotted(h[6], h[7]);
    } else if (translated && h[0] === 0x2002) {
      inside = dotted(h[1], h[2]);
    }
    log.debug("Leaving CloudMetadata.ipv4Inside(). " + (inside || 'none'));
    return inside;
  }

  /**
   * An IPv4 shorthand (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`,
   * `169.254.43518`) as the dotted address the WHATWG URL parser makes of
   * it, or '' when the text is not one.
   *
   * @param text - the bare host
   * @returns the dotted IPv4 address, or ''
   */
  static ipv4Shorthand(text: string): string {
    log.debug("Entering CloudMetadata.ipv4Shorthand().");
    if (!/^[0-9a-fx.]+$/i.test(text) || !/^[0-9]/.test(text)) {
      log.debug("Leaving CloudMetadata.ipv4Shorthand(). Not a number.");
      return '';
    }
    let host = '';
    try {
      host = new URL('http://' + text + '/').hostname;
    } catch (e) {
      // The parser refuses a number too large for an address; that is not
      // an address, and so not a metadata address either.
      log.debug("Caught in CloudMetadata.ipv4Shorthand(): " +
                ((e && e.message) || e));
    }
    const address = net.isIPv4(host) ? host : '';
    log.debug("Leaving CloudMetadata.ipv4Shorthand(). " +
              (address || 'none'));
    return address;
  }

  /**
   * Tells whether a host is a cloud metadata name or address, in any of the
   * spellings this module's header lists.
   *
   * @param host - the host name or address, as a URL or a resolver gave it
   * @returns true for a cloud metadata host
   */
  static isMetadata(host: unknown): boolean {
    log.debug("Entering CloudMetadata.isMetadata().");
    const name = CloudMetadata.bare(host);
    if (!name) {
      log.debug("Leaving CloudMetadata.isMetadata(). Empty.");
      return false;
    }
    for (let i = 0; i < NAMES.length; i++) {
      if (name === NAMES[i] || name.endsWith('.' + NAMES[i])) {
        log.debug("Leaving CloudMetadata.isMetadata(). A name.");
        return true;
      }
    }
    let v4 = net.isIPv4(name) ? name : '';
    if (!v4 && net.isIPv6(name)) {
      v4 = CloudMetadata.ipv4Inside(name, true);
      if (!v4) {
        const h = CloudMetadata.hextets(name) || [];
        const key = h.map(function (one) {
          return ('000' + one.toString(16)).slice(-4);
        }).join(':');
        const six = IPV6.indexOf(key) >= 0;
        log.debug("Leaving CloudMetadata.isMetadata(). IPv6 " + six);
        return six;
      }
    }
    if (!v4) {
      v4 = CloudMetadata.ipv4Shorthand(name);
    }
    const metadata = !!v4 && IPV4.indexOf(v4) >= 0;
    log.debug("Leaving CloudMetadata.isMetadata(). " + metadata);
    return metadata;
  }

  // -------------------------------------------------------------------------
  // THE ECS TASK METADATA ENDPOINT, AND NOTHING ELSE LINK-LOCAL (#2481).
  //
  // Three readers ask the task metadata endpoint for this task's memory
  // limit, its address and the Node Health page's view
  // (`common/process_memory.ts`, `cluster/spiffe_targets.js`,
  // `admin-ui/node_health_admin.ts`), each at the address the ECS agent puts
  // in `ECS_CONTAINER_METADATA_URI_V4`. It is a metadata address by design,
  // so the outbound list does not govern it; what it may be is narrowed
  // here instead: plain http, as the agent serves it, to an IP literal (a
  // name would be resolved again by the connection, and could answer
  // anything), and not a link-local or cloud metadata address other than
  // the agent's own `169.254.170.2` — so a variable naming the instance
  // metadata service, Pod Identity's agent or any other link-local address
  // is refused rather than read. A loopback or private address is not
  // link-local and is read (a test's endpoint; the variable is the
  // platform's, never a caller's).
  // -------------------------------------------------------------------------
  static readonly ECS_AGENT = '169.254.170.2';

  /**
   * Checks the task metadata endpoint's address.
   *
   * @param raw - `ECS_CONTAINER_METADATA_URI_V4`, or a URL under it
   * @returns `{ ok, why }`; `why` is the refusal's sentence, or ''
   */
  static ecsTaskEndpoint(raw: unknown): { ok: boolean, why: string } {
    log.debug("Entering CloudMetadata.ecsTaskEndpoint().");
    let url: URL | null = null;
    try {
      url = new URL(String(raw || ''));
    } catch (e) {
      log.debug("Caught in CloudMetadata.ecsTaskEndpoint(): " +
                ((e && e.message) || e));
      url = null;
    }
    if (!url || url.protocol !== 'http:') {
      log.debug("Leaving CloudMetadata.ecsTaskEndpoint(). Not http.");
      return { ok: false, why: 'the task metadata address is not an http ' +
                               'URL' };
    }
    const host = CloudMetadata.bare(url.hostname);
    if (net.isIP(host) === 0) {
      log.debug("Leaving CloudMetadata.ecsTaskEndpoint(). A name.");
      return { ok: false, why: 'the task metadata address "' + host +
                               '" is a name, not an IP address' };
    }
    const v4 = net.isIPv4(host) ? host :
      CloudMetadata.ipv4Inside(host, true);
    const h = v4 ? null : CloudMetadata.hextets(host);
    const linkLocal = v4 ? /^169\.254\./.test(v4) :
      !!h && (h[0] & 0xffc0) === 0xfe80;
    if (v4 !== CloudMetadata.ECS_AGENT &&
        (linkLocal || CloudMetadata.isMetadata(host))) {
      log.debug("Leaving CloudMetadata.ecsTaskEndpoint(). Not the agent.");
      return { ok: false, why: 'the task metadata address "' + host +
                               '" is a link-local or cloud metadata ' +
                               'address other than the ECS agent\'s ' +
                               CloudMetadata.ECS_AGENT };
    }
    log.debug("Leaving CloudMetadata.ecsTaskEndpoint().");
    return { ok: true, why: '' };
  }
}

export = CloudMetadata;
