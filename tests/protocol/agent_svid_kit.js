// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_svid_kit.js
//
// ---------------------------------------------------------------------------
// A WORKLOAD'S OWN CREDENTIAL, FROM THE WORKLOAD API (#3028). The jobs about
// agents that present one ask for it as a workload does: over gRPC, by the
// address it calls from, for a SPIFFE ID the realm registered.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const net = require('net');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'agent_svid_kit',
  level: process.env.LOG_LEVEL || 'info' });

const TRIES = 40;

/**
 * The Workload API at one address.
 *
 * @param {string} target - `host:port`
 * @returns {object} what `svid()` takes
 */
function place(target) {
  log.debug('Entering place(). ' + target);
  const definition = grpc.loadPackageDefinition(protoLoader.loadSync(
    'workloadapi.proto', { keepCase: true, longs: String, enums: String,
      defaults: true, oneofs: true,
      includeDirs: [path.join(__dirname, '..', '..', 'spiffe', 'protos')] }));
  log.debug('Leaving place().');
  return { Service: definition.SpiffeWorkloadAPI, target: target };
}

/**
 * A JWT-SVID. The Workload API may be another node's, which reads the entry
 * when the store reaches it, so it is asked for a while.
 *
 * @param {object} at - `place()`'s
 * @param {string} id - the SPIFFE ID
 * @param {string} audience - whom the SVID is for
 * @returns {Promise<string>} the JWT-SVID
 */
async function svid(at, id, audience) {
  log.debug('Entering svid(). ' + id);
  let last = null;
  for (let i = 0; i < TRIES; i += 1) {
    last = await new Promise(function (resolve) {
      const client = new at.Service(at.target,
        grpc.credentials.createInsecure(),
        { 'grpc.use_local_subchannel_pool': 1 });
      const metadata = new grpc.Metadata();
      metadata.set('workload.spiffe.io', 'true');
      client.FetchJWTSVID({ audience: [audience], spiffe_id: id }, metadata,
        { deadline: Date.now() + 10000 }, function (error, value) {
          client.close();
          resolve({ error: error, value: value });
        });
    });
    const got = !last.error && (last.value.svids || [])[0];
    if (got) {
      log.debug('Leaving svid().');
      return got.svid;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
  }
  log.debug('Leaving svid(). None.');
  return assert.fail('no JWT-SVID for ' + id + ': ' +
    (last.error && last.error.details));
}

/**
 * The address this process calls a place from, which is what tells one
 * workload from another over TCP.
 *
 * @param {object} at - `place()`'s
 * @returns {Promise<string>} the address
 */
function from(at) {
  log.debug('Entering from().');
  const split = at.target.lastIndexOf(':');
  log.debug('Leaving from().');
  return new Promise(function (resolve, reject) {
    const socket = net.connect({ host: at.target.slice(0, split),
                                 port: Number(at.target.slice(split + 1)) });
    socket.once('error', reject);
    socket.once('connect', function () {
      const address = socket.localAddress;
      socket.destroy();
      resolve(address);
    });
  });
}

module.exports = { place: place, svid: svid, from: from };
