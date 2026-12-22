// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/spiffe-attest-vectors.js
//
// ---------------------------------------------------------------------------
// NODE AND WORKLOAD ATTESTATION, AS NODE DOES IT: the `attest`, `tokens`,
// `tpm` and `cgroups` parts of `spiffe-node.json` (`spiffe-vectors.js`), read
// by `rust/crates/sts-spiffe/tests/attest_vectors.rs`.
//
// Each case is one attestation by Node's own attestor with a software agent
// at the other end, and EVERYTHING the attestor was given is recorded: the
// settings it read, the certificates it trusted, what each outbound request
// was and was answered, what the cloud answered, the nonces it drew (read
// back from its challenge) and the agent's response. So Rust's attestor is
// asked the same question and must give the same answer.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const nodeCrypto = require('crypto');

const TD = 'example.org';

function b64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function unb64(text) {
  return Buffer.from(text, 'base64');
}

function pemOf(key, kind) {
  return key.export({ type: kind === 'private' ? 'pkcs8' : 'spki',
                      format: 'pem' });
}

function ec(curve) {
  return nodeCrypto.generateKeyPairSync('ec', { namedCurve: curve || 'P-256' });
}

function rsa(bits) {
  return nodeCrypto.generateKeyPairSync('rsa', { modulusLength: bits || 2048 });
}

function sha256(bytes) {
  return nodeCrypto.createHash('sha256').update(bytes).digest();
}

function u16(n) {
  const out = Buffer.alloc(2);
  out.writeUInt16BE(n, 0);
  return out;
}

function u32(n) {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n, 0);
  return out;
}

function u64(n) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(n), 0);
  return out;
}

// What every family's cases share: Node's modules, and certificates.
class Kit {
  constructor(at) {
    this.at = at;
    this.config = at('common/config');
    this.truststores = at('common/truststores');
    this.pki = at('common/pki');
    this.x509 = at('common/crypto_impl/x509');
    this.stsCrypto = at('common/crypto');
    this.codes = at('common/error_codes');
    this.cases = [];
  }

  async issue(subject, publicPem, issuer, profile, extras) {
    const ext = this.x509.defaultExtensions(profile);
    Object.assign(ext, extras || {});
    return this.x509.issueCertificate({
      subject: subject, subjectPublicKey: publicPem, profile: profile,
      extensions: ext, signatureAlg: issuer.alg,
      issuer: issuer.cert ? { certificatePem: issuer.cert,
                              privateKeyPem: issuer.key } : null,
      issuerPrivateKey: issuer.key });
  }

  async authority(cn, alg, above) {
    const pair = alg === 'sha256-rsa' ? rsa() : ec();
    const key = pemOf(pair.privateKey, 'private');
    const made = await this.issue('CN=' + cn, pemOf(pair.publicKey), above ||
      { alg: alg, key: key }, above ? 'intermediate-ca' : 'root-ca');
    return { alg: alg, cert: made.pem, key: key, pem: made.pem,
             der: Buffer.from(made.der), pair: pair };
  }

  // One attestation. `make(deps)` builds the attestor over the recording
  // dependencies; `one` carries `settings`, `payload`, `answer(challenge)`
  // and what the fakes answer.
  async run(type, Class, name, one) {
    const self = this;
    const seen = {};
    const settings = one.settings || {};
    const real = [];
    // The certificate settings are read by the truststores, past the
    // attestor's own configuration.
    Object.keys(settings).forEach(function (key) {
      if (/CaBundle$|CertAuthorities$/.test(key)) {
        const set = self.config.setOverride(key, settings[key]);
        if (set && set.ok === false) {
          throw new Error(name + ': ' + JSON.stringify(set));
        }
        real.push(key);
      }
    });
    const record = { type: type, name: name, now: 0, payload: b64(one.payload),
                     clientIp: one.clientIp === undefined ? '192.0.2.7'
                                                          : one.clientIp,
                     trustDomain: TD, exchanges: [], files: one.files || {},
                     cloud: one.cloud || null, cloudCalls: [],
                     noCloud: !!one.noCloud, env: one.env || {},
                     trust: one.trust || {},
                     lookup: one.lookup || null, fetch: null, challenge: null,
                     answer: null };
    record.trust.pems = {};
    ['spiffe-attestation-x509pop', 'spiffe-attestation-tpm-devid',
     'spiffe-attestation-tpm-ek', 'spiffe-attestation-azure']
      .forEach(function (useCase) {
        record.trust.pems[useCase] = self.truststores.configuredPems(useCase);
      });
    const ssh = self.truststores.sshAuthorities('spiffe-sshpop');
    record.trust.ssh = { assigned: ssh.assigned, keys: ssh.keys };
    const deps = Object.assign({}, Class.defaultDeps(), {
      config: { value: function (key) {
        const held = Object.prototype.hasOwnProperty.call(settings, key)
          ? settings[key] : self.config.value(key);
        seen[key] = held === undefined ? null : held;
        return held;
      } },
      errorCodes: { mark: function (call, code) {
        call.marked = code;
      }, tag: self.codes.tag },
      outbound: {
        requestConfigured: async function (url, options) {
          const o = options || {};
          const got = (one.outbound || function () {
            return { why: 'nothing is there' };
          })(url, o);
          record.exchanges.push({ url: url, method: o.method || '',
            headers: o.headers || {}, body: o.body || null, ca: o.ca || '',
            signed: !!o.signedArtifact, why: got.why || '',
            answer: b64(got.body || ''), expires: got.expires || '' });
          return { ok: !got.why, why: got.why || '',
                   body: Buffer.from(got.body || ''),
                   headers: got.expires ? { expires: got.expires } : {} };
        },
        fetchHttpChallenge: async function (host, port, asked) {
          const body = one.serve ? one.serve() : null;
          record.fetch = { host: host, port: port, path: asked,
                           why: body === null ? 'connect refused' : '',
                           body: b64(body || '') };
          return { ok: body !== null, why: record.fetch.why,
                   body: Buffer.from(body || '') };
        }
      },
      lookup: async function (host) {
        if (!one.lookup || one.lookup.host !== host) {
          throw new Error('ENOTFOUND');
        }
        return one.lookup.addresses;
      }
    }, one.deps ? one.deps(record) : {});
    const call = {};
    const context = { call: call, payload: Buffer.from(one.payload),
      trustDomain: TD, clientIp: record.clientIp,
      challenge: async function (bytes) {
        record.challenge = b64(bytes);
        const answer = await one.answer(Buffer.from(bytes), record);
        record.answer = b64(answer);
        return Buffer.from(answer);
      } };
    record.now = Date.now();
    try {
      const got = await (one.attestor || new Class(deps)).attest(context);
      record.result = { ok: true, agentId: got.agentId,
        selectors: got.selectors.map(function (s) {
          return s.type + ':' + s.value;
        }), canReattest: got.canReattest, method: got.method,
        note: got.note };
    } catch (e) {
      // An error nobody marked is a refusal all the same, INTERNAL to the
      // agent; only that it is one is compared.
      record.result = call.marked
        ? { ok: false, code: call.marked, status: e.code,
            message: e.details || e.message }
        : { ok: false, unmarked: e.message };
    }
    if (type === 'aws_iid') deps.config.value('spiffe.awsIidEndpoint');
    record.settings = seen;
    real.forEach(function (key) {
      self.config.clearOverride(key);
    });
    this.cases.push(record);
    return record.result;
  }
}

// --- x509pop ---------------------------------------------------------------

function x509Answer(kind, key, o) {
  const opts = o || {};
  return async function (bytes, record) {
    const challenge = JSON.parse(bytes.toString('utf8'));
    const member = challenge.rsa_signature || challenge.ecdsa_signature ||
                   challenge.pqc_signature;
    const theirs = unb64(member.nonce);
    record.random = [member.nonce];
    if (opts.raw !== undefined) return Buffer.from(opts.raw);
    const mine = nodeCrypto.randomBytes(opts.nonce || 32);
    const data = Buffer.concat([theirs, mine]);
    if (opts.tamper) mine[0] ^= 1;
    if (kind === 'rsa') {
      return JSON.stringify({ rsa_signature: { nonce: b64(mine),
        signature: b64(nodeCrypto.sign('sha256', data, { key: key,
          padding: nodeCrypto.constants[opts.pkcs1 ? 'RSA_PKCS1_PADDING'
            : 'RSA_PKCS1_PSS_PADDING'],
          saltLength: opts.pkcs1 ? undefined : 32 })) } });
    }
    if (kind === 'pq') {
      return JSON.stringify({ pqc_signature: { nonce: b64(mine),
        signature: b64(await key(sha256(data))) } });
    }
    const sig = nodeCrypto.sign('sha256', data,
                                { key: key, dsaEncoding: 'ieee-p1363' });
    const half = sig.length / 2;
    return JSON.stringify({ ecdsa_signature: { nonce: b64(mine),
      r: b64(Buffer.concat([Buffer.alloc(opts.pad || 0),
                            sig.subarray(0, half)])),
      s: b64(sig.subarray(half)) } });
  };
}

async function x509popCases(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_x509pop').X509popAttestor;
  const pqc = kit.at('common/crypto_impl/pqc_x509');
  const root = await kit.authority('x509pop root', 'sha256-ecdsa');
  const inter = await kit.authority('x509pop middle', 'sha256-ecdsa', root);
  const other = await kit.authority('a stranger', 'sha256-ecdsa');
  const bundle = { 'spiffe.x509popCaBundle': root.pem };
  const payload = function (list) {
    return JSON.stringify({ certificates: list.map(function (one) {
      return b64(one.der);
    }) });
  };
  const san = function (names) {
    return { subjectAltName: { present: true, critical: false,
                               names: names } };
  };
  const leaf = async function (cn, pair, issuer, profile, names) {
    return kit.issue(cn, pemOf(pair.publicKey), issuer || root, profile ||
      'digital-signature', names ? san(names) : null);
  };
  const run = function (name, certificates, answer, settings, more) {
    return kit.run('x509pop', Class, name, Object.assign({
      settings: Object.assign({}, bundle, settings || {}),
      payload: Array.isArray(certificates) ? payload(certificates)
                                           : certificates,
      answer: answer }, more || {}));
  };
  const ecPair = ec();
  const ecLeaf = await leaf('CN=Node-One,O=Fleet,OU=a,OU=b,C=US', ecPair, null,
    null, [{ kind: 'uri', value: 'x509pop://' + TD + '/datacenter/us-east' },
           { kind: 'uri', value: 'x509pop://' + TD + '/rack/a/b' },
           { kind: 'uri', value: 'x509pop://' + TD + '/alone' },
           { kind: 'uri', value: 'x509pop://other.example/x/y' },
           { kind: 'dns', value: 'node-one.example.org' },
           { kind: 'ip', value: '192.0.2.7' }]);
  const signs = x509Answer('ec', ecPair.privateKey);
  await run('an ECDSA leaf', [ecLeaf], signs);
  await run('r with leading zeros', [ecLeaf],
            x509Answer('ec', ecPair.privateKey, { pad: 3 }));
  await run('a changed nonce', [ecLeaf],
            x509Answer('ec', ecPair.privateKey, { tamper: true }));
  await run('a short nonce', [ecLeaf],
            x509Answer('ec', ecPair.privateKey, { nonce: 31 }));
  await run('another key', [ecLeaf], x509Answer('ec', ec().privateKey));
  for (const raw of ['', 'not json', 'null', '{}', '[]',
                     '{"ecdsa_signature":null}', '{"rsa_signature":{}}',
                     '{"ecdsa_signature":{"nonce":"AA==","r":1,"s":2}}']) {
    await run('the response ' + raw, [ecLeaf],
              x509Answer('ec', null, { raw: raw }));
  }
  const p384 = ec('P-384');
  await run('a P-384 leaf', [await leaf('CN=p384', p384)],
            x509Answer('ec', p384.privateKey));
  const p521 = ec('P-521');
  await run('a P-521 leaf', [await leaf('CN=p521', p521)],
            x509Answer('ec', p521.privateKey));
  const rsaPair = rsa();
  const rsaLeaf = await leaf('CN=node-rsa', rsaPair);
  await run('an RSA leaf', [rsaLeaf], x509Answer('rsa', rsaPair.privateKey));
  await run('PKCS#1 v1.5 where PSS is asked', [rsaLeaf],
            x509Answer('rsa', rsaPair.privateKey, { pkcs1: true }));
  await run('an RSA key above the limit', [rsaLeaf],
            x509Answer('rsa', rsaPair.privateKey),
            { 'spiffe.x509popMaxRsaKeySize': 2047 });
  const pq = await pqc.generateKeyPair('ML-DSA-44');
  const pqLeaf = await kit.issue('CN=node-pq', pqc.publicPem('ML-DSA-44',
    pq.pub), root, 'digital-signature');
  await run('an ML-DSA-44 leaf', [pqLeaf], x509Answer('pq',
    function (digest) {
      return kit.x509.signBytes(kit.x509.sigAlg('ml-dsa-44'),
        pqc.privatePem('ML-DSA-44', pq.priv), null, digest);
    }));
  const ed = nodeCrypto.generateKeyPairSync('ed25519');
  await run('an Ed25519 leaf', [await leaf('CN=ed', ed)], signs);
  await run('a leaf that does not sign',
            [await leaf('CN=enc', ecPair, null, 'key-encipherment')], signs);
  const below = await leaf('CN=below', ecPair, inter);
  await run('a leaf under an intermediate', [below, inter], signs);
  await run('the intermediate left out', [below], signs);
  await run('too many intermediates', [below, inter, inter, inter, inter,
    inter, inter, inter, inter, inter, inter, inter, inter], signs,
    { 'spiffe.x509popMaxIntermediates': 10 });
  await run('no intermediate allowed', [below, inter], signs,
            { 'spiffe.x509popMaxIntermediates': 0 });
  await run('a stranger\'s leaf', [await leaf('CN=x', ecPair, other)], signs);
  await run('an intermediate that is no certificate',
            [ecLeaf, { der: Buffer.from('nonsense') }], signs);
  for (const text of ['', 'not json', 'null', '7', '[]', '{}',
                      '{"certificates":null}', '{"certificates":[]}',
                      '{"certificates":[1]}', '{"certificates":[""]}',
                      '{"certificates":["AAAA"]}',
                      '{"certificates":"AAAA"}']) {
    await run('the payload ' + text, text, signs);
  }
  await run('no name', [await leaf('O=nameless', ecPair)], signs);
  const T = 'spiffe.x509popAgentPathTemplate';
  for (const text of ['/{{ .PluginName }}/{{ .Subject.CommonName | lower }}',
                      '/{{ if .Fingerprint }}x{{ end }}',
                      '/{{ .SerialNumberHex }}/{{ .SerialNumber }}',
                      '/{{ .TrustDomain }}/{{ .Issuer.CommonName }}',
                      '/{{ .URISanSelectors.datacenter }}', '/ no path',
                      '/{{ index .Subject.OrganizationalUnit 1 }}',
                      '/{{ index .DNSNames 0 }}', '/{{ .Missing }}']) {
    await run('the template ' + text, [ecLeaf], signs, { [T]: text });
  }
  const IP = { 'spiffe.x509popVerifyClientIp': true };
  await run('from its own address', [ecLeaf], signs, IP);
  await run('from another address', [ecLeaf], signs, IP,
            { clientIp: '192.0.2.8' });
  await run('from no address', [ecLeaf], signs, IP, { clientIp: '' });
  await run('with no address in it', [rsaLeaf], signs, IP);
  await run('no anchors', [ecLeaf], signs, { 'spiffe.x509popCaBundle': '' });
  const G = 'spiffe.x509popGroupTemplate';
  const A = 'spiffe.x509popAllowedGroups';
  await run('a group allowed', [ecLeaf], signs,
            { [G]: '{{ .Subject.CommonName }}', [A]: 'x, Node-One' });
  await run('a group not allowed', [ecLeaf], signs,
            { [G]: '{{ .Subject.CommonName }}', [A]: ['node-one'] });
  await run('a group that does not render', [ecLeaf], signs,
            { [G]: '{{ .Nothing.CommonName }}', [A]: ['node-one'] });
  await run('a group template alone', [ecLeaf], signs, { [G]: 'x' });
  await run('allowed groups alone', [ecLeaf], signs, { [A]: 'x' });
  const M = 'spiffe.x509popMode';
  await run('spiffe mode with a bundle set', [ecLeaf], signs,
            { [M]: 'spiffe' });
  const bundled = { deps: function () {
    return { ca: { trustAnchors: function () {
      return [{ certificateDer: root.der }];
    } } };
  }, trust: { bundle: [b64(root.der)] } };
  const svid = function (uri) {
    return leaf('CN=svid', ecPair, null, null, [{ kind: 'uri', value: uri }]);
  };
  const inSpiffe = async function (name, one, settings) {
    await run(name, [one], signs, Object.assign({ [M]: 'spiffe',
      'spiffe.x509popCaBundle': '' }, settings || {}), bundled);
  };
  await inSpiffe('spiffe mode', await svid('spiffe://' + TD +
                                           '/spire-exchange/node/1'));
  await inSpiffe('spiffe mode, elsewhere', await svid('spiffe://' + TD +
                                                      '/node/1'));
  await inSpiffe('spiffe mode, another prefix', await svid('spiffe://' + TD +
    '/node/1'), { 'spiffe.x509popSpiffePrefix': '/node' });
  await inSpiffe('spiffe mode with no SVID', ecLeaf);
}

// --- sshpop ----------------------------------------------------------------

function sshString(buf) {
  return Buffer.concat([u32(buf.length), buf]);
}

function sshText(s) {
  return sshString(Buffer.from(s, 'utf8'));
}

function mpint(buf) {
  let v = Buffer.from(buf);
  while (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) v = v.subarray(1);
  if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return sshString(v);
}

function sshCa() {
  const pair = ec();
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const blob = Buffer.concat([sshText('ecdsa-sha2-nistp256'),
    sshText('nistp256'), sshString(Buffer.concat([Buffer.from([4]),
      Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]))]);
  return { pair: pair, blob: blob,
           line: 'ecdsa-sha2-nistp256 ' + b64(blob) + ' test-ca' };
}

function sshCert(hostPub, by, o) {
  const now = Math.floor(Date.now() / 1000);
  const opts = Object.assign({ kind: 2, principals: ['node1.example.org'],
    after: now - 60, before: now + 3600, critical: [], signer: null }, o);
  const body = Buffer.concat([
    sshText('ssh-ed25519-cert-v01@openssh.com'),
    sshString(nodeCrypto.randomBytes(32)), sshString(hostPub),
    u64(7), u32(opts.kind), sshText('node1'),
    sshString(Buffer.concat(opts.principals.map(sshText))),
    u64(opts.after), u64(opts.before),
    sshString(Buffer.concat(opts.critical.map(function (one) {
      return Buffer.concat([sshText(one[0]), sshString(sshText(one[1]))]);
    }))),
    sshString(Buffer.alloc(0)), sshString(Buffer.alloc(0)),
    sshString(by.blob)]);
  const raw = nodeCrypto.sign('sha256', body, {
    key: (opts.signer || by).pair.privateKey, dsaEncoding: 'ieee-p1363' });
  const sig = Buffer.concat([mpint(raw.subarray(0, 32)),
                             mpint(raw.subarray(32))]);
  return Buffer.concat([body, sshString(Buffer.concat([
    sshText('ecdsa-sha2-nistp256'), sshString(sig)]))]);
}

async function sshpopCases(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_sshpop').SshpopAttestor;
  const by = sshCa();
  const host = nodeCrypto.generateKeyPairSync('ed25519');
  const hostPub = Buffer.from(host.publicKey.export({ format: 'jwk' }).x,
                              'base64url');
  const now = Math.floor(Date.now() / 1000);
  const answer = function (o) {
    const opts = o || {};
    return function (bytes, record) {
      const theirs = JSON.parse(bytes.toString('utf8')).Nonce;
      record.random = [theirs];
      if (opts.raw !== undefined) return Buffer.from(opts.raw);
      const mine = nodeCrypto.randomBytes(opts.nonce || 32);
      const sig = nodeCrypto.sign(null, sha256(Buffer.concat([unb64(theirs),
                                                             mine])),
                                  host.privateKey);
      if (opts.tamper) sig[0] ^= 1;
      return Buffer.from(JSON.stringify({ Nonce: b64(mine), Signature: {
        Format: opts.format || 'ssh-ed25519', Blob: b64(sig),
        Rest: null } }));
    };
  };
  const run = function (name, cert, o, settings, more) {
    return kit.run('sshpop', Class, name, Object.assign({
      settings: Object.assign({ 'spiffe.sshpopCertAuthorities': by.line },
                              settings || {}),
      payload: Buffer.isBuffer(cert)
        ? JSON.stringify({ Certificate: b64(cert) }) : cert,
      answer: answer(o) }, more || {}));
  };
  const make = function (o) {
    return sshCert(hostPub, by, o);
  };
  const good = make();
  await run('a host certificate', good);
  await run('a changed signature', good, { tamper: true });
  await run('another format', good, { format: 'ssh-rsa' });
  await run('a long nonce', good, { nonce: 33 });
  for (const raw of ['', 'null', '{}', '{"Nonce":"AA=="}', '{"Nonce":1}',
                     '{"Nonce":"AA==","Signature":{}}']) {
    await run('the response ' + raw, good, { raw: raw });
  }
  await run('a user certificate', make({ kind: 1 }));
  await run('expired', make({ after: now - 7200, before: now - 3600 }));
  await run('not yet valid', make({ after: now + 3600, before: now + 7200 }));
  await run('forged', make({ signer: sshCa() }));
  await run('no principal', make({ principals: [] }));
  await run('two principals', make({ principals: ['b.example.org', 'a'] }));
  await run('another critical option', make({ critical: [['force', 'x']] }));
  await run('cut short', good.subarray(0, good.length - 9));
  await run('a plain key', Buffer.concat([sshText('ssh-ed25519'),
                                          sshString(hostPub)]));
  for (const text of ['', 'null', '{}', '{"Certificate":7}', '[]']) {
    await run('the payload ' + text, text);
  }
  await run('no authority', good, null,
            { 'spiffe.sshpopCertAuthorities': '' });
  await run('another authority', good, null,
            { 'spiffe.sshpopCertAuthorities': sshCa().line });
  const D = 'spiffe.sshpopCanonicalDomain';
  const T = 'spiffe.sshpopAgentPathTemplate';
  await run('its host name', good, null,
            { [D]: 'example.org', [T]: '/{{ .PluginName }}/{{ .Hostname }}' });
  await run('outside the domain', good, null, { [D]: 'example.net' });
  for (const text of ['/{{ .Serial }}/{{ .KeyId }}/{{ .CertType }}',
                      '/{{ index .ValidPrincipals 0 }}/{{ .ValidAfter }}',
                      '/{{ .ValidBefore }}', '/{{ .Nope }}', '/{{']) {
    await run('the template ' + text, good, null, { [T]: text });
  }
  const IP = { 'spiffe.sshpopVerifyClientIp': true };
  const from = function (list) {
    return make({ critical: [['source-address', list]] });
  };
  await run('no source-address', good, null, IP);
  await run('no address to check', from('192.0.2.7'), null, IP,
            { clientIp: '' });
  for (const list of ['192.0.2.7', '192.0.2.8', '192.0.2.0/24', '0.0.0.0/0',
                      '192.0.2.8/31', '192.0.2.6/31', '2001:db8::/32',
                      '10.0.0.0/8, 192.0.2.7', '10.0.0.0/8,x,192.0.2.7',
                      '192.0.2.7/33', '192.0.2.7/', '/24', ',192.0.2.7']) {
    await run('from ' + list, from(list), null, IP);
  }
  for (const list of ['2001:db8::/32', '2001:db8::7', '2001:db9::/32',
                      '::/0', '192.0.2.0/24']) {
    await run('from ' + list + ' over IPv6', from(list), null, IP,
              { clientIp: '2001:db8::7' });
  }
}

// --- tpm_devid -------------------------------------------------------------

function tpm2b(buf) {
  return Buffer.concat([u16(buf.length), buf]);
}

const NO_SYMMETRIC = u16(0x0010);
const AES_CFB = Buffer.concat([u16(0x0006), u16(128), u16(0x0043)]);
const RSASSA = Buffer.concat([u16(0x0014), u16(0x000b)]);
const RSAPSS = Buffer.concat([u16(0x0016), u16(0x000b)]);

function rsaArea(pair, attributes, symmetric, scheme) {
  const jwk = pair.publicKey.export({ format: 'jwk' });
  return Buffer.concat([u16(0x0001), u16(0x000b), u32(attributes),
    tpm2b(Buffer.alloc(0)), symmetric, scheme, u16(2048), u32(0),
    tpm2b(Buffer.from(jwk.n, 'base64url'))]);
}

function eccArea(pair) {
  const jwk = pair.publicKey.export({ format: 'jwk' });
  return Buffer.concat([u16(0x0023), u16(0x000b), u32(0x00040072),
    tpm2b(Buffer.alloc(0)), NO_SYMMETRIC, u16(0x0018), u16(0x000b),
    u16(0x0003), u16(0x0010), tpm2b(Buffer.from(jwk.x, 'base64url')),
    tpm2b(Buffer.from(jwk.y, 'base64url'))]);
}

function nameOf(area) {
  return Buffer.concat([u16(0x000b), sha256(area)]);
}

function kdfa(key, label, contextU, bits) {
  const h = nodeCrypto.createHmac('sha256', key);
  h.update(u32(1));
  h.update(Buffer.from(label + '\0', 'latin1'));
  h.update(contextU);
  h.update(u32(bits));
  return h.digest().subarray(0, bits / 8);
}

// The TPM's half of a credential activation.
function activate(ek, akName, credential, secret) {
  const seed = nodeCrypto.privateDecrypt({ key: ek.privateKey,
    padding: nodeCrypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256',
    oaepLabel: Buffer.from('IDENTITY\0', 'latin1') }, secret);
  const encIdentity = credential.subarray(2 + credential.readUInt16BE(0));
  const storage = kdfa(seed, 'STORAGE', akName, seed.length * 8);
  const decipher = nodeCrypto.createDecipheriv('aes-128-cfb', storage,
                                               Buffer.alloc(16));
  const plain = Buffer.concat([decipher.update(encIdentity),
                               decipher.final()]);
  return plain.subarray(2, 2 + plain.readUInt16BE(0));
}

async function tpmCases(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_tpm_devid').TpmDevidAttestor;
  const maker = await kit.authority('TPM Manufacturer', 'sha256-ecdsa');
  const owner = await kit.authority('DevID CA', 'sha256-ecdsa');
  const ek = rsa();
  const ak = rsa();
  const devid = ec();
  const devidRsa = rsa();
  const AK = 0x00050072;
  const ekArea = rsaArea(ek, 0x000300b2, AES_CFB, NO_SYMMETRIC);
  const akArea = rsaArea(ak, AK, NO_SYMMETRIC, RSASSA);
  const devidArea = eccArea(devid);
  const ekSans = { subjectAltName: { present: true, critical: true, names: [
    { kind: 'dirName', value: 'CN=tpm-model' }] } };
  const ekCert = await kit.issue('CN=EK', pemOf(ek.publicKey), maker,
                                 'key-encipherment', ekSans);
  const devidCert = await kit.issue('CN=device-42,O=Fleet',
    pemOf(devid.publicKey), owner, 'digital-signature');
  const rsaCert = await kit.issue('CN=device-rsa', pemOf(devidRsa.publicKey),
                                  owner, 'digital-signature');
  const certify = function (area, o) {
    const opts = o || {};
    const signer = opts.area || akArea;
    const attest = Buffer.concat([u32(opts.magic || 0xff544347),
      u16(opts.kind || 0x8017), tpm2b(nameOf(signer)), tpm2b(Buffer.alloc(0)),
      Buffer.alloc(17), Buffer.alloc(8), tpm2b(nameOf(area)),
      tpm2b(nameOf(area))]);
    const sig = nodeCrypto.sign('sha256', attest, opts.pss
      ? { key: ak.privateKey, saltLength: 32,
          padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING }
      : { key: ak.privateKey });
    if (opts.tamper) sig[9] ^= 1;
    return { CertifiedDevID: b64(attest), CertificationSignature:
      b64(Buffer.concat([u16(opts.scheme || (opts.pss ? 0x0016 : 0x0014)),
                         u16(0x000b), tpm2b(sig)])) };
  };
  const base = Object.assign({ DevIDCert: [b64(devidCert.der)],
    DevIDPub: b64(devidArea), EKCert: b64(ekCert.der), EKPub: b64(ekArea),
    AKPub: b64(akArea) }, certify(devidArea));
  const answer = function (o) {
    const opts = o || {};
    return function (bytes, record) {
      const c = JSON.parse(bytes.toString('utf8'));
      const secret = activate(ek, nameOf(opts.area || akArea),
                              unb64(c.CredActivation.Credential),
                              unb64(c.CredActivation.Secret));
      record.random = [c.DevID, b64(secret)];
      if (opts.raw !== undefined) return Buffer.from(opts.raw);
      const sig = nodeCrypto.sign('sha256', unb64(c.DevID),
                                  (opts.key || devid).privateKey);
      if (opts.tamper) sig[sig.length - 1] ^= 1;
      return Buffer.from(JSON.stringify({ DevID: b64(sig), CredActivation:
        b64(opts.secret ? nodeCrypto.randomBytes(32) : secret) }));
    };
  };
  const run = function (name, over, o, settings) {
    return kit.run('tpm_devid', Class, name, {
      settings: Object.assign({ 'spiffe.tpmDevidCaBundle': owner.pem,
        'spiffe.tpmEndorsementCaBundle': maker.pem }, settings || {}),
      payload: typeof over === 'string' ? over
        : JSON.stringify(Object.assign({}, base, over || {})),
      answer: answer(o) });
  };
  await run('a DevID in a TPM');
  await run('an ECC DevID area in a TPM2B',
            { DevIDPub: b64(tpm2b(devidArea)) });
  await run('another secret', null, { secret: true });
  await run('a changed DevID signature', null, { tamper: true });
  await run('another key signs', null, { key: ec() });
  for (const raw of ['', 'null', '{}', '[]',
                     '{"DevID":1,"CredActivation":2}']) {
    await run('the response ' + raw, null, { raw: raw });
  }
  const second = eccArea(ec());
  await run('another object certified', certify(second));
  await run('a DevID area that is not the certificate\'s', Object.assign({
    DevIDPub: b64(second) }, certify(second)));
  const rsaDevid = rsaArea(devidRsa, 0x00040072, NO_SYMMETRIC, RSASSA);
  await run('an RSA DevID', Object.assign({ DevIDCert: [b64(rsaCert.der)],
    DevIDPub: b64(rsaDevid) }, certify(rsaDevid)), { key: devidRsa });
  await run('an RSA certificate and an ECC area',
            { DevIDCert: [b64(rsaCert.der)] }, { key: devidRsa });
  const second2 = rsaArea(rsa(), 0x000300b2, AES_CFB, NO_SYMMETRIC);
  await run('another endorsement key', { EKPub: b64(second2) });
  await run('an ECC endorsement key', { EKPub: b64(devidArea) });
  await run('an endorsement key with no symmetric scheme', { EKPub: b64(
    rsaArea(ek, 0x000300b2, NO_SYMMETRIC, NO_SYMMETRIC)) });
  for (const bits of [0, 8, 64, 120, 512]) {
    await run('an endorsement key with AES-' + bits, { EKPub: b64(rsaArea(ek,
      0x000300b2, Buffer.concat([u16(0x0006), u16(bits), u16(0x0043)]),
      NO_SYMMETRIC)) });
  }
  await run('an endorsement certificate nobody trusts', null, null,
            { 'spiffe.tpmEndorsementCaBundle': owner.pem });
  await run('a DevID certificate nobody trusts', null, null,
            { 'spiffe.tpmDevidCaBundle': maker.pem });
  await run('no DevID anchors', null, null, { 'spiffe.tpmDevidCaBundle': '' });
  await run('no endorsement anchors', null, null,
            { 'spiffe.tpmEndorsementCaBundle': '' });
  for (const bit of [0x00040000, 0x00010000, 0x00000002, 0x00000010,
                     0x00050012]) {
    const area = rsaArea(ak, AK & ~bit, NO_SYMMETRIC, RSASSA);
    await run('an attestation key without ' + bit.toString(16),
      Object.assign({ AKPub: b64(area) }, certify(devidArea,
        { area: area })), { area: area });
  }
  const pss = rsaArea(ak, AK, NO_SYMMETRIC, RSAPSS);
  await run('PSS', Object.assign({ AKPub: b64(pss) }, certify(devidArea,
    { area: pss, pss: true })), { area: pss });
  await run('PSS, changed', Object.assign({ AKPub: b64(pss) },
    certify(devidArea, { area: pss, pss: true, tamper: true })),
    { area: pss });
  await run('a changed certification', certify(devidArea, { tamper: true }));
  await run('an attestation no TPM made', certify(devidArea,
                                                  { magic: 0x12345678 }));
  await run('a quote', certify(devidArea, { kind: 0x8018 }));
  await run('an ECDSA certification', certify(devidArea, { scheme: 0x18 }));
  await run('an ECC attestation key', { AKPub: b64(devidArea) });
  for (const member of Object.keys(base)) {
    await run('no ' + member, { [member]: undefined });
    await run('an unreadable ' + member, { [member]:
      member === 'DevIDCert' ? ['AAAA'] : 'AAAA' });
  }
  for (const text of ['', 'null', '[]', '{}', '{"DevIDCert":[]}',
                      '{"DevIDCert":"x"}']) {
    await run('the payload ' + text, text);
  }
  return [ekArea, akArea, devidArea, rsaDevid, pss, second];
}

// spiffe_tpm.ts by itself, over areas well and badly formed.
function tpmVectors(at, areas) {
  const tpm = at('spiffe/spiffe_tpm');
  const attempt = function (f) {
    try {
      return { value: f() };
    } catch (e) {
      return { why: e.message };
    }
  };
  const all = [];
  areas.forEach(function (area) {
    all.push(area, tpm2b(area), Buffer.concat([area, Buffer.alloc(1)]));
    for (let n = 0; n < Math.min(area.length, 40); n += 3) {
      all.push(area.subarray(0, n));
    }
    [1, 3, 11, 13].forEach(function (i) {
      const one = Buffer.from(area);
      one[i] ^= 0x5a;
      all.push(one);
    });
  });
  return all.map(function (area) {
    const read = attempt(function () {
      return tpm.decodePublic(area);
    });
    if (read.why) return { area: b64(area), why: read.why };
    const pub = read.value;
    return { area: b64(area), why: '',
      name: attempt(function () {
        return b64(tpm.name(pub));
      }),
      spki: attempt(function () {
        return b64(tpm.keyOf(pub).export({ type: 'spki', format: 'der' }));
      }) };
  });
}

// --- http_challenge --------------------------------------------------------

async function httpCases(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_http_challenge')
    .HttpChallengeAttestor;
  const HOST = 'node.example.org';
  const run = function (name, data, settings, o) {
    const opts = o || {};
    let nonce = '';
    return kit.run('http_challenge', Class, name, { settings: Object.assign({
      'spiffe.httpChallengeAllowedDnsPatterns': '^node\\.example\\.org$' },
      settings || {}),
      payload: typeof data === 'string' ? data : JSON.stringify(Object.assign({
        hostname: HOST, agentname: 'agent1', port: 80 }, data || {})),
      lookup: opts.lookup, clientIp: opts.clientIp,
      answer: function (bytes, record) {
        nonce = JSON.parse(bytes.toString('utf8')).nonce;
        record.random = [b64(Buffer.from(nonce, 'base64url'))];
        return Buffer.from('{}');
      },
      serve: function () {
        return opts.down ? null : (opts.before || '') + nonce +
                                  (opts.after || '');
      } });
  };
  await run('served');
  await run('served with white space', null, null, { after: '\r\n' });
  await run('another nonce', null, null, { after: 'x' });
  await run('nobody there', null, null, { down: true });
  for (const port of [443, 1023, 1024, 0, -1, 65536, 8080, '80', 'x',
                      null, true]) {
    await run('port ' + port, { port: port });
    await run('port ' + port + ', low ones only', { port: port },
              { 'spiffe.httpChallengeAllowNonRootPorts': false });
  }
  await run('no port', { port: undefined });
  await run('the required port', { port: 8443 },
            { 'spiffe.httpChallengeRequiredPort': 8443 });
  await run('not the required port', null,
            { 'spiffe.httpChallengeRequiredPort': 8443 });
  for (const host of ['localhost', '', 'other.example.org', HOST + '/x',
                      HOST + ':80', 7, null, HOST + '\n']) {
    await run('host ' + host, { hostname: host });
  }
  await run('a host only the pattern admits', { hostname: 'a/b' },
            { 'spiffe.httpChallengeAllowedDnsPatterns': '.*' });
  for (const agent of ['', '9bad', 'a.b', 'a'.repeat(32), 'a'.repeat(33),
                       'a-b-9', 'a/../b', 'a\n']) {
    await run('agent ' + agent, { agentname: agent });
  }
  await run('no pattern', null,
            { 'spiffe.httpChallengeAllowedDnsPatterns': '' });
  await run('several patterns', null,
            { 'spiffe.httpChallengeAllowedDnsPatterns': ['x', 'example'] });
  const T = 'spiffe.httpChallengeTofu';
  await run('no TOFU with high ports', null, { [T]: false });
  await run('no TOFU, a low required port', null, { [T]: false,
    'spiffe.httpChallengeRequiredPort': 80 });
  await run('no TOFU, a high required port', null, { [T]: false,
    'spiffe.httpChallengeRequiredPort': 8080 });
  await run('no TOFU, low ports', null, { [T]: false,
    'spiffe.httpChallengeAllowNonRootPorts': false });
  const IP = { 'spiffe.httpChallengeVerifyClientIp': true };
  const at = { lookup: { host: HOST, addresses: ['192.0.2.1', '192.0.2.7'] } };
  await run('from the host', null, IP, at);
  await run('from elsewhere', null, IP, Object.assign({ clientIp: '192.0.2.9' },
                                                      at));
  await run('from no address', null, IP, Object.assign({ clientIp: '' }, at));
  await run('a host nobody resolves', null, IP);
  for (const text of ['', 'null', '[]', '{}', 'x']) {
    await run('the payload ' + text, text);
  }
}

// --- k8s_psat --------------------------------------------------------------

async function k8sCases(kit, fs, dir) {
  const Class = kit.at('spiffe/spiffe_attestor_k8s_psat').K8sPsatAttestor;
  const files = { [dir + '/ca.crt']: 'THE CA\n',
                  [dir + '/token']: ' reviewer-token\n' };
  Object.keys(files).forEach(function (file) {
    fs.writeFileSync(file, files[file]);
  });
  const cluster = { serviceAccountAllowList: ['spire:spire-agent'],
    apiServer: 'https://api.example:6443//', caFile: dir + '/ca.crt',
    tokenFile: dir + '/token', allowedNodeLabelKeys: ['zone', 'absent'],
    allowedPodLabelKeys: ['app'] };
  const review = { authenticated: true, audiences: ['spire-server'],
    user: { username: 'system:serviceaccount:spire:spire-agent',
      extra: { 'authentication.kubernetes.io/pod-name': ['agent-x'],
               'authentication.kubernetes.io/pod-uid': ['uid-1'] } } };
  const pod = { metadata: { uid: 'uid-1', labels: { app: 'spire', x: 'y' } },
                spec: { nodeName: 'node a' }, status: { hostIP: '10.0.0.7' } };
  const node = { metadata: { uid: 'node-uid-a', labels: { zone: 'z1' } } };
  const run = function (name, o, over, data) {
    const got = Object.assign({ review: review, pod: pod, node: node }, o);
    const settings = typeof over === 'string' ? over
      : JSON.stringify({ prod: Object.assign({}, cluster, over || {}) });
    return kit.run('k8s_psat', Class, name, {
      settings: { 'spiffe.k8sPsatClusters': settings }, files: files,
      env: got.env || {},
      deps: function () {
        return { env: got.env || {} };
      },
      payload: typeof data === 'string' ? data
        : JSON.stringify(Object.assign({ cluster: 'prod', token: 'a-token' },
                                       data || {})),
      outbound: function (url) {
        const one = /tokenreviews$/.test(url) ? got.review === undefined ? {}
          : { status: got.review } : /\/pods\//.test(url) ? got.pod : got.node;
        return typeof one === 'string' ? { body: one }
          : one && one.why ? one : { body: JSON.stringify(one) };
      } });
  };
  const changed = function (o) {
    return { review: Object.assign({}, review, o) };
  };
  const user = function (o) {
    return changed({ user: Object.assign({}, review.user, o) });
  };
  const extra = function (o) {
    return user({ extra: Object.assign({}, review.user.extra, o) });
  };
  await run('a pod\'s token');
  await run('named by its pod', {}, { usePodUidForAgentId: true });
  await run('another audience asked', changed({ audiences: ['x'] }),
            { audience: ['x', 'y'] });
  await run('no audience asked', {}, { audience: [] });
  await run('an audience that is no list', {}, { audience: 'x' });
  await run('for another audience', changed({ audiences: ['kube'] }));
  await run('no audience answered', changed({ audiences: undefined }));
  await run('not authenticated', changed({ authenticated: false }));
  await run('an error', changed({ error: 'token expired' }));
  await run('no status', { review: undefined });
  await run('an account not allowed', user({
    username: 'system:serviceaccount:default:nobody' }));
  for (const username of ['admin', 'a:b:c:d:e', 'a:b::d', 'a:b:c:', undefined,
                          'x:y:spire:spire-agent']) {
    await run('the user name ' + username, user({ username: username }));
  }
  const NAME = 'authentication.kubernetes.io/pod-name';
  const UID = 'authentication.kubernetes.io/pod-uid';
  await run('no pod name', extra({ [NAME]: undefined }));
  await run('two pod names', extra({ [NAME]: ['a', 'b'] }));
  await run('an empty pod name', extra({ [NAME]: [''] }));
  await run('no pod UID', extra({ [UID]: [] }));
  await run('a strange pod name', extra({ [NAME]: ['a/../b?c#é'] }));
  await run('the pod of another day', extra({ [UID]: ['uid-old'] }));
  await run('a pod with no UID', { pod: {} });
  await run('no node UID', { node: { metadata: {} } });
  await run('no labels', { node: { metadata: { uid: 'n' } } });
  await run('a node that makes no id', { node: { metadata: { uid: 'n/ü' } } });
  await run('the review refused', { review: undefined, pod: null,
    node: null });
  await run('no pod to be had', { pod: { why: 'HTTP 404' } });
  await run('no node to be had', { node: { why: 'HTTP 403' } });
  await run('a pod that is not JSON', { pod: '<html>' });
  const env = { KUBERNETES_SERVICE_HOST: '10.0.0.1' };
  await run('outside a cluster', {}, { apiServer: '' });
  await run('in a cluster', { env: env }, { apiServer: '' });
  await run('in a cluster over IPv6', { env: { KUBERNETES_SERVICE_HOST:
    'fd00::1', KUBERNETES_SERVICE_PORT: '6443' } }, { apiServer: '' });
  await run('no token file', {}, { tokenFile: '' });
  await run('no allowed account', {}, { serviceAccountAllowList: [] });
  for (const text of ['', '  ', '[]', '7', '{}', '{"prod":null}']) {
    await run('the clusters ' + text, {}, text);
  }
  await run('another cluster', {}, null, { cluster: 'staging' });
  await run('a cluster called constructor', {}, null,
            { cluster: 'constructor' });
  await run('no cluster', {}, null, { cluster: '' });
  await run('no token', {}, null, { token: undefined });
  for (const text of ['', 'null', 'x', '[]']) {
    await run('the payload ' + text, {}, null, text);
  }
}

// --- the clouds ------------------------------------------------------------

// A CMS SignedData with its content attached.
async function signedData(at, content, certDer, privateKey, embed) {
  const pkijs = require(at.resolve('pkijs'));
  const asn1js = require(at.resolve('asn1js'));
  const cert = pkijs.Certificate.fromBER(new Uint8Array(certDer));
  const key = await nodeCrypto.webcrypto.subtle.importKey('pkcs8',
    privateKey.export({ type: 'pkcs8', format: 'der' }),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const signed = new pkijs.SignedData({
    version: 1,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: '1.2.840.113549.1.7.1',
      eContent: new asn1js.OctetString({ valueHex: new Uint8Array(
        Buffer.from(content)) }) }),
    signerInfos: [new pkijs.SignerInfo({ version: 1,
      sid: new pkijs.IssuerAndSerialNumber({ issuer: cert.issuer,
        serialNumber: cert.serialNumber }) })],
    certificates: embed ? [cert] : [] });
  await signed.sign(key, 0, 'SHA-256');
  return Buffer.from(new pkijs.ContentInfo({
    contentType: '1.2.840.113549.1.7.2', content: signed.toSchema(true) })
    .toSchema().toBER(false));
}

function loader(fakes) {
  return function (pkg) {
    if (!fakes[pkg]) throw new Error('Cannot find module \'' + pkg + '\'');
    return fakes[pkg];
  };
}

function fakeAws(cloud, calls) {
  const commands = function (names) {
    const out = {};
    names.forEach(function (name) {
      out[name + 'Command'] = class {
        constructor(input) {
          this.input = input;
          this.name = name;
        }
      };
    });
    return out;
  };
  const fail = function (what) {
    if (what && cloud.fail === what) throw new Error('AccessDenied');
  };
  const client = function (name, answer) {
    return { [name]: class {
      constructor(options) {
        this.at = [options.region, (options.credentials || {}).assumed || '',
                   options.endpoint || ''];
      }
      async send(cmd) {
        const found = answer(cmd.name, cmd.input);
        if (found.call) calls.push(found.call.concat(this.at));
        fail(found.call ? found.call[0] : '');
        return found.answer;
      }
    } };
  };
  return {
    '@aws-sdk/client-ec2': Object.assign(client('EC2Client',
      function (name, input) {
        return { call: ['instances', input.InstanceIds[0]],
                 answer: { Reservations: cloud.reservations.map(
                   function (instances) {
                     return { Instances: instances };
                   }) } };
      }), commands(['DescribeInstances'])),
    '@aws-sdk/client-iam': Object.assign(client('IAMClient',
      function (name, input) {
        return { call: ['profile', input.InstanceProfileName],
                 answer: { InstanceProfile: { Roles: cloud.roles.map(
                   function (arn) {
                     return { Arn: arn };
                   }) } } };
      }), commands(['GetInstanceProfile'])),
    '@aws-sdk/client-organizations': Object.assign(
      client('OrganizationsClient', function () {
        return { call: ['accounts', ''],
                 answer: { Accounts: cloud.accounts } };
      }), commands(['ListAccounts'])),
    '@aws-sdk/client-eks': Object.assign(client('EKSClient',
      function (name, input) {
        return name === 'ListNodegroups'
          ? { call: ['eks', input.clusterName],
              answer: { nodegroups: ['g'] } }
          : { answer: { nodegroup: { resources: { autoScalingGroups: [
            { name: 'a' }] } } } };
      }), commands(['ListNodegroups', 'DescribeNodegroup'])),
    '@aws-sdk/client-auto-scaling': Object.assign(
      client('AutoScalingClient', function () {
        return { answer: { AutoScalingGroups: [{ Instances: cloud.eks.map(
          function (id) {
            return { InstanceId: id };
          }) }] } };
      }), commands(['DescribeAutoScalingGroups'])),
    '@aws-sdk/credential-providers': { fromTemporaryCredentials: function (o) {
      return { assumed: o.params.RoleArn };
    } }
  };
}

async function awsCases(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_aws_iid').AwsIidAttestor;
  const signer = await kit.authority('AWS test region', 'sha256-rsa');
  const at0 = new Date();
  const ms = function (seconds) {
    return new Date(at0.getTime() + seconds * 1000);
  };
  const instance = function (o) {
    return Object.assign({ InstanceId: 'i-1',
      Tags: [{ Key: 'role', Value: 'web' }, { Key: 'Zed', Value: 'é' }],
      SecurityGroups: [{ GroupId: 'sg-1', GroupName: 'web-sg' }],
      IamInstanceProfile: { Arn: 'arn:aws:iam::111122223333:' +
                                 'instance-profile/path/web-profile' },
      NetworkInterfaces: [{ Attachment: { DeviceIndex: 1, AttachTime: at0 } },
        { Attachment: { DeviceIndex: 0, AttachTime: at0 } }],
      RootDeviceType: 'ebs', RootDeviceName: '/dev/xvda',
      BlockDeviceMappings: [{ DeviceName: '/dev/xvdb', Ebs: {
        AttachTime: ms(-9000) } }, { DeviceName: '/dev/xvda',
                                     Ebs: { AttachTime: at0 } }] }, o);
  };
  const attached = function (seconds) {
    return { reservations: [[instance({ BlockDeviceMappings: [
      { DeviceName: '/dev/xvda', Ebs: { AttachTime: ms(seconds) } }] })]] };
  };
  const cloudOf = function (o) {
    return Object.assign({ reservations: [[instance()]], eks: ['i-1'],
      roles: ['arn:aws:iam::111122223333:role/web-role', ''],
      accounts: [{ Id: '111122223333', Status: 'ACTIVE' },
                 { Id: '444455556666', Status: 'SUSPENDED' }], fail: '' }, o);
  };
  const doc = function (o) {
    return JSON.stringify(Object.assign({ accountId: '111122223333',
      region: 'us-test-1', instanceId: 'i-1', imageId: 'ami-1',
      availabilityZone: 'us-test-1a' }, o || {}));
  };
  const signs = async function (document, form) {
    return JSON.stringify(form === 'rsa1024'
      ? { document: document, signature: b64(nodeCrypto.sign('sha256',
          Buffer.from(document), signer.pair.privateKey)) }
      : { document: document, rsa2048: b64(await signedData(kit.at, document,
          signer.der, signer.pair.privateKey, false)) });
  };
  const run = async function (name, o, settings, payload, more) {
    const extra = more || {};
    const cloud = cloudOf(o);
    return kit.run('aws_iid', Class, name, Object.assign({
      settings: settings || {}, payload: payload === undefined
        ? await signs(doc()) : payload, cloud: cloud,
      trust: { aws: extra.noRegion ? null : b64(signer.der) },
      deps: function (record) {
        return { load: loader(extra.noCloud ? {}
                                : fakeAws(cloud, record.cloudCalls)),
          pki: Object.assign({}, kit.pki, { awsIidCertificate: function () {
            return extra.noRegion ? null
              : kit.pki.certificateFromDer(signer.der);
          } }) };
      } }, extra));
  };
  await run('an instance');
  await run('an RSA-1024 form', {}, null, await signs(doc(), 'rsa1024'));
  const other = JSON.parse(await signs(doc()));
  other.document = doc({ imageId: 'ami-2' });
  await run('another document', {}, null, JSON.stringify(other));
  const other2 = JSON.parse(await signs(doc(), 'rsa1024'));
  other2.document += ' ';
  await run('another document, RSA-1024', {}, null, JSON.stringify(other2));
  await run('a signature in lines', {}, null, JSON.stringify({
    document: doc(), rsa2048: JSON.parse(await signs(doc())).rsa2048
      .replace(/(.{64})/g, '$1\n') }));
  for (const data of [{ document: doc() }, { document: doc(), rsa2048: 'AA' },
                      { document: doc(), signature: 'AA' }, { document: '7' },
                      { document: '' }, {}]) {
    await run('the data ' + JSON.stringify(data), {}, null,
              JSON.stringify(data));
  }
  for (const text of ['', 'null', 'x']) {
    await run('the payload ' + text, {}, null, text);
  }
  await run('an unknown region', {}, null, undefined, { noRegion: true });
  await run('a document with nothing in it', {}, null, await signs('{}'));
  for (const seconds of [60, -60, 61, -61, -9000]) {
    await run('a root device ' + seconds + ' s apart', attached(seconds));
  }
  await run('trusted all the same', attached(-9000),
            { 'spiffe.awsIidLocalValidAccountIds': 'x,111122223333' });
  await run('not checked', attached(-9000),
            { 'spiffe.awsIidSkipBlockDevice': true });
  await run('an instance store', { reservations: [[instance({
    RootDeviceType: 'instance-store', BlockDeviceMappings: [] })]] });
  await run('no first interface', { reservations: [[instance({
    NetworkInterfaces: [] })]] });
  await run('no root device', { reservations: [[instance({
    RootDeviceName: '/dev/sda' })]] });
  await run('a root device that is no volume', { reservations: [[instance({
    BlockDeviceMappings: [{ DeviceName: '/dev/xvda' }] })]] });
  await run('no reservation', { reservations: [] });
  await run('no instance', { reservations: [[]] });
  await run('no instance and no check', { reservations: [] },
            { 'spiffe.awsIidSkipBlockDevice': true });
  const T = 'spiffe.awsIidAgentPathTemplate';
  await run('no instance for the tags', { reservations: [] }, {
    'spiffe.awsIidSkipBlockDevice': true, [T]: '/{{ .Tags.role }}' });
  for (const text of ['/{{ .Tags.role }}/{{ .InstanceID }}', '/{{ .Tags.no }}',
                      '/{{ .Tags.Zed }}', '/x{{ .TrustDomain }}', '{{']) {
    await run('the template ' + text, {}, { [T]: text });
  }
  await run('two reservations', { reservations: [[instance()], [instance({
    Tags: [{ Key: 'a', Value: 'b' }], SecurityGroups: [],
    IamInstanceProfile: undefined })]] });
  await run('no profile selectors', {},
            { 'spiffe.awsIidDisableInstanceProfileSelectors': true });
  for (const arn of ['arn:aws:iam::1:role/x', 'nonsense',
                     'arn:aws:iam::1:instance-profile/',
                     'arn:aws:iam::1:instance-profile:p',
                     'arn:aws:iam::1:instance-profile/a:b/c']) {
    await run('the profile ' + arn, { reservations: [[instance({
      IamInstanceProfile: { Arn: arn } })]] });
  }
  await run('EC2 refuses', { fail: 'instances' });
  await run('IAM refuses', { fail: 'profile' });
  await run('an assumed role elsewhere', {}, {
    'spiffe.awsIidAssumeRole': 'spire', 'spiffe.awsIidPartition': 'aws-cn',
    'spiffe.awsIidEndpoint': 'https://aws.test' });
  const O = 'spiffe.awsIidVerifyOrganization';
  const org = { managementAccountId: '999900001111', assumeOrgRole: 'org' };
  const orgs = function (o) {
    return { [O]: JSON.stringify(Object.assign({}, org, o || {})) };
  };
  await run('of the organization', {}, orgs());
  await run('of the organization, another region', {},
            orgs({ managementAccountRegion: 'eu-west-1' }));
  await run('a suspended account', {}, orgs(), await signs(doc({
    accountId: '444455556666' })));
  await run('of no organization', {}, orgs(), await signs(doc({
    accountId: '777788889999' })));
  await run('the organization cannot be asked', { fail: 'accounts' }, orgs());
  await run('a listed account', {},
            { [O]: '{"accountList":["111122223333"]}' });
  await run('an account not listed', {},
            { [O]: '{"accountList":["999999999999"]}' });
  for (const text of ['{', '{}', '{"accountList":["12"]}',
                      '{"accountList":["111122223333"],"assumeOrgRole":"x"}',
                      '{"accountList":["111122223333"],"orgAccountMapTtl":59}',
                      '{"accountList":["111122223333"],"orgAccountMapTtl":60}',
                      '{"accountList":[111122223333]}',
                      '{"managementAccountId":"1"}']) {
    await run('the organization ' + text, {}, { [O]: text });
  }
  const E = { 'spiffe.awsIidEksClusterNames': 'one' };
  await run('of the cluster', {}, E);
  await run('of no cluster', { eks: ['i-2'] }, E);
  await run('the cluster cannot be asked', { fail: 'eks' }, E);
  await run('no SDK', {}, null, undefined, { noCloud: true });
}

async function gcpCases(kit, fs, dir) {
  const Class = kit.at('spiffe/spiffe_attestor_gcp_iit').GcpIitAttestor;
  const jwt = require(kit.at.resolve('jsonwebtoken'));
  const google = await kit.authority('Google test', 'sha256-rsa');
  const second = await kit.authority('Google next', 'sha256-rsa');
  const certs = { 'kid-1': google.pem, 'kid-2': second.pem };
  const engine = { project_id: 'proj-a', project_number: 42,
    zone: 'us-central1-a', instance_id: '123', instance_name: 'vm-a',
    instance_creation_timestamp: 1 };
  const now = Math.floor(Date.now() / 1000);
  const token = function (claims, o) {
    const opts = Object.assign({ by: google, kid: 'kid-1' }, o || {});
    const all = Object.assign({ aud: 'spire-gcp-node-attestor', iat: now,
      exp: now + 300, email: 'sa@proj-a.iam.gserviceaccount.com',
      google: { compute_engine: engine } }, claims || {});
    Object.keys(all).forEach(function (key) {
      if (all[key] === undefined) delete all[key];
    });
    return jwt.sign(JSON.stringify(all), opts.by.key, Object.assign(
      { algorithm: opts.alg || 'RS256' },
      opts.kid ? { keyid: opts.kid } : {}));
  };
  const files = { [dir + '/key.json']: '{"type":"service_account"}',
                  [dir + '/key.txt']: '["not a key"]' };
  Object.keys(files).forEach(function (file) {
    fs.writeFileSync(file, files[file]);
  });
  const instance = { tags: { items: ['http-server'] },
    labels: { env: 'prod', secret: 'x' }, metadata: { items: [
      { key: 'team', value: 'id' }, { key: 'other', value: 'y' },
      { key: 'none' }, { key: 'long', value: 'é'.repeat(65) }] } };
  const run = function (name, payload, settings, o) {
    const opts = o || {};
    return kit.run('gcp_iit', Class, name, Object.assign({
      settings: Object.assign({ 'spiffe.gcpIitProjectIdAllowList':
        'proj-a,proj-b' }, settings || {}), files: files,
      payload: payload === undefined ? token() : payload,
      cloud: { instance: opts.instance || instance, fail: !!opts.fail },
      outbound: function () {
        return opts.certs === undefined ? { body: JSON.stringify(certs) }
                                        : opts.certs;
      },
      deps: function (record) {
        return { load: loader(opts.noCloud ? {} : { '@google-cloud/compute': {
          InstancesClient: class {
            constructor(options) {
              this.options = options;
            }
            async get(asked) {
              record.cloudCalls.push([this.options.credentials || null,
                                      asked.project || '', asked.zone || '',
                                      asked.instance || '']);
              if (opts.fail) throw new Error('403');
              return [opts.instance || instance];
            }
          } } }) };
      } }, opts));
  };
  await run('an instance');
  await run('white space around it', ' ' + token() + '\n');
  await run('the second key', token(null, { by: second, kid: 'kid-2' }));
  await run('a key not named', token(null, { by: second, kid: undefined }));
  await run('an unknown key id', token(null, { by: second, kid: 'x' }));
  await run('the wrong key', token(null, { by: second }));
  await run('PS256', token(null, { alg: 'PS256' }));
  await run('expired', token({ exp: now - 61 }));
  await run('just expired', token({ exp: now - 30 }));
  await run('not yet valid', token({ nbf: now + 120 }));
  await run('issued in the future', token({ iat: now + 120 }));
  await run('issued soon', token({ iat: now + 30 }));
  await run('another audience', token({ aud: 'x' }));
  await run('no audience', token({ aud: undefined }));
  await run('two audiences', token({ aud: ['x',
                                           'spire-gcp-node-attestor'] }));
  await run('another project', token({ google: { compute_engine:
    Object.assign({}, engine, { project_id: 'proj-z' }) } }));
  await run('no project', token({ google: undefined }));
  await run('no email', token({ email: undefined }));
  const good = token();
  for (const text of ['', 'x', 'a.b.c', good + '.x', good.slice(0, -4),
                      good.split('.').slice(0, 2).join('.')]) {
    await run('the token ' + text.length, text);
  }
  await run('an instance that makes no id', token({ google: { compute_engine:
    Object.assign({}, engine, { instance_id: 'ü' }) } }));
  await run('no project allowed', undefined,
            { 'spiffe.gcpIitProjectIdAllowList': '' });
  const T = 'spiffe.gcpIitAgentPathTemplate';
  for (const text of ['/{{ .ServiceAccount }}',
                      '/{{ .ProjectNumber }}/{{ .Zone }}/{{ .InstanceName }}',
                      '/{{ .InstanceCreationTimestamp }}', '{{']) {
    await run('the template ' + text, undefined, { [T]: text });
  }
  await run('no certificate to be had', undefined, null,
            { certs: { why: 'HTTP 500' } });
  await run('no certificates', undefined, null, { certs: { body: '{}' } });
  await run('certificates that are none', undefined, null,
            { certs: { body: '{"kid-1":"x"}' } });
  const M = { 'spiffe.gcpIitUseInstanceMetadata': true,
    'spiffe.gcpIitAllowedLabelKeys': 'env,absent',
    'spiffe.gcpIitAllowedMetadataKeys': 'team,none' };
  await run('with its metadata', undefined, M);
  await run('with metadata too long', undefined, Object.assign({}, M, {
    'spiffe.gcpIitAllowedMetadataKeys': 'long',
    'spiffe.gcpIitMaxMetadataValueSize': 64 }));
  await run('with metadata just short enough', undefined, Object.assign({}, M, {
    'spiffe.gcpIitAllowedMetadataKeys': 'long',
    'spiffe.gcpIitMaxMetadataValueSize': 65 }));
  await run('with no metadata', undefined, M, { instance: {} });
  await run('Compute Engine refuses', undefined, M, { fail: true });
  const F = 'spiffe.gcpIitServiceAccountFile';
  await run('with a key file', undefined, Object.assign({
    [F]: dir + '/key.json' }, M));
  await run('with a file that is no key', undefined, Object.assign({
    [F]: dir + '/key.txt' }, M));
  await run('no SDK', undefined, M, { noCloud: true });
  await run('no SDK and none needed', undefined, null, { noCloud: true });
}

async function azureCases(kit, fs, dir) {
  const Class = kit.at('spiffe/spiffe_attestor_azure_imds').AzureImdsAttestor;
  const root = await kit.authority('Azure test root', 'sha256-rsa');
  const middle = await kit.authority('Azure test issuing', 'sha256-rsa', root);
  const stray = await kit.authority('elsewhere', 'sha256-rsa');
  const pair = rsa();
  const URL_OF = 'http://www.microsoft.com/pkiops/certs/test-issuing.crt';
  const signer = function (names, url, by) {
    const more = { subjectAltName: { present: true, critical: false,
      names: names.map(function (dns) {
        return { kind: 'dns', value: dns };
      }) } };
    if (url) {
      more.authorityInfoAccess = { present: true, critical: false, entries: [
        { method: 'ocsp', url: 'http://ocsp.example/' },
        { method: 'caIssuers', url: url }] };
    }
    return kit.issue('CN=signer', pemOf(pair.publicKey), by || middle,
                     'digital-signature', more);
  };
  const normal = await signer(['x.example', 'test.metadata.azure.com'],
                              URL_OF);
  const VM = '0a1b2c3d-1111-2222-3333-444455556666';
  const DOMAIN = 'contoso.onmicrosoft.com';
  const TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47';
  const machine = { id: '/subscriptions/sub-1/resourceGroups/rg1/providers/' +
    'Microsoft.Compute/virtualMachines/vm1', name: 'vm1', location: 'eastus',
    resourceGroup: 'rg1', tags: { tier: 'front', hidden: 'z' } };
  const nics = [{ name: 'nic1', resourceGroup: 'rg1', securityGroup: {
    resourceGroup: 'rg1', name: 'nsg1' }, subnets: [
      { vnet: 'vnet1', name: 'default' }, { vnet: 'vnet1', name: 'b' }] },
  { name: 'nic2', securityGroup: { resourceGroup: '', name: '' },
    subnets: [] }];
  const NET = '/subscriptions/s/resourceGroups/rg2/providers/' +
              'Microsoft.Network/';
  const scale = [{ vmId: 'other' }, { vmId: VM, name: 'vmss_1',
    location: 'westus', tags: { tier: 'back' }, networkProfileConfiguration: {
      networkInterfaceConfigurations: [{ name: 'n', networkSecurityGroup: {
        id: NET + 'networkSecurityGroups/nsg2' }, ipConfigurations: [
          { subnet: { id: NET + 'virtualNetworks/v2/subnets/s2' } },
          { subnet: { id: 'x' } }, {}] }, { name: 'bare' }] } }];
  const run = function (name, o, settings, more) {
    const opts = Object.assign({ signer: normal, content: {}, metadata: {},
      machines: [machine], nics: nics, scale: scale, sets: [
        { name: 'set1', resourceGroup: 'rg2' }] }, o || {});
    const extra = more || {};
    const cloud = { machines: opts.machines, nics: opts.nics,
                    scale: opts.scale, sets: opts.sets, fail: !!opts.fail };
    const tenants = Object.assign({ allowedVmTags: ['tier', 'absent'],
      restrictToSubscriptions: [' sub-1 '] }, opts.tenant || {});
    return kit.run('azure_imds', Class, name, Object.assign({
      settings: Object.assign({ 'spiffe.azureImdsTenants': JSON.stringify({
        [DOMAIN]: tenants }) }, settings || {}),
      payload: '', cloud: cloud, trust: { azureRoots: [b64(root.der)] },
      answer: async function (bytes, record) {
        const nonce = bytes.toString('utf8');
        record.randomText = nonce;
        if (opts.raw !== undefined) return Buffer.from(opts.raw);
        const content = opts.text !== undefined ? opts.text
          : JSON.stringify(Object.assign({ vmId: VM, subscriptionId: 'sub-1',
                                           nonce: nonce }, opts.content));
        const sig = await signedData(kit.at, content,
          Buffer.from(opts.signer.der), pair.privateKey, !opts.bare);
        if (opts.tamper) sig[sig.length - 1] ^= 1;
        return Buffer.from(JSON.stringify({ document: { encoding: 'pkcs7',
          signature: b64(sig) }, metadata: Object.assign({
          agentDomain: DOMAIN }, opts.metadata) }));
      },
      outbound: function (url) {
        if (/openid-configuration$/.test(url)) {
          return opts.discovery || { body: JSON.stringify({ issuer:
            'https://sts.windows.net/' + TENANT + '/' }) };
        }
        return opts.middle || { body: middle.der };
      },
      deps: function (record) {
        const fail = function () {
          if (opts.fail) throw new Error('AuthorizationFailed');
        };
        const who = function (cred) {
          return [cred.tenant, cred.app || '', cred.path || ''];
        };
        return {
          pki: Object.assign({}, kit.pki, { azureImdsRoots: function () {
            return [kit.pki.certificateFromDer(root.der)];
          } }),
          load: loader(extra.noCloud ? {} : {
            '@azure/identity': {
              DefaultAzureCredential: class {
                constructor(options) {
                  this.tenant = options.tenantId;
                }
              },
              ClientAssertionCredential: class {
                constructor(tenant, app) {
                  this.tenant = tenant;
                  this.app = app;
                  this.path = JSON.parse(record.tenantsText)[DOMAIN]
                    .tokenAuth.tokenPath;
                }
              } },
            '@azure/arm-resourcegraph': { ResourceGraphClient: class {
              constructor(cred) {
                this.cred = cred;
              }
              async resources(q) {
                record.cloudCalls.push(who(this.cred).concat([q.query,
                  q.subscriptions[0]]));
                fail();
                const rows = /scalesets'/.test(q.query) ? cloud.sets
                  : /virtualmachines'/.test(q.query) ? cloud.machines
                    : cloud.nics;
                return { totalRecords: rows.length, data: rows };
              }
            } },
            '@azure/arm-compute': { ComputeManagementClient: class {
              constructor(cred, subscription) {
                this.virtualMachineScaleSetVMs = {
                  list: async function* (group, set) {
                    record.cloudCalls.push(who(cred).concat([group, set,
                                                             subscription]));
                    yield* cloud.scale;
                  } };
              }
            } } }) };
      } }, extra));
  };
  // The credential's file is told only to a function Node calls when it
  // signs in, so the fake reads it from the configuration.
  const plain = Kit.prototype.run;
  kit.run = function (type, C, name, one) {
    const deps = one.deps;
    one.deps = function (record) {
      record.tenantsText = one.settings['spiffe.azureImdsTenants'];
      return deps(record);
    };
    return plain.call(kit, type, C, name, one);
  };
  await run('a machine');
  await run('its tenant id given', { tenant: { tenantId: 't-1' } });
  await run('its own application', { tenant: { tokenAuth: {
    tokenPath: dir + '/assertion', appId: 'app-1' } } });
  await run('any subscription', { tenant: { restrictToSubscriptions: [] },
                                  content: { subscriptionId: 'sub-9' } });
  await run('another subscription', { content: { subscriptionId: 'sub-9' } });
  await run('another tenant', { metadata: { agentDomain: 'x.example' } });
  await run('a tenant called constructor',
            { metadata: { agentDomain: 'constructor' } });
  await run('another nonce', { content: { nonce: 'x' } });
  await run('no nonce', { content: { nonce: undefined } });
  await run('no VM id', { content: { vmId: undefined } });
  await run('no subscription', { content: { subscriptionId: '' } });
  for (const id of ['x', VM + '\n', VM.toUpperCase(), VM + '\' or 1',
                    VM.replace(/-/g, '')]) {
    await run('the VM id ' + id, { content: { vmId: id } });
  }
  for (const text of ['null', '7', '{', '[]']) {
    await run('the content ' + text, { text: text });
  }
  await run('a changed signature', { tamper: true });
  await run('no certificate in it', { bare: true });
  for (const raw of ['', 'null', '{}', '{"document":{}}',
                     '{"document":{"signature":"AAAA"}}']) {
    await run('the response ' + raw, { raw: raw });
  }
  await run('another domain', { signer: await signer(['evil.example'],
                                                     URL_OF) });
  await run('a domain that ends alike', { signer: await signer(
    ['evilmetadata.azure.com'], URL_OF) });
  await run('the domain itself', { signer: await signer(['metadata.azure.com'],
                                                        URL_OF) });
  for (const url of ['http://evil.example/x.crt', 'http://www.microsoft.com' +
                     ':8080/x', 'http://www.microsoft.com:80/x', 'nonsense',
                     'http://www.microsoft.com@evil.example/x',
                     'https://WWW.microsoft.com/x']) {
    await run('the issuer at ' + url, { signer: await signer(
      ['metadata.azure.com'], url) });
  }
  await run('no issuer\'s address', { signer: await signer(
    ['metadata.azure.com'], '') });
  await run('from another root', { signer: await signer(
    ['metadata.azure.com'], URL_OF, stray), middle: { body: stray.der } });
  await run('the issuer in PEM', { middle: { body: middle.pem } });
  await run('no issuer to be had', { middle: { why: 'HTTP 404' } });
  await run('an issuer that is no certificate', { middle: { body: 'x' } });
  await run('the tenant cannot be asked', { discovery: { why: 'HTTP 400' } });
  for (const text of ['{}', 'x', '{"issuer":"https://sts.windows.net/a/b/"}',
                      '{"issuer":"https://evil.example/a/"}',
                      '{"issuer":"https://sts.windows.net//"}']) {
    await run('the discovery ' + text, { discovery: { body: text } });
  }
  await run('no machine', { machines: [] });
  await run('two machines', { machines: [machine, machine] });
  await run('a machine with nothing', { machines: [{ id: 'x' }], nics: [] });
  await run('Azure refuses', { fail: true });
  const set = function (name, o) {
    return Object.assign({ metadata: { vmssName: name } }, o || {});
  };
  await run('of a scale set', set('set1'));
  await run('of a scale set nobody has', set('set1', { sets: [] }));
  await run('of a scale set without it', set('set1', { scale: [] }));
  for (const name of ['a'.repeat(64), 'a'.repeat(65), 'a b', '-a', 'a-', 'a_',
                      '_a', 'x\' or 1 == 1', 'a\n', 7, 'a.']) {
    await run('the scale set ' + name, set(name, { sets: [] }));
  }
  const T = 'spiffe.azureImdsAgentPathTemplate';
  for (const text of ['/{{ .TenantID }}/{{ .Nonce }}', '/{{ .No }}', '{{']) {
    await run('the template ' + text, {}, { [T]: text });
  }
  for (const text of ['', '{}', '[]', 'null', '{"a":{"tokenAuth":{}}}',
                      '{"a":{"restrictToSubscriptions":[" "]}}']) {
    await run('the tenants ' + text, {}, { 'spiffe.azureImdsTenants': text });
  }
  await run('no SDK', {}, null, { noCloud: true });
  kit.run = plain;
}

// --- join tokens -----------------------------------------------------------

async function tokenVectors(kit) {
  const Class = kit.at('spiffe/spiffe_attestor_join_token').JoinTokenAttestor;
  const now = Math.floor(Date.now() / 1000);
  const out = [];
  const keyOf = function (token) {
    return kit.stsCrypto.digest('sha256', String(token || ''), 'base64url');
  };
  const one = async function (name, presented, held, claim) {
    const tokens = new Map();
    const asked = [];
    Object.keys(held).forEach(function (token) {
      tokens.set(keyOf(token), held[token]);
    });
    const attestor = new Class({
      log: kit.at('common/helpers').log, crypto: kit.stsCrypto,
      spiffeId: kit.at('spiffe/spiffe_id'), rpc: kit.at('spiffe/spiffe_grpc'),
      tokens: tokens, keyOf: keyOf, nowSec: function () {
        return now;
      },
      errorCodes: { mark: function (call, code) {
        call.marked = code;
      }, tag: kit.codes.tag },
      claims: { claim: async function (o) {
        asked.push([o.scope, o.value, o.ttlMs]);
        return claim || { ok: true, handle: 'h' };
      }, release: function () {
        asked.push(['release']);
      } } });
    const call = {};
    const row = { name: name, now: now, payload: b64(presented), held: {},
                  claim: claim ? claim.reason || claim.why : '' };
    Object.keys(held).forEach(function (token) {
      row.held[keyOf(token)] = held[token].expiresAt || 0;
    });
    try {
      const got = await attestor.attest({ call: call, trustDomain: TD,
        payload: Buffer.from(presented), clientIp: '', challenge: null });
      row.result = { ok: true, agentId: got.agentId,
        selectors: got.selectors.map(function (s) {
          return s.type + ':' + s.value;
        }), canReattest: got.canReattest, method: got.method,
        note: got.note };
    } catch (e) {
      row.result = { ok: false, code: call.marked, status: e.code,
                     message: e.details || e.message };
    }
    row.asked = asked;
    row.left = Array.from(tokens.keys());
    out.push(row);
  };
  const held = { abc: { expiresAt: now + 60 }, old: { expiresAt: now - 1 },
                 edge: { expiresAt: now }, ever: {} };
  for (const token of ['abc', ' abc\n', 'old', 'edge', 'ever', 'ABC', '', ' ',
                       'nobody', '\u00e9']) {
    await one('the token ' + token, token, Object.assign({}, held));
  }
  await one('bytes that are no text', Buffer.from([0xff, 0xfe]), held);
  await one('claimed by somebody', 'abc', held, { ok: false, reason: 'used' });
  await one('no store', 'abc', held, { ok: false, why: 'the store is gone' });
  return out;
}

// --- a workload's container ------------------------------------------------

function cgroupVectors(at, fs, dir) {
  const Class = at('spiffe/spiffe_workload_attestation').WorkloadAttestation;
  const table = new Class(Class.defaultDeps());
  const id = 'a1'.repeat(32);
  const id2 = 'B2'.repeat(32);
  const uid = '2c48913c-b29f-11e7-9350-020968147796';
  const uid2 = '3c48913c-b29f-11e7-9350-020968147796';
  const texts = [
    '', '0::/\n', '0::/user.slice/user-1000.slice\n',
    '12:pids:/docker/' + id + '\n11:memory:/docker/' + id + '\n',
    '1:a:/docker/' + id + '\n2:b:/docker/' + id2 + '\n',
    '1:a:/docker/' + id + '\n2:b:/user.slice\n',
    '0::/kubepods/burstable/pod' + uid + '/' + id + '\n',
    '0::/kubepods.slice/kubepods-pod' + uid.replace(/-/g, '_') +
      '.slice/cri-containerd-' + id + '.scope\n',
    '0::/kubepods/pod' + uid + '/' + id + '/system.slice/x.service\n',
    '1:a:/pod' + uid + '/' + id + '\n2:b:/pod' + uid2 + '/' + id + '\n',
    '1:a:/pod' + uid + '/' + id + '\n2:b:/pod' + uid + '/' + id2 + '\n',
    '1:a:/docker/' + id2 + '\n2:b:/pod' + uid + '/' + id + '\n',
    '1:a:/pod' + uid + '/' + id + '\n2:b:/docker/' + id2 + '\n',
    '1:a:/pod' + uid + '/' + id2 + '/' + id + '\n',
    '1:a:/pod' + uid + '-' + id + '\n', '1:a:/xpod' + uid + '/' + id + '\n',
    '1:a:/x' + id + '\n', '1:a:/' + id + 'é\n', '1:a:/' + id + '0\n',
    '1:a:/_' + id + '\n', '1:a\n2\n:::' + id + '\n', '1:a:/x:y/' + id + '\n',
    '1:a:/pod' + uid2 + '/pod' + uid + '/' + id + '\n',
    '0::/../' + id + '\r\n', 'é::/é/' + id
  ];
  return texts.map(function (text, i) {
    fs.mkdirSync(dir + '/' + i);
    fs.writeFileSync(dir + '/' + i + '/cgroup', text);
    const read = function (withPod) {
      try {
        return table.containerInfo(dir, i, withPod);
      } catch (e) {
        return { why: e.message };
      }
    };
    return { text: text, paths: table.cgroupPaths(dir, i), pod: read(true),
             plain: read(false) };
  });
}

async function build(ROOT) {
  const fs = require('fs');
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  at.resolve = function (name) {
    return path.join(ROOT, 'node_modules', name);
  };
  const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'spiffe-'));
  try {
    const kit = new Kit(at);
    await x509popCases(kit);
    await sshpopCases(kit);
    const areas = await tpmCases(kit);
    await httpCases(kit);
    await k8sCases(kit, fs, dir);
    await awsCases(kit);
    await gcpCases(kit, fs, dir);
    await azureCases(kit, fs, dir);
    return { cases: kit.cases, tokens: await tokenVectors(kit),
             tpm: tpmVectors(at, areas), cgroups: cgroupVectors(at, fs, dir) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { build: build };
