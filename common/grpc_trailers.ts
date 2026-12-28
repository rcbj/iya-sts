// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: grpc_trailers.ts
//
// ---------------------------------------------------------------------------
// THE TWO TRAILERS OF A GRPC ANSWER, PASSED ON (#3257).
//
// A gRPC answer ends with its status in the trailers, and a pipe copies the
// body alone. So the front process, which passes on a request worker's
// answer, and a cell, which passes on another cell's, copy `grpc-status` and
// `grpc-message` too: only those, and only for an answer that says it is
// gRPC. Every other answer goes out as it always did.
//
// A static utility over nothing, so either relay may require it.
// ---------------------------------------------------------------------------

const NAMES = Object.freeze(['grpc-status', 'grpc-message']);

/**
 * Passes on the trailers of a gRPC answer.
 */
class GrpcTrailers {
  /**
   * Copies the trailers of an answer when it ends. It has to be called before
   * the answer is piped: the pipe ends the response on the same event.
   *
   * @param answer - the answer being passed on
   * @param res - the response it is passed on to
   */
  // A HOT PATH, every relayed answer, in a leaf that has no logger: no
  // Entering/Leaving pair.
  static relay(answer: any, res: any): void {
    const type = String((answer.headers || {})['content-type'] || '');
    if (type.indexOf('application/grpc') !== 0) {
      return;
    }
    answer.once('end', function () {
      const held = answer.trailers || {};
      const out: Record<string, string> = {};
      NAMES.forEach(function (name) {
        if (held[name] !== undefined) {
          out[name] = String(held[name]);
        }
      });
      if (Object.keys(out).length) {
        res.addTrailers(out);
      }
    });
  }
}

export = GrpcTrailers;
