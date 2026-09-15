import assert from 'node:assert/strict';
import test from 'node:test';
import pkg from '../../package.json' with { type: 'json' };
import {
  AGENT_VERSION,
  DEFAULT_PROTOCOL_VERSION,
  PROTOCOL_V0,
  PROTOCOL_V1,
  SUPPORTED_PROTOCOL_VERSIONS,
  isSupportedProtocolVersion,
} from '../core/protocol.js';

test('protocol version constants are consistent', () => {
  assert.equal(PROTOCOL_V0, 0);
  assert.equal(PROTOCOL_V1, 1);
  assert.deepEqual(SUPPORTED_PROTOCOL_VERSIONS, [0, 1]);
  assert.equal(DEFAULT_PROTOCOL_VERSION, PROTOCOL_V0);
});

test('AGENT_VERSION is single-sourced from package.json', () => {
  assert.equal(AGENT_VERSION, pkg.version);
});

test('isSupportedProtocolVersion accepts only supported versions', () => {
  assert.equal(isSupportedProtocolVersion(PROTOCOL_V0), true);
  assert.equal(isSupportedProtocolVersion(PROTOCOL_V1), true);
  assert.equal(isSupportedProtocolVersion(2), false);
  assert.equal(isSupportedProtocolVersion(-1), false);
});