import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  buildPortEntries,
  classifyExposure,
  parseLsofOutput,
  parsePsOutput,
  parseSsOutput,
  splitAddressPort,
} from '../linux-ports';
import {
  deriveAppLabel,
  matchesPortEntry,
  parseExplicitPorts,
  parsePortQuery,
} from '../port-query';

describe('splitAddressPort', () => {
  it('parses IPv4, IPv6, wildcard, and scoped loopback addresses', () => {
    assert.deepEqual(splitAddressPort('127.0.0.1:3000'), {
      address: '127.0.0.1',
      port: 3000,
    });
    assert.deepEqual(splitAddressPort('127.0.0.53%lo:53'), {
      address: '127.0.0.53%lo',
      port: 53,
    });
    assert.deepEqual(splitAddressPort('[::]:8080'), {
      address: '[::]',
      port: 8080,
    });
    assert.deepEqual(splitAddressPort('*:1716'), {
      address: '*',
      port: 1716,
    });
    assert.equal(splitAddressPort('invalid-endpoint'), null);
    assert.equal(splitAddressPort('127.0.0.1:99999'), null);
  });
});

describe('parseSsOutput', () => {
  it('parses TCP LISTEN lines including process names with spaces and shared sockets', () => {
    const sample = [
      'LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:(("next-server (v1",pid=101,fd=20))',
      'LISTEN 0 511 0.0.0.0:80 0.0.0.0:*',
      'LISTEN 0 128 0.0.0.0:8000 0.0.0.0:* users:(("gunicorn",pid=201,fd=5),("gunicorn",pid=202,fd=5))',
      'UNCONN 0 0 10.0.0.5:40853 0.0.0.0:* users:(("Socket Process",pid=3927,fd=30))',
    ].join('\n');

    const bindings = parseSsOutput(sample, 'tcp');
    assert.equal(bindings.length, 5);
    assert.deepEqual(bindings[0], {
      protocol: 'tcp',
      state: 'LISTEN',
      address: '127.0.0.1',
      port: 3000,
      pid: 101,
      processName: 'next-server (v1',
    });
    assert.equal(bindings[1].pid, null);
    assert.equal(bindings[2].pid, 201);
    assert.equal(bindings[3].pid, 202);
    assert.deepEqual(bindings[4], {
      protocol: 'tcp',
      state: 'UNCONN',
      address: '10.0.0.5',
      port: 40853,
      pid: 3927,
      processName: 'Socket Process',
    });
  });

  it('handles ss output containing Netid column', () => {
    const sample =
      'udp UNCONN 0 0 *:1716 *:* users:(("kdeconnectd",pid=3219,fd=15))';
    const bindings = parseSsOutput(sample, 'tcp');
    assert.equal(bindings.length, 1);
    assert.equal(bindings[0].protocol, 'udp');
    assert.equal(bindings[0].port, 1716);
    assert.equal(bindings[0].pid, 3219);
  });
});

describe('parsePsOutput & parseLsofOutput', () => {
  it('parses ps fields accurately', () => {
    const sample =
      '  426749   426700   1250  51200  1.4 said /usr/bin/node /app/server.js --port 3000';
    const map = parsePsOutput(sample);
    const proc = map.get(426749);
    assert.ok(proc);
    assert.equal(proc.ppid, 426700);
    assert.equal(proc.uptimeSeconds, 1250);
    assert.equal(proc.memoryBytes, 51200 * 1024);
    assert.equal(proc.cpuPercent, 1.4);
    assert.equal(proc.user, 'said');
    assert.equal(proc.command, '/usr/bin/node /app/server.js --port 3000');
  });

  it('parses lsof -F machine-readable output and skips peer connections', () => {
    const sample = [
      'p900',
      'cnode',
      'Lsaid',
      'PTCP',
      'n127.0.0.1:5173 (LISTEN)',
      'n127.0.0.1:5173->127.0.0.1:59001',
    ].join('\n');

    const { bindings, usersByPid } = parseLsofOutput(sample, 'tcp');
    assert.equal(bindings.length, 1);
    assert.equal(bindings[0].port, 5173);
    assert.equal(bindings[0].pid, 900);
    assert.equal(usersByPid.get(900), 'said');
  });
});

describe('buildPortEntries & classifyExposure', () => {
  it('merges dual-stack bindings, protects self PIDs, and classifies exposure', () => {
    assert.equal(classifyExposure(['127.0.0.1', '[::1]']), 'loopback');
    assert.equal(classifyExposure(['0.0.0.0', '[::]']), 'all-interfaces');
    assert.equal(classifyExposure(['192.168.1.25']), 'lan');

    const processMap = parsePsOutput(
      [
        '  1000 100 300 40960 0.5 said next-server (v16.5.3)',
        '  2000 100 120 20480 0.1 said node /tmp/api/index.js',
      ].join('\n'),
    );
    const devProc = processMap.get(2000)!;
    devProc.comm = 'node';
    devProc.cwd = '/home/said/my-api';

    const entries = buildPortEntries({
      bindings: [
        {
          protocol: 'tcp',
          state: 'LISTEN',
          address: '0.0.0.0',
          port: 3000,
          pid: 1000,
          processName: 'next-server',
        },
        {
          protocol: 'tcp',
          state: 'LISTEN',
          address: '[::]',
          port: 3000,
          pid: 1000,
          processName: 'next-server',
        },
        {
          protocol: 'tcp',
          state: 'LISTEN',
          address: '127.0.0.1',
          port: 4000,
          pid: 2000,
          processName: 'node',
        },
        {
          protocol: 'tcp',
          state: 'LISTEN',
          address: '0.0.0.0',
          port: 80,
          pid: null,
          processName: null,
        },
        {
          protocol: 'tcp',
          state: 'LISTEN',
          address: '[::]',
          port: 80,
          pid: null,
          processName: null,
        },
      ],
      processMap,
      selfPids: new Set([1000]),
      currentUser: 'said',
      isRoot: false,
    });

    assert.equal(entries.length, 3);
    assert.equal(entries[0].port, 80);
    assert.equal(entries[0].killable, false);
    assert.deepEqual(entries[0].addresses, ['0.0.0.0', '[::]']);

    assert.equal(entries[1].port, 3000);
    assert.equal(entries[1].isSelf, true);
    assert.equal(entries[1].killable, false);

    assert.equal(entries[2].port, 4000);
    assert.equal(entries[2].killable, true);
    assert.equal(entries[2].appLabel, 'node · index.js (my-api)');
  });
});

describe('query parsing and app label derivation', () => {
  it('supports single ports, lists, ranges, and text filters', () => {
    const portList = parsePortQuery('3000, 5173, 8000-8010');
    assert.equal(portList.isPortExpression, true);

    const mockEntry = {
      id: 'tcp:8005:pid:55',
      port: 8005,
      protocol: 'tcp' as const,
      state: 'LISTEN',
      addresses: ['127.0.0.1'],
      exposure: 'loopback' as const,
      pid: 55,
      ppid: 1,
      user: 'said',
      processName: 'python3',
      appLabel: 'Uvicorn · backend',
      command: 'python3 -m uvicorn main:app --port 8005',
      cwd: '/home/said/backend',
      uptimeSeconds: 10,
      memoryBytes: 1024,
      cpuPercent: 0,
      isSelf: false,
      killable: true,
      unremovableReason: null,
    };

    assert.equal(matchesPortEntry(mockEntry, portList), true);
    assert.equal(
      matchesPortEntry(mockEntry, parsePortQuery('uvicorn backend')),
      true,
    );
    assert.equal(matchesPortEntry(mockEntry, parsePortQuery(':8005')), true);
    assert.equal(matchesPortEntry(mockEntry, parsePortQuery('9000')), false);
  });

  it('validates explicit port kill expressions', () => {
    assert.deepEqual(parseExplicitPorts('3000, 5173, 3001-3003'), {
      ports: [3000, 3001, 3002, 3003, 5173],
    });
    assert.ok(parseExplicitPorts('').error);
    assert.ok(parseExplicitPorts('abc').error);
    assert.ok(parseExplicitPorts('1-5000').error);
  });

  it('derives helpful labels for Next.js and Vite', () => {
    assert.equal(
      deriveAppLabel('next-server', 'next-server (v16.5.3)', '/work/web'),
      'Next.js · web',
    );
    assert.equal(
      deriveAppLabel('node', 'node /work/node_modules/.bin/vite', '/work/ui'),
      'Vite · ui',
    );
  });
});
