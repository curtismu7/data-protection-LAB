// The default story is the shared airline brand, AIRLINE.name (vertical id "airlines"): a fresh run with no config says so, and no retired brand or
// other-pack wording leaks into the airline run (story, scripted answers, stream, Insights, diagrams).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { installNetguard } from '../src/netguard.js';
import { DEFAULT_VERTICAL, VERTICALS, loadCast } from '../src/cast.js';
import { DIAGRAM_NAMES } from '../src/diagramData.js';
import { SCENARIOS } from '../src/data.js';
import { get, post, withServer } from './helpers.js';
import { AIRLINE, airlineEmail, findRetiredNames } from '../src/brand/airlineBrand.js';

const guard = installNetguard();
test.after(() => { guard.restore(); });

// Retired names: the earlier brands (Meridian Air and the other packs'), and the finance wording of the old default pack.
const RETIRED = /Fabrikam|Contoso|Northwind|Harbor|Vellum|Meridian|Skyline|Tessera|maya\.chen|sam\.jones@fabrikam|refund-assistant|support-portal|key-refunds|ledger|invoice|payments gateway|order 9120|\bBank\b/i;

test('the default vertical is airlines, the shared airline brand, and a fresh run with no config says so', async () => {
  assert.equal(DEFAULT_VERTICAL, 'airlines');
  const c = loadCast('/nonexistent/customer.config.json');
  assert.deepEqual([c.castBrand, c.castHost, c.castAgentId, c.castAgent, c.castEmail], [AIRLINE.name, AIRLINE.host, 'emma.hartley', 'passenger-chat-agent', airlineEmail('noah.reyes')]);
  await withServer(async (url) => {
    const s = await (await get(url, '/api/story')).json();
    assert.equal(s.vertical, 'airlines'); assert.equal(s.cast.castBrand, AIRLINE.name); assert.deepEqual(s.verticals, ['airlines', 'finance', 'health', 'retail']);
    assert.deepEqual(s.scopes, { key: 'key-passenger-chat', app: 'booking-portal' });
    assert.ok(s.scenarios.find((x) => x.id === 'ordinary').text.includes(AIRLINE.name));
  });
});

test('the airline run names no retired brand and no finance wording: story, every scripted answer, stream, Insights and diagrams', async () => {
  await withServer(async (url) => {
    const parts = [await (await get(url, '/api/story')).text(), await (await get(url, '/api/insights?mode=mock')).text(), await (await post(url, '/api/stream', { mode: 'mock' })).text()];
    for (const s of SCENARIOS) parts.push(await (await post(url, '/api/evaluate', { mode: 'mock', scenario: s.id })).text());
    for (const name of DIAGRAM_NAMES) parts.push(await (await get(url, `/api/diagram?name=${name}`)).text());
    for (const t of parts) assert.doesNotMatch(t, RETIRED);
    assert.deepEqual(findRetiredNames(parts.join('\n')), [], 'no retired airline name in the airline run');
    assert.ok(parts[0].includes(AIRLINE.name)); assert.match(parts[2], /booking 5524 ticketed/);
  });
});

test('the airline identifier is a real finding: the national id card number passes its mod 23 check, a near miss does not', async () => {
  await withServer(async (url) => {
    const r = await (await post(url, '/api/evaluate', { mode: 'live', scenario: 'card-and-id' })).json();
    const kinds = JSON.stringify(r.evaluation.findings.map((f) => f.kind ?? f.rule));
    assert.match(kinds, /pii-es-dni/); assert.match(kinds, /pii-credit-card/);
    const miss = await (await post(url, '/api/evaluate', { mode: 'live', custom: { text: 'The national id card number is 12345678A', role: 'user_prompt', surface: 'llm' } })).json();
    assert.ok(!JSON.stringify(miss.evaluation.findings).includes('pii-es-dni'));
  });
});

test('an unknown vertical falls back to airlines; a saved config for another pack keeps its brand; the older packs still render their own', async () => {
  await withServer(async (url) => {
    assert.equal((await (await get(url, '/api/story?vertical=nope')).json()).cast.castBrand, AIRLINE.name);
    for (const [id, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
      const s = await (await get(url, `/api/story?vertical=${id}`)).json();
      assert.equal(s.cast.castBrand, brand); assert.doesNotMatch(JSON.stringify(s), new RegExp(`${AIRLINE.shortName}|${AIRLINE.host}`, 'i')); assert.deepEqual(findRetiredNames(JSON.stringify(s)), []);
    }
  });
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'dpl-')), 'customer.config.json');
  fs.writeFileSync(f, JSON.stringify({ cast: { brand: 'Acme Corp' } }));
  assert.equal(loadCast(f, 'finance').castBrand, 'Acme Corp'); assert.equal(loadCast(f, 'finance').castAgent, VERTICALS.finance.castAgent);
});
