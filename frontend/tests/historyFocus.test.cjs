const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const settle = () => new Promise((resolve) => setImmediate(resolve));
/**
 * Create an isolated dashboard for each test.
 * Initial history retrieval returns no scans.
 */
async function setup(t) {
  const dom = new JSDOM(html, {
    url: 'http://localhost/',
    runScripts: 'outside-only',
  });
  const { window } = dom;
  t.after(() => window.close());
  window.fetch = async () => ({
    ok: true,
    json: async () => [],
  });
  window.console.log = () => {};
  window.console.error = () => {};
  window.eval(app);
  await settle();
  return {
    window,
    history: window.document.getElementById('scanHistory'),
    resultsSection: window.document.getElementById('resultsSection'),
    results: window.document.getElementById('results'),
    message: window.document.getElementById('message'),
  };
}
/**
 * Create deterministic scan history and result data.
 */
function scan(scanId) {
  return {
    scan_id: scanId,
    target: '127.0.0.1',
    status: 'completed',
    start_time: '2026-11-30T17:00:00Z',
    hosts: [],
  };
}

test('History View scrolls, focuses, and highlights successful results', async (t) => {
  const { window, history, resultsSection, results } = await setup(t);
  const scrollCalls = [];
  resultsSection.scrollIntoView = (options) => {
    scrollCalls.push(options);
  };
  window.matchMedia = () => ({
    matches: false,
  });
  window.displayScanHistory([scan('scan-a')]);
  window.fetch = async (url) => {
    assert.equal(url, 'http://127.0.0.1:8000/scans/scan-a/results');
    return {
      ok: true,
      json: async () => scan('scan-a'),
    };
  };
  history.querySelector('.view-scan-button').click();
  await settle();
  assert.match(results.textContent, /scan-a/);
  assert.equal(window.document.activeElement, resultsSection);
  assert.equal(resultsSection.tabIndex, -1);
  assert.equal(
    resultsSection.classList.contains('results-focus-highlight'),
    true
  );
  assert.equal(scrollCalls.length, 1);
  assert.equal(scrollCalls[0].behavior, 'smooth');
  assert.equal(scrollCalls[0].block, 'start');
});
test('History View honors reduced-motion preference', async (t) => {
  const { window, history, resultsSection } = await setup(t);
  const scrollCalls = [];
  resultsSection.scrollIntoView = (options) => {
    scrollCalls.push(options);
  };
  window.matchMedia = () => ({
    matches: true,
  });
  window.displayScanHistory([scan('scan-b')]);
  window.fetch = async () => ({
    ok: true,
    json: async () => scan('scan-b'),
  });
  history.querySelector('.view-scan-button').click();
  await settle();
  assert.equal(scrollCalls.length, 1);
  assert.equal(scrollCalls[0].behavior, 'auto');
  assert.equal(window.document.activeElement, resultsSection);
});
test('Failed history results do not scroll or move focus', async (t) => {
  const { window, history, resultsSection, message } = await setup(t);
  let scrollCount = 0;
  resultsSection.scrollIntoView = () => {
    scrollCount += 1;
  };
  window.displayScanHistory([scan('scan-missing')]);
  window.fetch = async () => ({
    ok: false,
    status: 404,
  });
  history.querySelector('.view-scan-button').click();
  await settle();
  assert.equal(scrollCount, 0);
  assert.notEqual(window.document.activeElement, resultsSection);
  assert.equal(
    resultsSection.classList.contains('results-focus-highlight'),
    false
  );
  assert.equal(
    message.innerText,
    'Scan completed, but results could not be loaded.'
  );
});
test('Automatic result retrieval does not scroll or move focus', async (t) => {
  const { window, resultsSection, results } = await setup(t);
  let scrollCount = 0;
  resultsSection.scrollIntoView = () => {
    scrollCount += 1;
  };
  window.fetch = async () => ({
    ok: true,
    json: async () => scan('scan-direct'),
  });
  await window.getScanResults('scan-direct');
  assert.match(results.textContent, /scan-direct/);
  assert.equal(scrollCount, 0);
  assert.notEqual(window.document.activeElement, resultsSection);
  assert.equal(
    resultsSection.classList.contains('results-focus-highlight'),
    false
  );
});
