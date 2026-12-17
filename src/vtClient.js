// Thin wrapper around the VirusTotal v3 public API for hash lookups.
// Free API keys are limited to ~4 requests/minute and ~500/day — this
// client queues requests and paces them automatically so a scan never
// bursts past that limit and gets the key rate-limited or banned.

const fetch = require('node-fetch');

const VT_BASE = 'https://www.virustotal.com/api/v3/files/';
const MIN_INTERVAL_MS = 15500; // a little over 15s => under 4/min

class VTClient {
  constructor(getApiKey) {
    this.getApiKey = getApiKey;
    this.queue = [];
    this.processing = false;
    this.lastRequestAt = 0;
  }

  // returns { status: 'clean'|'malicious'|'suspicious'|'unknown'|'no-key'|'error', detections, total, raw }
  lookup(sha256) {
    return new Promise((resolve) => {
      this.queue.push({ sha256, resolve });
      this._drain();
    });
  }

  async _drain() {
    if (this.processing) return;
    this.processing = true;
    while (this.queue.length > 0) {
      const apiKey = this.getApiKey();
      if (!apiKey) {
        const job = this.queue.shift();
        job.resolve({ status: 'no-key', detections: 0, total: 0 });
        continue;
      }

      const wait = MIN_INTERVAL_MS - (Date.now() - this.lastRequestAt);
      if (wait > 0) await sleep(wait);

      const job = this.queue.shift();
      try {
        const res = await fetch(VT_BASE + job.sha256, {
          headers: { 'x-apikey': apiKey }
        });
        this.lastRequestAt = Date.now();

        if (res.status === 404) {
          // Not seen by VT before — not proof of safety, but no known match
          job.resolve({ status: 'unknown', detections: 0, total: 0 });
          continue;
        }
        if (res.status === 401 || res.status === 403) {
          job.resolve({ status: 'error', detections: 0, total: 0, error: 'Invalid or unauthorized API key' });
          continue;
        }
        if (res.status === 429) {
          // rate limited: push back onto the queue and slow down
          this.queue.unshift(job);
          await sleep(20000);
          continue;
        }
        if (!res.ok) {
          job.resolve({ status: 'error', detections: 0, total: 0, error: `HTTP ${res.status}` });
          continue;
        }

        const data = await res.json();
        const stats = data?.data?.attributes?.last_analysis_stats || {};
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        const total = Object.values(stats).reduce((a, b) => a + b, 0) || 0;
        const names = data?.data?.attributes?.meaningful_name || data?.data?.attributes?.names?.[0] || null;

        let status = 'clean';
        if (malicious >= 2) status = 'malicious';
        else if (malicious === 1 || suspicious >= 2) status = 'suspicious';

        job.resolve({ status, detections: malicious, suspiciousCount: suspicious, total, name: names });
      } catch (err) {
        job.resolve({ status: 'error', detections: 0, total: 0, error: err.message });
      }
    }
    this.processing = false;
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, Math.max(0, ms)));
}

module.exports = VTClient;
