// Simple interval-based background scanner. Runs entirely in the main
// process's event loop — no OS-level task scheduler involved, so it
// only runs while the app itself is open (including in the background,
// since window-all-closed doesn't quit on macOS and the app can be
// left running / set to open at login by the user).

class Scheduler {
  constructor({ store, scanner, notify }) {
    this.store = store;
    this.scanner = scanner;
    this.notify = notify;
    this.timer = null;
  }

  start() {
    this.reload();
  }

  reload() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    const enabled = this.store.get('scheduleEnabled');
    const hours = this.store.get('scheduleIntervalHours') || 24;
    if (!enabled) return;

    const ms = Math.max(1, hours) * 60 * 60 * 1000;
    this.timer = setInterval(() => this.runScheduledScan(), ms);
  }

  async runScheduledScan() {
    const targets = this.store.get('scheduleTargets') || [];
    if (targets.length === 0) return;

    let totalFlagged = 0;
    for (const target of targets) {
      try {
        const result = await this.scanner.scanPath(target, () => {});
        totalFlagged += result.flagged;
      } catch {
        // skip target on error, continue with the rest
      }
    }
    if (this.notify) this.notify(totalFlagged);
  }
}

module.exports = Scheduler;
