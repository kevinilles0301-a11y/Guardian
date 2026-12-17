const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Quarantined files are XOR-obfuscated with a per-install random key and
// renamed to their id, so they can't be double-clicked or picked up by
// another scanner while sitting in the quarantine folder. This is
// obfuscation, not encryption — it exists to make the file inert, not
// to hide it from someone with full disk access.

class Quarantine {
  constructor(userDataDir) {
    this.dir = path.join(userDataDir, 'quarantine');
    this.indexPath = path.join(this.dir, 'index.json');
    this.keyPath = path.join(this.dir, '.key');
    fs.mkdirSync(this.dir, { recursive: true });
    this._ensureKey();
    this._ensureIndex();
  }

  _ensureKey() {
    if (!fs.existsSync(this.keyPath)) {
      fs.writeFileSync(this.keyPath, crypto.randomBytes(32));
    }
    this.key = fs.readFileSync(this.keyPath);
  }

  _ensureIndex() {
    if (!fs.existsSync(this.indexPath)) {
      fs.writeFileSync(this.indexPath, JSON.stringify([], null, 2));
    }
  }

  _readIndex() {
    try {
      return JSON.parse(fs.readFileSync(this.indexPath, 'utf8'));
    } catch {
      return [];
    }
  }

  _writeIndex(items) {
    fs.writeFileSync(this.indexPath, JSON.stringify(items, null, 2));
  }

  _xor(buffer) {
    const out = Buffer.alloc(buffer.length);
    for (let i = 0; i < buffer.length; i++) {
      out[i] = buffer[i] ^ this.key[i % this.key.length];
    }
    return out;
  }

  list() {
    return this._readIndex();
  }

  quarantineFile(originalPath, reason) {
    const id = crypto.randomBytes(16).toString('hex');
    const storedName = id + '.bin';
    const storedPath = path.join(this.dir, storedName);

    let stat;
    try {
      stat = fs.statSync(originalPath);
    } catch (err) {
      return { ok: false, error: `File not found: ${err.message}` };
    }

    try {
      const data = fs.readFileSync(originalPath);
      fs.writeFileSync(storedPath, this._xor(data));
      fs.unlinkSync(originalPath);
    } catch (err) {
      return { ok: false, error: err.message };
    }

    const entry = {
      id,
      originalPath,
      storedName,
      reason: reason || 'Flagged during scan',
      size: stat.size,
      quarantinedAt: new Date().toISOString()
    };

    const items = this._readIndex();
    items.push(entry);
    this._writeIndex(items);

    return { ok: true, entry };
  }

  restore(id) {
    const items = this._readIndex();
    const idx = items.findIndex((i) => i.id === id);
    if (idx === -1) return { ok: false, error: 'Not found in quarantine' };

    const entry = items[idx];
    const storedPath = path.join(this.dir, entry.storedName);

    try {
      const data = fs.readFileSync(storedPath);
      const restored = this._xor(data);
      fs.mkdirSync(path.dirname(entry.originalPath), { recursive: true });
      fs.writeFileSync(entry.originalPath, restored);
      fs.unlinkSync(storedPath);
    } catch (err) {
      return { ok: false, error: err.message };
    }

    items.splice(idx, 1);
    this._writeIndex(items);
    return { ok: true, restoredTo: entry.originalPath };
  }

  deletePermanently(id) {
    const items = this._readIndex();
    const idx = items.findIndex((i) => i.id === id);
    if (idx === -1) return { ok: false, error: 'Not found in quarantine' };

    const entry = items[idx];
    const storedPath = path.join(this.dir, entry.storedName);
    try {
      if (fs.existsSync(storedPath)) fs.unlinkSync(storedPath);
    } catch (err) {
      return { ok: false, error: err.message };
    }

    items.splice(idx, 1);
    this._writeIndex(items);
    return { ok: true };
  }
}

module.exports = Quarantine;
