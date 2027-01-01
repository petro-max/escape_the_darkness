// The player database: one SQLite file, data/players.db. SQLite is built into Node, nothing to install.
//   players   one row per account, with what it owns and wears from the shop. Passwords are never stored, only a salted scrypt hash.
//   results   one row per player and level: most stars and fastest time.
//   daily     the daily challenge: one row per player and day, days counted from 1970.
//   sessions  who is logged in. Only a hash of the browser's cookie is kept.
import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdirSync, readFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';

export function openDatabase(dir, levels) {
  mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(join(dir, 'players.db'), { timeout: 3000 });       // wait a little if another program has the file open
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS players (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      last_login TEXT NOT NULL DEFAULT (datetime('now'))
    ) STRICT;
    CREATE TABLE IF NOT EXISTS results (
      player_id INTEGER NOT NULL REFERENCES players(id) ON DELETE CASCADE,
      level INTEGER NOT NULL,
      stars INTEGER CHECK (stars BETWEEN 1 AND 3),
      seconds REAL CHECK (seconds > 0),
      PRIMARY KEY (player_id, level)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS results_by_level ON results (level, seconds);
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      player_id INTEGER NOT NULL REFERENCES players(id) ON DELETE CASCADE,
      expires INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS daily (
      player_id INTEGER NOT NULL REFERENCES players(id) ON DELETE CASCADE,
      day INTEGER NOT NULL,
      seconds REAL NOT NULL CHECK (seconds > 0),
      PRIMARY KEY (player_id, day)
    ) STRICT, WITHOUT ROWID;`);
  if (!db.prepare('PRAGMA table_info(players)').all().some(c => c.name === 'closet')) db.exec('ALTER TABLE players ADD COLUMN closet TEXT');

  const q = {
    find: db.prepare('SELECT id, name, salt, password_hash AS secret FROM players WHERE name = ?'),
    add: db.prepare('INSERT INTO players (name, salt, password_hash) VALUES (?, ?, ?) ON CONFLICT DO NOTHING'),
    seen: db.prepare("UPDATE players SET last_login = datetime('now') WHERE id = ?"),
    closet: db.prepare('SELECT closet FROM players WHERE id = ?'),
    wear: db.prepare('UPDATE players SET closet = ? WHERE id = ?'),
    results: db.prepare('SELECT level, stars, seconds FROM results WHERE player_id = ? ORDER BY level'),
    // keep the best of both: most stars, fastest time
    save: db.prepare(`INSERT INTO results (player_id, level, stars, seconds) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET
      stars = max(coalesce(stars, excluded.stars), coalesce(excluded.stars, stars)),
      seconds = min(coalesce(seconds, excluded.seconds), coalesce(excluded.seconds, seconds))`),
    saveDay: db.prepare('INSERT INTO daily (player_id, day, seconds) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET seconds = min(seconds, excluded.seconds)'),
    session: db.prepare('SELECT p.id, p.name FROM sessions s JOIN players p ON p.id = s.player_id WHERE s.token_hash = ? AND s.expires > ?'),
    addSession: db.prepare('INSERT INTO sessions (token_hash, player_id, expires) VALUES (?, ?, ?)'),
    endSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    oldSessions: db.prepare('DELETE FROM sessions WHERE expires <= ?')
  };
  // Overall: most stars, then most levels, then least total time. One level: fastest time.
  const ranked = inner => db.prepare(`WITH list AS (${inner}), top AS (SELECT *, count(*) OVER () AS total FROM list)
    SELECT * FROM top WHERE rank <= $shown OR id = $me ORDER BY rank`);
  const overall = ranked(`SELECT row_number() OVER (ORDER BY sum(r.stars) DESC, count(*) DESC, total(r.seconds), p.name) AS rank,
      p.id, p.name, sum(r.stars) AS stars, count(*) AS levels, total(r.seconds) AS time
    FROM results r JOIN players p ON p.id = r.player_id WHERE r.stars IS NOT NULL GROUP BY p.id`);
  const oneLevel = ranked(`SELECT row_number() OVER (ORDER BY r.seconds, p.name) AS rank, p.id, p.name, r.stars, r.seconds AS time
    FROM results r JOIN players p ON p.id = r.player_id WHERE r.level = $level AND r.stars IS NOT NULL AND r.seconds IS NOT NULL`);

  const oneDay = ranked(`SELECT row_number() OVER (ORDER BY d.seconds, p.name) AS rank, p.id, p.name, d.seconds AS time FROM daily d JOIN players p ON p.id = d.player_id WHERE d.day = $level`);

  const together = work => {                    // all of it is saved, or none of it
    db.exec('BEGIN IMMEDIATE');
    try { const v = work(); db.exec('COMMIT'); return v; } catch (e) { db.exec('ROLLBACK'); throw e; }
  };
  const closetOf = id => JSON.parse(q.closet.get(id)?.closet || 'null');
  const store = (id, p) => {                    // anything malformed is dropped
    for (let n = 1; n <= levels; n++) {
      const s = p?.stars?.[n], t = p?.best?.[n];
      const stars = Number.isInteger(s) && s >= 1 && s <= 3 ? s : null, time = Number.isFinite(t) && t > 0 && t < 1e6 ? t : null;
      if (stars || time) q.save.run(id, n, stars, time);
    }
    const now = p?.closet;                      // the shop: whatever was ever bought stays, and what was put on last is worn
    if (now && typeof now === 'object') {
      const was = closetOf(id), fine = i => Number.isInteger(i) && i >= 0 && i < 200, list = v => Array.isArray(v) ? v.filter(fine) : [], out = { own: {}, on: {} };
      for (const k of ['hero', 'guard', 'drone', 'radio', 'grenade', 'floor', 'emote']) {
        out.own[k] = [...new Set([...list(was?.own?.[k]), ...list(now.own?.[k])])];
        const on = fine(now.on?.[k]) ? now.on[k] : was?.on?.[k]; if (fine(on)) out.on[k] = on;
      }
      q.wear.run(JSON.stringify(out), id);
    }
  };
  const listed = (found, me, shown) => {
    const all = found.map(({ id, total, ...r }) => ({ total, row: { ...r, ...(id === me && { you: true }) } }));
    return { total: all[0]?.total || 0, rows: all.map(a => a.row).filter(r => r.rank <= shown), you: all.find(a => a.row.you)?.row || null };
  };
  const self = {
    find: name => q.find.get(name),
    progress(id) {
      const out = { stars: {}, best: {}, closet: closetOf(id) };
      for (const r of q.results.all(id)) { if (r.stars) out.stars[r.level] = r.stars; if (r.seconds) out.best[r.level] = r.seconds; }
      return out;
    },
    saveProgress: (id, p) => together(() => store(id, p)),
    // both log the player in; signUp returns nothing if the name is taken
    signUp: (name, salt, secret, progress, token, expires) => together(() => {
      const r = q.add.run(name, salt, secret); if (!r.changes) return;
      const id = Number(r.lastInsertRowid); store(id, progress); q.addSession.run(token, id, expires);
      return id;
    }),
    logIn: (id, progress, token, expires) => together(() => {
      q.oldSessions.run(Date.now()); store(id, progress); q.seen.run(id); q.addSession.run(token, id, expires);
    }),
    whoHas: token => q.session.get(token, Date.now()),
    logOut: token => q.endSession.run(token),
    saveDay: (id, day, seconds) => q.saveDay.run(id, day, seconds),
    dayBoard: (day, me, shown) => listed(oneDay.all({ $level: day, $me: me ?? -1, $shown: shown }), me, shown),
    board(level, me, shown) {                   // only names and results; the asking player's own place is always included
      return listed(level ? oneLevel.all({ $level: level, $me: me ?? -1, $shown: shown }) : overall.all({ $me: me ?? -1, $shown: shown }), me, shown);
    },
    close: () => db.close()
  };

  // accounts from before the database: move them in once, and keep the old file under another name
  const old = join(dir, 'accounts.json');
  if (existsSync(old)) {
    const d = JSON.parse(readFileSync(old, 'utf8'));
    together(() => {
      for (const [, u] of d.users) if (q.add.run(u.name, u.salt, u.secret).changes) store(q.find.get(u.name).id, u.progress);
      for (const [token, s] of d.sessions) { const u = q.find.get(s.user); if (u && s.until > Date.now()) q.addSession.run(token, u.id, s.until); }
    });
    renameSync(old, old + '.imported');
    console.log(`Moved ${d.users.length} accounts into the database.`);
  }
  return self;
}
