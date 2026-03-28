/**
 * Spin & Sunder — Leaderboard Server
 *
 * Express + PostgreSQL backend with:
 * - Score submission with hash verification & formula validation
 * - Top scores (best per player, deduplicated)
 * - Rate limiting per IP
 * - CORS for itch.io iframe
 * - Admin endpoints (export, clear)
 *
 * Deploy: Render.com (free) + Supabase PostgreSQL (free)
 */

const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

// ══════════════════════════════════════
//  CONFIG
// ══════════════════════════════════════

const PORT = process.env.PORT || 3000;
const SALT = process.env.SCORE_SALT || 'Sp1nSund3r_2026_s4lt_k3y';
const ADMIN_KEY = process.env.ADMIN_KEY || '';

if (!process.env.DATABASE_URL) {
  console.error('ERROR: DATABASE_URL is required.');
  console.error('Get a free PostgreSQL database at https://supabase.com');
  console.error('Then set: DATABASE_URL=postgresql://user:pass@host:port/db');
  process.exit(1);
}

// ══════════════════════════════════════
//  DATABASE
// ══════════════════════════════════════

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
});

pool.on('error', (err) => {
  console.error('Database pool error:', err.message);
});

// ══════════════════════════════════════
//  EXPRESS APP
// ══════════════════════════════════════

const app = express();

// Trust proxy (Render, Cloudflare, etc.)
app.set('trust proxy', 1);

// CORS — allow all origins (game runs in itch.io iframe)
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'DELETE'],
  allowedHeaders: ['Content-Type', 'X-API-Key', 'X-Admin-Key'],
}));

app.use(express.json({ limit: '5kb' }));

// Rate limiters
const submitLimiter = rateLimit({
  windowMs: 60_000,       // 1 minute window
  max: 5,                 // max 5 score submissions per minute
  standardHeaders: true,
  message: { error: 'Too many submissions, try later' },
});

const readLimiter = rateLimit({
  windowMs: 10_000,       // 10 second window
  max: 30,                // max 30 reads per 10 seconds
  standardHeaders: true,
  message: { error: 'Too many requests' },
});

// ══════════════════════════════════════
//  ANTI-CHEAT: HASH & VALIDATION
// ══════════════════════════════════════

/**
 * Compute SHA-256 hash of score components.
 * MUST produce the same result as _compute_hash() in leaderboard.gd
 */
function computeHash(e) {
  const payload = [
    e.name || '',
    e.score || 0,
    e.fights_won || 0,
    e.total_combos || 0,
    e.total_overkill || 0,
    e.max_single_hit || 0,
    e.zones || 0,
    e.elapsed_sec || 0,
    SALT,
  ].join('|');
  return crypto.createHash('sha256').update(payload).digest('hex').substring(0, 16);
}

/**
 * Validate that the reported score matches the game formula.
 * score = fights*100 + combos*10 + overkill + max_hit*2 + zones*500
 *         + victory(2000) + speed_bonus - damage_taken/2
 *
 * We can't know damage_taken, but score can't EXCEED the max possible.
 */
function validateScore(e) {
  // Name checks
  if (!e.name || e.name.length < 1 || e.name.length > 20) return 'invalid name';

  // Range checks — reject obviously impossible values
  if (typeof e.score !== 'number' || e.score < 0)       return 'negative score';
  if (e.score > 99999)                                    return 'score too high';
  if (e.fights_won < 0   || e.fights_won > 50)           return 'bad fights_won';
  if (e.total_combos < 0 || e.total_combos > 2000)       return 'bad combos';
  if (e.total_overkill < 0 || e.total_overkill > 50000)  return 'bad overkill';
  if (e.max_single_hit < 0 || e.max_single_hit > 9999)   return 'bad max_hit';
  if (e.zones < 0 || e.zones > 10)                       return 'bad zones';
  if (e.elapsed_sec < 0 || e.elapsed_sec > 36000)        return 'bad time';

  // Reconstruct max possible score (without damage_taken deduction)
  let maxPossible = 0;
  maxPossible += (e.fights_won || 0) * 100;
  maxPossible += (e.total_combos || 0) * 10;
  maxPossible += (e.total_overkill || 0);
  maxPossible += (e.max_single_hit || 0) * 2;
  maxPossible += (e.zones || 0) * 500;
  if (e.victory) maxPossible += 2000;
  if ((e.elapsed_sec || 0) < 600) maxPossible += 500;
  else if ((e.elapsed_sec || 0) < 900) maxPossible += 250;

  // Actual score can't exceed the theoretical max (damage_taken only reduces it)
  if (e.score > maxPossible + 1) {
    return 'score exceeds formula max (' + e.score + ' > ' + maxPossible + ')';
  }

  return null; // OK
}

function sanitizeName(s) {
  return String(s || '').trim().substring(0, 20).replace(/[<>"'&\\]/g, '');
}

// ══════════════════════════════════════
//  ROUTES
// ══════════════════════════════════════

// Health check
app.get('/', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'Spin & Sunder Leaderboard',
    endpoints: ['GET /top', 'POST /submit', 'GET /rank/:name', 'GET /stats'],
  });
});

// ── GET /top — Top scores (best per player) ──
app.get('/top', readLimiter, async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit) || 50, 100);

    // DISTINCT ON: one row per player (their highest score)
    const { rows } = await pool.query(`
      SELECT * FROM (
        SELECT DISTINCT ON (LOWER(name))
          name, score, fights_won, total_combos, zones,
          elapsed_sec, victory, ascension, date
        FROM scores
        ORDER BY LOWER(name), score DESC
      ) AS best
      ORDER BY score DESC
      LIMIT $1
    `, [limit]);

    res.json(rows);
  } catch (err) {
    console.error('GET /top error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── POST /submit — Submit a new score ──
app.post('/submit', submitLimiter, async (req, res) => {
  try {
    const e = req.body;
    if (!e || !e.hash) {
      return res.status(400).json({ error: 'Missing data' });
    }

    e.name = sanitizeName(e.name);
    e.score = parseInt(e.score) || 0;
    e.fights_won = parseInt(e.fights_won) || 0;
    e.total_combos = parseInt(e.total_combos) || 0;
    e.total_overkill = parseInt(e.total_overkill) || 0;
    e.max_single_hit = parseInt(e.max_single_hit) || 0;
    e.zones = parseInt(e.zones) || 0;
    e.elapsed_sec = parseInt(e.elapsed_sec) || 0;
    e.ascension = parseInt(e.ascension) || 0;

    // 1) Verify hash — rejects tampered payloads
    const expected = computeHash(e);
    if (e.hash !== expected) {
      console.warn(`Hash mismatch for "${e.name}": got ${e.hash}, expected ${expected}`);
      return res.status(403).json({ error: 'Hash verification failed' });
    }

    // 2) Validate score formula — rejects impossible scores
    const err = validateScore(e);
    if (err) {
      console.warn(`Score validation failed for "${e.name}": ${err}`);
      return res.status(403).json({ error: 'Score validation: ' + err });
    }

    // 3) Insert
    await pool.query(`
      INSERT INTO scores
        (name, score, fights_won, total_combos, total_overkill,
         max_single_hit, zones, elapsed_sec, victory, ascension,
         hash, date, ip)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
    `, [
      e.name, e.score, e.fights_won, e.total_combos, e.total_overkill,
      e.max_single_hit, e.zones, e.elapsed_sec, !!e.victory, e.ascension,
      e.hash,
      e.date || new Date().toISOString().split('T')[0],
      req.ip || 'unknown',
    ]);

    res.json({ success: true });
  } catch (err) {
    console.error('POST /submit error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── GET /rank/:name — Player's best score and rank ──
app.get('/rank/:name', readLimiter, async (req, res) => {
  try {
    const name = sanitizeName(req.params.name);
    if (!name) return res.json({ rank: 0, score: 0 });

    // Player's best score
    const { rows: bestRows } = await pool.query(
      'SELECT MAX(score) AS best FROM scores WHERE LOWER(name) = LOWER($1)',
      [name]
    );
    const best = bestRows[0]?.best || 0;
    if (best === 0) return res.json({ rank: 0, score: 0 });

    // Count how many players have a higher best score
    const { rows: rankRows } = await pool.query(`
      SELECT COUNT(*) + 1 AS rank FROM (
        SELECT LOWER(name) AS lname, MAX(score) AS top
        FROM scores
        GROUP BY LOWER(name)
        HAVING MAX(score) > $1
      ) AS better
    `, [best]);

    res.json({
      rank: parseInt(rankRows[0]?.rank || 1),
      score: best,
    });
  } catch (err) {
    console.error('GET /rank error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── GET /stats — Server statistics ──
app.get('/stats', readLimiter, async (_req, res) => {
  try {
    const { rows } = await pool.query(`
      SELECT
        COUNT(*)::int                       AS total_entries,
        COUNT(DISTINCT LOWER(name))::int    AS unique_players,
        COALESCE(MAX(score), 0)::int        AS top_score,
        COUNT(*) FILTER (WHERE victory)::int AS total_victories
      FROM scores
    `);
    res.json(rows[0]);
  } catch (err) {
    console.error('GET /stats error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ADMIN: Export all scores as JSON ──
app.get('/admin/export', async (req, res) => {
  if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) {
    return res.status(403).json({ error: 'Unauthorized' });
  }
  try {
    const { rows } = await pool.query('SELECT * FROM scores ORDER BY score DESC');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ADMIN: Clear all scores ──
app.delete('/admin/clear', async (req, res) => {
  if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) {
    return res.status(403).json({ error: 'Unauthorized' });
  }
  try {
    const result = await pool.query('DELETE FROM scores');
    res.json({ success: true, deleted: result.rowCount });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ══════════════════════════════════════
//  STARTUP
// ══════════════════════════════════════

async function start() {
  // Auto-create table on first run
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS scores (
        id         SERIAL PRIMARY KEY,
        name       VARCHAR(20) NOT NULL,
        score      INTEGER NOT NULL DEFAULT 0,
        fights_won INTEGER DEFAULT 0,
        total_combos   INTEGER DEFAULT 0,
        total_overkill INTEGER DEFAULT 0,
        max_single_hit INTEGER DEFAULT 0,
        zones      INTEGER DEFAULT 0,
        elapsed_sec INTEGER DEFAULT 0,
        victory    BOOLEAN DEFAULT FALSE,
        ascension  INTEGER DEFAULT 0,
        hash       VARCHAR(16) NOT NULL,
        date       VARCHAR(10) NOT NULL,
        ip         VARCHAR(45),
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    await pool.query('CREATE INDEX IF NOT EXISTS idx_scores_score ON scores(score DESC)');
    await pool.query('CREATE INDEX IF NOT EXISTS idx_scores_name  ON scores(LOWER(name))');
    console.log('Database ready');
  } catch (err) {
    console.error('Database init failed:', err.message);
    process.exit(1);
  }

  app.listen(PORT, () => {
    console.log(`Spin & Sunder Leaderboard running on port ${PORT}`);
  });
}

start();
