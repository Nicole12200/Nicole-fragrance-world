'use strict';
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const UPLOADS = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOADS, { recursive: true });

const db = new Database(path.join(DATA_DIR, 'store.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS collections (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, sort INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  price INTEGER NOT NULL, collection_id INTEGER REFERENCES collections(id) ON DELETE SET NULL,
  image TEXT, stock INTEGER NOT NULL DEFAULT 0, featured INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY, order_no TEXT NOT NULL UNIQUE, reference TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, city TEXT NOT NULL,
  items_json TEXT NOT NULL, subtotal INTEGER NOT NULL, delivery_fee INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',      -- pending | paid | failed | review
  fulfilment TEXT NOT NULL DEFAULT 'new',      -- new | packed | delivered
  gateway_response TEXT, paystack_id TEXT, paid_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at DESC);
`);

// First run only: load the starter catalogue and copy its photos into persistent storage.
if (db.prepare('SELECT COUNT(*) c FROM collections').get().c === 0 &&
    db.prepare('SELECT COUNT(*) c FROM products').get().c === 0) {
  const seedFile = path.join(__dirname, 'seed', 'products.json');
  if (fs.existsSync(seedFile)) {
    const seed = JSON.parse(fs.readFileSync(seedFile, 'utf8'));
    const addCol = db.prepare('INSERT INTO collections(name, sort) VALUES (?, ?)');
    const addProd = db.prepare(`INSERT INTO products(name, description, price, collection_id, image, stock, featured)
      VALUES (?, ?, ?, (SELECT id FROM collections WHERE name = ?), ?, ?, ?)`);
    db.transaction(() => {
      seed.collections.forEach((n, i) => addCol.run(n, i));
      for (const p of seed.products) {
        const src = path.join(__dirname, 'seed', 'images', p.image);
        const dst = path.join(UPLOADS, p.image);
        if (fs.existsSync(src) && !fs.existsSync(dst)) fs.copyFileSync(src, dst);
        addProd.run(p.name, p.description, p.price, p.collection, p.image, p.stock, p.featured);
      }
    })();
    console.log(`Seeded ${seed.products.length} starter products.`);
  }
}

module.exports = { db, UPLOADS };
