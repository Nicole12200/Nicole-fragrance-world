'use strict';
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { db, UPLOADS } = require('./db');

const PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET_KEY || '';   // server-side only, never sent to a browser
const DELIVERY_FEE = Math.max(0, parseInt(process.env.DELIVERY_FEE || '0', 10) || 0);
const WHATSAPP = (process.env.WHATSAPP_NUMBER || '2348127260975').replace(/\D/g, '');
const SESSION_SECRET = process.env.SESSION_SECRET || (PROD ? '' : 'dev-only-secret-change-me');
if (!SESSION_SECRET || SESSION_SECRET.length < 16) {
  console.error('SESSION_SECRET must be set (16+ characters).');
  process.exit(1);
}
if (!PAYSTACK_SECRET) console.warn('PAYSTACK_SECRET_KEY is not set: checkout is disabled until you add it.');

/* ---------- admin account (one authorised person) ---------- */
(function bootstrapAdmin() {
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const pw = process.env.ADMIN_PASSWORD || '';
  if (!email) return console.warn('ADMIN_EMAIL is not set: admin login is disabled.');
  const row = db.prepare('SELECT * FROM admins ORDER BY id LIMIT 1').get();
  if (!row) {
    if (pw.length < 10) return console.warn('ADMIN_PASSWORD must be at least 10 characters to create the admin.');
    db.prepare('INSERT INTO admins(email, password_hash) VALUES (?, ?)').run(email, bcrypt.hashSync(pw, 12));
    console.log('Admin account created for', email);
  } else {
    if (row.email !== email) db.prepare('UPDATE admins SET email = ? WHERE id = ?').run(email, row.id);
    // Forgot your password? Set ADMIN_PASSWORD to a new one and ADMIN_RESET=1, restart once, then remove ADMIN_RESET.
    if (process.env.ADMIN_RESET === '1' && pw.length >= 10) {
      db.prepare('UPDATE admins SET password_hash = ? WHERE id = ?').run(bcrypt.hashSync(pw, 12), row.id);
      console.log('Admin password reset.');
    }
  }
})();

/* ---------- app + security headers ---------- */
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ['https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: PROD ? [] : null,
    },
  },
}));

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

/* ---------- Paystack helpers ---------- */
async function paystack(method, route, body) {
  if (!PAYSTACK_SECRET) throw new Error('Payments are not configured yet');
  const r = await fetch('https://api.paystack.co' + route, {
    method,
    headers: { Authorization: `Bearer ${PAYSTACK_SECRET}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.status === false) throw new Error(j.message || `Paystack error ${r.status}`);
  return j.data;
}

const markPaid = db.transaction((order, tx) => {
  const cur = db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id);
  if (cur.status === 'paid') return; // idempotent: webhook and browser verification can both arrive
  db.prepare(`UPDATE orders SET status='paid', paid_at=datetime('now'), gateway_response=?, paystack_id=? WHERE id=?`)
    .run(String(tx.gateway_response || 'Successful'), String(tx.id || ''), order.id);
  const dec = db.prepare('UPDATE products SET stock = MAX(stock - ?, 0) WHERE id = ?');
  for (const it of JSON.parse(order.items_json)) dec.run(it.qty, it.id);
});

/** Asks Paystack directly what happened. Only this function can mark an order paid. */
async function settle(reference) {
  const order = db.prepare('SELECT * FROM orders WHERE reference = ?').get(reference);
  if (!order || order.status === 'paid') return order;
  let tx;
  try {
    tx = await paystack('GET', '/transaction/verify/' + encodeURIComponent(reference));
  } catch (e) {
    console.error('verify failed for', reference, '-', e.message);
    return order; // stays pending; never assume success
  }
  if (tx.reference === order.reference) {
    if (tx.status === 'success') {
      if (tx.currency !== 'NGN' || Number(tx.amount) !== order.total * 100) {
        db.prepare(`UPDATE orders SET status='review', gateway_response=? WHERE id=?`)
          .run(`Amount mismatch: Paystack reports ${tx.amount / 100} ${tx.currency}, order total is ${order.total} NGN`, order.id);
      } else {
        markPaid(order, tx);
      }
    } else if (['failed', 'reversed'].includes(tx.status)) {
      db.prepare(`UPDATE orders SET status='failed', gateway_response=? WHERE id=? AND status <> 'paid'`)
        .run(String(tx.gateway_response || tx.status), order.id);
    }
    // 'abandoned' / 'ongoing' / 'pending' simply stay pending
  }
  return db.prepare('SELECT * FROM orders WHERE id = ?').get(order.id);
}

/* Webhook needs the raw body for signature checking, so it is registered before express.json(). */
app.post('/api/paystack/webhook', express.raw({ type: '*/*', limit: '1mb' }), (req, res) => {
  const sig = Buffer.from(req.get('x-paystack-signature') || '');
  const expected = Buffer.from(
    crypto.createHmac('sha512', PAYSTACK_SECRET || 'unset').update(req.body).digest('hex'));
  if (!PAYSTACK_SECRET || sig.length !== expected.length || !crypto.timingSafeEqual(sig, expected)) {
    return res.sendStatus(401);
  }
  res.sendStatus(200); // acknowledge fast; do the work after
  try {
    const ev = JSON.parse(req.body.toString('utf8'));
    if (ev.event === 'charge.success' && ev.data && ev.data.reference) {
      settle(String(ev.data.reference)).catch((e) => console.error('webhook settle', e.message));
    }
  } catch (e) { console.error('webhook parse', e.message); }
});

app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
// Browsers send this header from our own pages only; with SameSite=Strict cookies it blocks cross-site form posts.
app.use('/api', (req, res, next) => {
  if (!['GET', 'HEAD'].includes(req.method) && req.get('x-requested-with') !== 'fetch') return bad(res, 'Blocked request', 403);
  next();
});

/* ---------- public store API ---------- */
app.get('/api/store', (req, res) => {
  const collections = db.prepare('SELECT id, name FROM collections ORDER BY sort, name').all();
  const products = db.prepare(
    `SELECT id, name, description, price, collection_id, image, stock, featured
     FROM products ORDER BY (stock > 0) DESC, featured DESC, id DESC`).all();
  res.set('Cache-Control', 'no-store');
  res.json({ collections, products, deliveryFee: DELIVERY_FEE, whatsapp: WHATSAPP });
});

const checkoutLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many attempts. Please wait a few minutes.' } });

app.post('/api/checkout', checkoutLimiter, wrap(async (req, res) => {
  const c = req.body.customer || {};
  const name = String(c.name || '').trim(), email = String(c.email || '').trim().toLowerCase();
  const phone = String(c.phone || '').replace(/[^\d+]/g, ''), address = String(c.address || '').trim();
  const city = String(c.city || '').trim();
  if (name.length < 2 || name.length > 100) return bad(res, 'Please enter your full name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 120) return bad(res, 'Please enter a valid email address.');
  if (phone.replace(/\D/g, '').length < 10 || phone.length > 16) return bad(res, 'Please enter a valid phone number.');
  if (address.length < 5 || address.length > 300) return bad(res, 'Please enter your delivery address.');
  if (city.length < 2 || city.length > 80) return bad(res, 'Please enter your city and state.');

  const wanted = new Map();
  if (!Array.isArray(req.body.items) || !req.body.items.length || req.body.items.length > 50) return bad(res, 'Your cart is empty.');
  for (const it of req.body.items) {
    const id = parseInt(it.id, 10), qty = parseInt(it.qty, 10);
    if (!id || !(qty >= 1 && qty <= 50)) return bad(res, 'Invalid cart.');
    wanted.set(id, (wanted.get(id) || 0) + qty);
  }
  // Prices always come from the database, never from the browser.
  const items = [];
  for (const [id, qty] of wanted) {
    const p = db.prepare('SELECT id, name, price, stock FROM products WHERE id = ?').get(id);
    if (!p) return bad(res, 'An item in your cart is no longer available. Please refresh.', 409);
    if (p.stock < qty) return bad(res, p.stock > 0 ? `Only ${p.stock} of "${p.name}" left.` : `"${p.name}" is sold out.`, 409);
    items.push({ id: p.id, name: p.name, price: p.price, qty });
  }
  const subtotal = items.reduce((s, i) => s + i.price * i.qty, 0);
  const total = subtotal + DELIVERY_FEE;

  let order_no;
  do {
    const d = new Date().toISOString().slice(2, 10).replace(/-/g, '');
    order_no = `NFW-${d}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  } while (db.prepare('SELECT 1 FROM orders WHERE order_no = ?').get(order_no));
  const reference = 'NFW_' + crypto.randomBytes(12).toString('hex');

  const info = db.prepare(`INSERT INTO orders(order_no, reference, name, email, phone, address, city, items_json, subtotal, delivery_fee, total)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(order_no, reference, name, email, phone, address, city, JSON.stringify(items), subtotal, DELIVERY_FEE, total);
  try {
    const init = await paystack('POST', '/transaction/initialize', {
      email, amount: total * 100, currency: 'NGN', reference,
      callback_url: `${BASE_URL}/order.html?reference=${reference}`,
      metadata: { order_no, customer_name: name, phone },
    });
    res.json({ authorization_url: init.authorization_url, reference });
  } catch (e) {
    console.error('initialize failed', e.message);
    db.prepare(`UPDATE orders SET status='failed', gateway_response=? WHERE id=?`).run('Could not start payment', info.lastInsertRowid);
    bad(res, 'We could not start your payment. Please try again in a moment.', 502);
  }
}));

app.get('/api/orders/:reference', rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false }),
  wrap(async (req, res) => {
    if (!/^NFW_[a-f0-9]{24}$/.test(req.params.reference)) return bad(res, 'Order not found.', 404);
    let o = db.prepare('SELECT * FROM orders WHERE reference = ?').get(req.params.reference);
    if (!o) return bad(res, 'Order not found.', 404);
    if (o.status !== 'paid') o = await settle(o.reference);
    res.set('Cache-Control', 'no-store');
    res.json({
      order_no: o.order_no, reference: o.reference, status: o.status, name: o.name, phone: o.phone,
      address: o.address, city: o.city, items: JSON.parse(o.items_json), subtotal: o.subtotal,
      delivery_fee: o.delivery_fee, total: o.total, whatsapp: WHATSAPP,
    });
  }));

/* ---------- admin API ---------- */
const pwVersion = (hash) => crypto.createHash('sha256').update(hash).digest('hex').slice(0, 12);
const cookieOpts = { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/', maxAge: 7 * 24 * 3600 * 1000 };
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 12);

function requireAdmin(req, res, next) {
  try {
    const t = jwt.verify(req.cookies.nfw_admin || '', SESSION_SECRET, { algorithms: ['HS256'] });
    const a = db.prepare('SELECT id, email, password_hash FROM admins WHERE id = ?').get(t.sub);
    if (!a || t.v !== pwVersion(a.password_hash)) throw new Error('stale');
    req.admin = a;
    next();
  } catch { bad(res, 'Please log in.', 401); }
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again in 15 minutes.' } });

app.post('/api/admin/login', loginLimiter, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  const a = db.prepare('SELECT * FROM admins WHERE email = ?').get(email);
  const ok = await bcrypt.compare(pw, a ? a.password_hash : DUMMY_HASH); // same work whether or not the email exists
  if (!a || !ok) return bad(res, 'Wrong email or password.', 401);
  const token = jwt.sign({ sub: a.id, v: pwVersion(a.password_hash) }, SESSION_SECRET, { algorithm: 'HS256', expiresIn: '7d' });
  res.cookie('nfw_admin', token, cookieOpts).json({ email: a.email });
}));
app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('nfw_admin', { ...cookieOpts, maxAge: undefined }).json({ ok: true });
});

const admin = express.Router();
admin.use(requireAdmin);
admin.get('/me', (req, res) => res.json({ email: req.admin.email }));

admin.post('/password', wrap(async (req, res) => {
  const cur = String(req.body.current || ''), next = String(req.body.next || '');
  if (!(await bcrypt.compare(cur, req.admin.password_hash))) return bad(res, 'Current password is wrong.', 403);
  if (next.length < 10) return bad(res, 'New password must be at least 10 characters.');
  const hash = await bcrypt.hash(next, 12);
  db.prepare('UPDATE admins SET password_hash = ? WHERE id = ?').run(hash, req.admin.id);
  const token = jwt.sign({ sub: req.admin.id, v: pwVersion(hash) }, SESSION_SECRET, { algorithm: 'HS256', expiresIn: '7d' });
  res.cookie('nfw_admin', token, cookieOpts).json({ ok: true });
}));

/* images */
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024, files: 1 } });
function sniffExt(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg';
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP') return 'webp';
  return null;
}
function saveImage(file) {
  const ext = sniffExt(file.buffer);
  if (!ext) throw Object.assign(new Error('Photo must be a JPG, PNG or WebP image.'), { status: 400 });
  const name = crypto.randomBytes(12).toString('hex') + '.' + ext;
  fs.writeFileSync(path.join(UPLOADS, name), file.buffer);
  return name;
}
function removeImage(name) {
  if (name && /^[\w.-]+$/.test(name) && !db.prepare('SELECT 1 FROM products WHERE image = ?').get(name)) {
    fs.rm(path.join(UPLOADS, name), { force: true }, () => {});
  }
}

/* products */
function readProduct(b) {
  const name = String(b.name || '').trim(), description = String(b.description || '').trim();
  const price = parseInt(b.price, 10), stock = parseInt(b.stock, 10);
  const cid = b.collection_id ? parseInt(b.collection_id, 10) : null;
  if (!name || name.length > 120) return { error: 'Enter a product name (up to 120 characters).' };
  if (description.length > 2000) return { error: 'Description is too long.' };
  if (!(price >= 100 && price <= 100000000)) return { error: 'Enter a price in naira (at least 100).' };
  if (!(stock >= 0 && stock <= 100000)) return { error: 'Enter how many are in stock (0 or more).' };
  if (cid && !db.prepare('SELECT 1 FROM collections WHERE id = ?').get(cid)) return { error: 'Choose a collection.' };
  return { v: { name, description, price, stock, cid, featured: ['1', 'true', 'on'].includes(String(b.featured)) ? 1 : 0 } };
}
admin.get('/products', (req, res) => res.json(db.prepare(
  `SELECT p.*, c.name AS collection FROM products p LEFT JOIN collections c ON c.id = p.collection_id ORDER BY p.id DESC`).all()));
admin.post('/products', upload.single('image'), wrap(async (req, res) => {
  const r = readProduct(req.body); if (r.error) return bad(res, r.error);
  const image = req.file ? saveImage(req.file) : null, v = r.v;
  const info = db.prepare(`INSERT INTO products(name, description, price, collection_id, image, stock, featured) VALUES (?,?,?,?,?,?,?)`)
    .run(v.name, v.description, v.price, v.cid, image, v.stock, v.featured);
  res.status(201).json({ id: info.lastInsertRowid });
}));
admin.put('/products/:id', upload.single('image'), wrap(async (req, res) => {
  const old = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!old) return bad(res, 'Product not found.', 404);
  const r = readProduct(req.body); if (r.error) return bad(res, r.error);
  const image = req.file ? saveImage(req.file) : old.image, v = r.v;
  db.prepare(`UPDATE products SET name=?, description=?, price=?, collection_id=?, image=?, stock=?, featured=? WHERE id=?`)
    .run(v.name, v.description, v.price, v.cid, image, v.stock, v.featured, old.id);
  if (req.file) removeImage(old.image);
  res.json({ ok: true });
}));
admin.delete('/products/:id', (req, res) => {
  const old = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!old) return bad(res, 'Product not found.', 404);
  db.prepare('DELETE FROM products WHERE id = ?').run(old.id);
  removeImage(old.image);
  res.json({ ok: true });
});

/* collections */
const colName = (b) => String(b.name || '').trim().slice(0, 60);
admin.get('/collections', (req, res) => res.json(db.prepare(
  `SELECT c.id, c.name, (SELECT COUNT(*) FROM products p WHERE p.collection_id = c.id) AS products FROM collections c ORDER BY c.sort, c.name`).all()));
admin.post('/collections', (req, res) => {
  const name = colName(req.body); if (!name) return bad(res, 'Enter a collection name.');
  if (db.prepare('SELECT 1 FROM collections WHERE name = ?').get(name)) return bad(res, 'That collection already exists.', 409);
  const sort = db.prepare('SELECT COALESCE(MAX(sort), 0) + 1 AS s FROM collections').get().s;
  res.status(201).json({ id: db.prepare('INSERT INTO collections(name, sort) VALUES (?, ?)').run(name, sort).lastInsertRowid });
});
admin.put('/collections/:id', (req, res) => {
  const name = colName(req.body); if (!name) return bad(res, 'Enter a collection name.');
  const dup = db.prepare('SELECT id FROM collections WHERE name = ?').get(name);
  if (dup && String(dup.id) !== req.params.id) return bad(res, 'That collection already exists.', 409);
  db.prepare('UPDATE collections SET name = ? WHERE id = ?').run(name, req.params.id);
  res.json({ ok: true });
});
admin.delete('/collections/:id', (req, res) => {
  const n = db.prepare('SELECT COUNT(*) c FROM products WHERE collection_id = ?').get(req.params.id).c;
  if (n) return bad(res, `Move the ${n} product${n > 1 ? 's' : ''} in this collection to another one first.`, 409);
  db.prepare('DELETE FROM collections WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* orders */
admin.get('/orders', (req, res) => {
  const status = ['pending', 'paid', 'failed', 'review'].includes(req.query.status) ? req.query.status : null;
  const rows = db.prepare(`SELECT * FROM orders ${status ? 'WHERE status = ?' : ''} ORDER BY id DESC LIMIT 300`).all(...(status ? [status] : []));
  res.json(rows.map((o) => ({ ...o, items: JSON.parse(o.items_json), items_json: undefined })));
});
admin.patch('/orders/:id', (req, res) => {
  const f = String(req.body.fulfilment || '');
  if (!['new', 'packed', 'delivered'].includes(f)) return bad(res, 'Invalid status.');
  db.prepare('UPDATE orders SET fulfilment = ? WHERE id = ?').run(f, req.params.id);
  res.json({ ok: true });
});
app.use('/api/admin', admin);

/* ---------- static files ---------- */
app.use('/uploads', express.static(UPLOADS, {
  maxAge: '30d', index: false, dotfiles: 'deny',
  setHeaders: (res) => res.setHeader('X-Content-Type-Options', 'nosniff'),
}));
app.get('/admin', (req, res) => {
  res.set('X-Robots-Tag', 'noindex, nofollow').set('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'] }));

app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (err instanceof multer.MulterError) return bad(res, err.code === 'LIMIT_FILE_SIZE' ? 'Photo is too large (max 8MB).' : 'Upload failed.');
  console.error(err);
  bad(res, err.status && err.status < 500 ? err.message : 'Something went wrong.', err.status || 500);
});

app.listen(PORT, () => console.log(`Nicole Fragrance World running on ${BASE_URL}`));
