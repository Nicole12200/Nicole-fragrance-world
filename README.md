# Nicole Fragrance World: store, Paystack payments and admin dashboard

Node.js + Express + SQLite. Products, collections, orders, admin login and uploaded photos all live in one
data folder (`DATA_DIR`), so they are saved permanently as long as that folder is on a persistent disk.

## 1. What you need
- A host that runs Node 20+ **with a persistent disk**: Render (paid "Starter" plan + disk), Railway (add a Volume) or any VPS. Free plans without a disk will lose your products and photos on every restart.
- A Paystack account with live keys (Settings > API Keys & Webhooks).
- Your domain, or the free URL your host gives you.

## 2. Environment variables (set on your host, never in code)
| Name | Value |
|---|---|
| `NODE_ENV` | `production` |
| `BASE_URL` | Your public site address, e.g. `https://nicolefragrance.com` (no trailing slash) |
| `PAYSTACK_SECRET_KEY` | `sk_live_...` (use `sk_test_...` while testing) |
| `SESSION_SECRET` | A long random string (Render can generate it) |
| `ADMIN_EMAIL` | Your Gmail address. Only this account can log in |
| `ADMIN_PASSWORD` | A strong password, 10+ characters. Used once to create the account; stored hashed (bcrypt) |
| `DATA_DIR` | Folder on the persistent disk, e.g. `/var/data` |
| `DELIVERY_FEE` | Optional flat delivery fee in naira. Default 0 |
| `WHATSAPP_NUMBER` | Optional. Default `2348127260975` |

## 3. Deploy on Render (about 10 minutes)
1. Put this folder in a GitHub repository.
2. Render > New > Blueprint > pick the repo (it reads `render.yaml`). Fill in the variables above.
3. Wait for the deploy, then open your site. The 19 starter products from your photos load automatically on first start.
4. Open `https://your-site/admin` on your iPhone and log in. Tap Share > Add to Home Screen to keep it like an app.

On Railway: create a service from the repo, add a Volume mounted at `/data`, set `DATA_DIR=/data` and the variables above.

## 4. Paystack webhook (important)
Paystack dashboard > Settings > API Keys & Webhooks > set **Live Webhook URL** to
`https://your-site/api/paystack/webhook` (and the Test one too while testing). The server rejects any webhook whose signature does not match your secret key.

## 5. How payment safety works
- The browser only sends product ids and quantities. Prices and the total are re-calculated on the server from the database.
- Paystack is started server-side; your secret key never reaches the browser.
- An order becomes **paid** only after the server asks Paystack directly and confirms status is success, currency is NGN, the reference matches and the amount equals the order total (in kobo). The webhook and the confirmation page both use this same check and cannot double-count.
- A payment with a wrong amount is flagged "Needs review", never paid. Failed or pending payments are never shown as paid.
- Stock is reduced only when an order is confirmed paid.
- The WhatsApp button just opens a pre-filled message. It has no effect on payment status.

## 6. Running the store
Everything is under `/admin` (Products, Collections, Orders, Account):
- **Add product:** tap Add product, choose a photo from your phone (it is shrunk automatically), fill in name, price, stock and collection.
- **Out of stock:** set stock to 0. It shows as Sold out on the website.
- **New collection:** Collections > New collection, then pick it when editing products.
- **Orders:** paid orders show customer details and a delivery status you can update.
- Changes appear on the public site immediately.
- **Forgot your password?** Set `ADMIN_PASSWORD` to a new one and `ADMIN_RESET=1`, redeploy once, then delete `ADMIN_RESET`.

## 7. Local test
```
npm install
cp .env.example .env     # use sk_test_ key, BASE_URL=http://localhost:3000, NODE_ENV=development
npm start
```
Test card details are in the Paystack docs. For webhooks locally use a tunnel (e.g. ngrok).

## 8. Backups
Download the whole `DATA_DIR` folder (store.db and uploads/) from time to time.
