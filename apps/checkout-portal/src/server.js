import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateQrSvg } from './qr.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// In production, reliably ensure environment variables from .env are loaded if not already provided
if (!process.env.BASE_PAYMENT_API_URL && typeof process.loadEnvFile === 'function') {
  try {
    const rootEnv = path.resolve(__dirname, '../../../.env');
    if (fs.existsSync(rootEnv)) {
      process.loadEnvFile(rootEnv);
    }
  } catch {}
}

export class CheckoutServer {
  /**
   * @param {{
   *   apiBaseUrl?: string,
   *   helpPortalUrl?: string
   * }} options
   */
  constructor(options = {}) {
    try {
      const rootEnv = path.resolve(__dirname, '../../../.env');
      if (fs.existsSync(rootEnv)) {
        const raw = fs.readFileSync(rootEnv, 'utf8');
        for (const line of raw.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed.startsWith('BASE_PAYMENT_API_URL=')) {
            const val = trimmed.split('=')[1]?.trim();
            if (val) process.env.BASE_PAYMENT_API_URL = val.replace(/^["']|["']$/g, '');
          }
        }
      }
    } catch {}

    this.apiBaseUrl = options.apiBaseUrl || process.env.BASE_PAYMENT_API_URL || 'http://localhost:6100';
    this.htmlTemplatePath = path.join(__dirname, 'views', 'checkout.html');
    this.sdkScriptPath = path.join(__dirname, 'sdk', 'youpi-checkout.js');
    this.template = fs.readFileSync(this.htmlTemplatePath, 'utf8');
  }

  async fetchPaymentState(paymentId) {
    try {
      const internalPort = process.env.PAYMENT_API_PORT || 6100;
      const res = await fetch(`http://127.0.0.1:${internalPort}/api/v1/checkout/${paymentId}/state`, {
        headers: { 'X-Internal-Render': 'true' }
      });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  renderHtml(paymentId, state) {
    try {
      this.template = fs.readFileSync(this.htmlTemplatePath, 'utf8');
    } catch {}

    let html = this.template;

    const rawAppName = state?.branding?.appName || 'Oneleven';
    const appName = /youpi|adipay/i.test(rawAppName) ? 'Oneleven' : rawAppName;
    const primaryColor = state?.branding?.primaryColor || '#0b63e5';
    const merchantName = (!state?.merchantName || /^(merchant|merchant name|merchant checkout)$/i.test(state.merchantName)) ? appName : state.merchantName;
    const orderId = state?.orderId || '';
    const logoUrl = state?.branding?.logoUrl || '';
    const sidebarNotice = state?.branding?.sidebarNotice || 'Fast & Secure 256-Bit Encrypted Payments';
    const counterInstructions = state?.branding?.counterInstructions || 'Please visit the billing counter and present this screen to the cashier.';
    const vpa = state?.payeeVpa || state?.vpa || 'merchant@upi';

    // In production and localhost, use relative '' so browser requests hit the checkout portal /api proxy
    // This avoids cross-origin blocking, CORS errors, and tunnel DNS resolution issues.
    const clientApiBase = '';

    const indicator = state?.upiServerIndicator || { status: 'ISSUES', tier: 'RED', label: 'Server Facing Issues' };
    const tier = indicator.tier || (indicator.status === 'WORKING' ? 'GREEN' : (indicator.status === 'BUSY' ? 'YELLOW' : 'RED'));
    const healthClass = tier === 'GREEN' ? 'is-working' : (tier === 'YELLOW' ? 'is-busy' : 'is-issues');
    const healthLabel = indicator.label || (tier === 'GREEN' ? 'Server Is Working' : (tier === 'YELLOW' ? 'UPI Server Busy' : 'Server Facing Issues'));
    const alertStyle = tier === 'GREEN' ? 'none' : 'flex';
    const alertClass = tier === 'YELLOW' ? 'ypg-downtime-alert is-warning' : 'ypg-downtime-alert';
    const alertHeading = tier === 'YELLOW' ? 'UPI Server Busy' : 'UPI Server Facing Issues';
    const alertMsg = indicator.warning || (tier === 'YELLOW'
      ? 'Your payment may go through extra processing seconds.'
      : 'It is not recommended to pay by UPI right now as the server is facing downtime. We recommend paying by cash instead.');

    const sellingMode = state?.sellingMode || state?.branding?.sellingMode || 'ONLINE';
    const enabledMethods = state?.enabledMethods || state?.branding?.enabledPaymentMethods || ['UPI'];
    const showMethodBar = (enabledMethods && enabledMethods.length > 1) ? 'flex' : 'none';
    const tabCodStyle = (sellingMode === 'ONLINE' && enabledMethods.includes('COD')) ? 'display:inline-flex;' : 'display:none;';
    const tabCashStyle = (sellingMode === 'OFFLINE' && enabledMethods.includes('CASH_COUNTER')) ? 'display:inline-flex;' : 'display:none;';
    const tabCardStyle = (sellingMode === 'OFFLINE' && enabledMethods.includes('CARD_COUNTER')) ? 'display:inline-flex;' : 'display:none;';
    const pcCodStyle = (sellingMode === 'ONLINE' && enabledMethods.includes('COD')) ? 'display:block;' : 'display:none;';
    const pcCashStyle = (sellingMode === 'OFFLINE' && enabledMethods.includes('CASH_COUNTER')) ? 'display:block;' : 'display:none;';
    const pcCardStyle = (sellingMode === 'OFFLINE' && enabledMethods.includes('CARD_COUNTER')) ? 'display:block;' : 'display:none;';

    const downtimeAltBtnDisplay = ((sellingMode === 'ONLINE' && enabledMethods.includes('COD')) || (sellingMode === 'OFFLINE' && enabledMethods.includes('CASH_COUNTER'))) ? 'inline-block' : 'none';
    const downtimeAltBtnLabel = (sellingMode === 'ONLINE') ? 'Pay via Cash on Delivery Instead' : 'Pay by Cash at Till Instead';

    html = html.replaceAll('{{PAYMENT_ID}}', paymentId);
    html = html.replaceAll('{{API_BASE_URL}}', clientApiBase);
    html = html.replaceAll('{{APP_NAME}}', appName);
    html = html.replaceAll('{{PRIMARY_COLOR}}', primaryColor);
    html = html.replaceAll('{{MERCHANT_NAME}}', merchantName);
    html = html.replaceAll('{{ORDER_ID}}', orderId);
    html = html.replaceAll('{{AMOUNT}}', state?.amount || '0.00');
    html = html.replaceAll('{{VPA}}', vpa);
    // One-tap UPI app intent (mobile): the same URI the QR encodes,
    // delivered as an Android intent URL (scheme=upi + ACTION_VIEW) —
    // the hand-off form payment gateways use on mobile web. A bare
    // upi:// anchor makes several UPI apps loop through their
    // gallery-QR notice + bank-select screens without completing.
    // Button URI must match the QR URI exactly (same pa/pn/am/tn):
    // payeeName (account holder), note = orderId, no extra params.
    // A UUID note or generic merchant name makes some UPI apps
    // reject the payment even though the QR works.
    // Intent link stays clean: pa/pn/am + a plain word note only.
    // Long session/order codes in the note trip UPI risk policies
    // (Paytm Protect blocks intent payments to personal VPAs);
    // the QR keeps the full note for matching.
    const cleanUpiUri = (uri) => {
      try {
        const u = new URL(uri);
        u.searchParams.set('tn', 'Oneleven');
        return u.toString();
      } catch { return uri; }
    };
    const upiUri = cleanUpiUri(state?.upiUri ||
      `upi://pay?pa=${encodeURIComponent(vpa)}&pn=${encodeURIComponent(state?.payeeName || merchantName)}&am=${encodeURIComponent(state?.amount || '0.00')}`);
    const intentUri = upiUri.startsWith('upi://')
      ? 'intent://' + upiUri.slice('upi://'.length) +
        '#Intent;scheme=upi;action=android.intent.action.VIEW;end'
      : upiUri;
    const intentAttr = intentUri.replaceAll('&', '&amp;').replaceAll('"', '&quot;');
    html = html.replaceAll('{{UPI_URI}}', intentAttr);
    html = html.replaceAll('{{UPI_SCHEME_URI}}', upiUri.replaceAll('&', '&amp;').replaceAll('"', '&quot;'));
    html = html.replaceAll('{{LOGO_URL}}', logoUrl);
    html = html.replaceAll('{{SIDEBAR_NOTICE}}', sidebarNotice);
    html = html.replaceAll('{{COUNTER_INSTRUCTIONS}}', counterInstructions);
    html = html.replaceAll('{{SERVER_HEALTH_CLASS}}', healthClass);
    html = html.replaceAll('{{SERVER_HEALTH_LABEL}}', healthLabel);
    html = html.replaceAll('{{DOWNTIME_ALERT_STYLE}}', alertStyle);
    html = html.replaceAll('{{DOWNTIME_ALERT_CLASS}}', alertClass);
    html = html.replaceAll('{{DOWNTIME_HEADING}}', alertHeading);
    html = html.replaceAll('{{DOWNTIME_MSG}}', alertMsg);
    html = html.replaceAll('{{METHOD_SELECTOR_DISPLAY}}', showMethodBar);
    html = html.replaceAll('{{TAB_COD_STYLE}}', tabCodStyle);
    html = html.replaceAll('{{TAB_CASH_STYLE}}', tabCashStyle);
    html = html.replaceAll('{{TAB_CARD_STYLE}}', tabCardStyle);
    html = html.replaceAll('{{PC_COD_STYLE}}', pcCodStyle);
    html = html.replaceAll('{{PC_CASH_STYLE}}', pcCashStyle);
    html = html.replaceAll('{{PC_CARD_STYLE}}', pcCardStyle);
    html = html.replaceAll('{{DOWNTIME_ALT_BTN_DISPLAY}}', downtimeAltBtnDisplay);
    html = html.replaceAll('{{DOWNTIME_ALT_BTN_LABEL}}', downtimeAltBtnLabel);
    const safeState = state ? JSON.parse(JSON.stringify(state)) : {};
    if (safeState.branding && /youpi|adipay/i.test(safeState.branding.appName || '')) safeState.branding.appName = 'Oneleven';
    html = html.replaceAll('{{INITIAL_STATE_JSON}}', JSON.stringify(safeState).replaceAll('<', '\\u003c'));
    // Oneleven branding: user-facing names + logo (inline SVG of the Oneleven PG logo)
    html = html.replaceAll('YOUPI PG', 'Oneleven').replaceAll('YouPI PG', 'Oneleven')
      .replaceAll('YouPI\n          PG', 'Oneleven').replaceAll('New to YOUPI', 'New to Oneleven')
      .replaceAll('by YouPI', 'by Oneleven');
    const onelevenFavicon = '<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 100 100%27%3E%3Crect width=%27100%27 height=%27100%27 rx=%2724%27 fill=%27%23000%27/%3E%3Cpolygon points=%2747,29 60,29 60,71 47,71 47,47 41,53 41,42%27 fill=%27%231783d3%27/%3E%3C/svg%3E">';
    html = html.replace('</head>', onelevenFavicon + '</head>');
    const onelevenLogoScript = '<script>(function(){var l=document.getElementById("splashBrandLogo");var sh=document.getElementById("splashDefaultShield");if(l){l.src="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 100 100%27%3E%3Crect width=%27100%27 height=%27100%27 rx=%2724%27 fill=%27%23000%27/%3E%3Cpolygon points=%2747,29 60,29 60,71 47,71 47,47 41,53 41,42%27 fill=%27%231783d3%27/%3E%3C/svg%3E";l.style.display="block";if(sh)sh.style.display="none";}})();</' + 'script>';
    html = html.replace('</body>', onelevenLogoScript + '</body>');

    return html;
  }

  createServer() {
    return http.createServer(async (req, res) => {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;

      // Landing page: GET /
      if (pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
        res.end(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Oneleven — Payments</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 100 100%27%3E%3Crect width=%27100%27 height=%27100%27 rx=%2724%27 fill=%27%23000%27/%3E%3Cpolygon points=%2747,29 60,29 60,71 47,71 47,47 41,53 41,42%27 fill=%27%231783d3%27/%3E%3C/svg%3E">
<style>
  *{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#070b14;color:#eef4fb;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px}
  .card{text-align:center;max-width:440px;width:100%}
  .logo{width:92px;height:92px;border-radius:24px;box-shadow:0 18px 50px rgba(23,131,211,.35)}
  h1{font-size:46px;margin:20px 0 4px;letter-spacing:-1.5px}
  .tag{color:#7db9e8;font-weight:700;letter-spacing:3px;font-size:12px;text-transform:uppercase}
  p{color:#9fb0c3;font-size:16px;line-height:1.55}
  .dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#2f9e6e;margin-right:8px}
  a.btn{display:inline-block;margin-top:18px;background:#1783d3;color:#fff;text-decoration:none;font-weight:700;padding:13px 30px;border-radius:12px}
  .features{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-top:26px}
  .features span{border:1px solid #1d2a3f;background:#0b1220;color:#c7d5e6;border-radius:999px;padding:7px 13px;font-size:13px}
</style></head><body><div class="card">
  <svg class="logo" viewBox="0 0 100 100" aria-label="Oneleven logo"><rect width="100" height="100" rx="24" fill="#000"/><polygon points="47,29 60,29 60,71 47,71 47,47 41,53 41,42" fill="#1783d3"/></svg>
  <h1>Oneleven</h1>
  <div class="tag">Payments</div>
  <p>Accept UPI payments, verified automatically.</p>
  <p><span class="dot"></span>Payment gateway is running. Checkout pages open from a payment link.</p>
  <a class="btn" href="/admin">Open Admin Panel</a>
  <div class="features"><span>Instant UPI Checkout</span><span>Auto Verification</span><span>Merchant Dashboard</span></div>
</div></body></html>`);
        return;
      }

      // Admin panel proxy: /admin and /admin/* -> Payment Core API (6100),
      // which serves the dashboard behind the owner sign-in gate
      // (/admin/login). /api/services, /api/logs/* and every other /api/*
      // also go to 6100 below, where the guard requires a session.
      if (pathname === '/admin' || pathname.startsWith('/admin/')) {
        const adminPort = Number(process.env.PAYMENT_API_PORT || 6100);
        const proxyReq = http.request({
          hostname: '127.0.0.1',
          port: adminPort,
          path: req.url,
          method: req.method,
          headers: {
            ...req.headers,
            host: `localhost:${adminPort}`,
            'x-forwarded-host': req.headers.host || '',
            'x-forwarded-proto': req.headers['x-forwarded-proto'] || 'https'
          }
        }, (proxyRes) => {
          res.writeHead(proxyRes.statusCode, proxyRes.headers);
          proxyRes.pipe(res);
        });
        proxyReq.on('error', (err) => {
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end('Admin panel unavailable');
          }
        });
        req.pipe(proxyReq);
        return;
      }

      // Gmail OAuth proxy: /oauth/* -> Gmail Observer (6003), so the
      // Google redirect lands on this public host.
      if (pathname === '/oauth' || pathname.startsWith('/oauth/')) {
        const gmailPort = Number(process.env.GMAIL_OBSERVER_PORT || 6003);
        const proxyReq = http.request({
          hostname: '127.0.0.1',
          port: gmailPort,
          path: req.url,
          method: req.method,
          headers: {
            ...req.headers,
            host: `localhost:${gmailPort}`,
            'x-forwarded-host': req.headers.host || '',
            'x-forwarded-proto': req.headers['x-forwarded-proto'] || 'https'
          }
        }, (proxyRes) => {
          res.writeHead(proxyRes.statusCode, proxyRes.headers);
          proxyRes.pipe(res);
        });
        proxyReq.on('error', (err) => {
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end('Gmail observer unavailable');
          }
        });
        req.pipe(proxyReq);
        return;
      }

      // Health
      if (pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'UP', service: 'checkout-portal' }));
        return;
      }

      // Transparent API Proxy: /api/* -> Payment Core REST API
      if (pathname.startsWith('/api/')) {
        const targetPort = Number(process.env.PAYMENT_API_PORT || 6100);
        const proxyReq = http.request({
          hostname: '127.0.0.1',
          port: targetPort,
          path: req.url,
          method: req.method,
          headers: {
            ...req.headers,
            host: `localhost:${targetPort}`,
            'x-forwarded-host': req.headers.host || '',
            'x-forwarded-proto': req.headers['x-forwarded-proto'] || 'https'
          }
        }, (proxyRes) => {
          res.writeHead(proxyRes.statusCode, proxyRes.headers);
          proxyRes.pipe(res);
        });

        proxyReq.on('error', (err) => {
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Gateway API unavailable', details: err.message }));
          }
        });

        req.pipe(proxyReq);
        return;
      }

      // Official SDK script: GET /youpi.js or /sdk/youpi-checkout.js
      if (pathname === '/youpi.js' || pathname === '/sdk/youpi.js' || pathname === '/sdk/youpi-checkout.js') {
        try {
          const resolvedSdkPath = fs.existsSync(path.join(__dirname, 'sdk', 'youpi.js'))
            ? path.join(__dirname, 'sdk', 'youpi.js')
            : this.sdkScriptPath;
          const sdkContent = fs.readFileSync(resolvedSdkPath, 'utf8');
          res.writeHead(200, {
            'Content-Type': 'application/javascript; charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0',
            'Pragma': 'no-cache',
            'Expires': '0',
            'Access-Control-Allow-Origin': '*'
          });
          res.end(sdkContent);
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('Error loading SDK: ' + err.message);
        }
        return;
      }

      // Static icons: GET /icons/:filename
      if (pathname.startsWith('/icons/')) {
        const iconName = path.basename(pathname);
        const iconPath = path.join(__dirname, '..', 'public', 'icons', iconName);
        if (fs.existsSync(iconPath)) {
          const ext = path.extname(iconName).toLowerCase();
          const contentType = ext === '.png' ? 'image/png' : ext === '.svg' ? 'image/svg+xml' : 'image/jpeg';
          res.writeHead(200, {
            'Content-Type': contentType,
            'Cache-Control': 'public, max-age=86400',
            'Access-Control-Allow-Origin': '*'
          });
          fs.createReadStream(iconPath).pipe(res);
          return;
        }
      }

      // QR SVG: GET /checkout/:id/qr.svg (Direct from merchant receiving account)
      const qrMatch = pathname.match(/^\/checkout\/([^/]+)\/qr\.svg$/);
      if (qrMatch) {
        const paymentId = qrMatch[1];
        const state = await this.fetchPaymentState(paymentId);
        const upiUri = state?.upiUri || `upi://pay?pa=${encodeURIComponent(state?.payeeVpa || 'merchant@upi')}&pn=${encodeURIComponent(state?.merchantName || 'Store')}&am=${encodeURIComponent(state?.amount || '100.00')}&tn=${encodeURIComponent(paymentId)}`;

        const svg = generateQrSvg(upiUri, 220);
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml',
          'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0',
          'Pragma': 'no-cache',
          'Expires': '0',
          'Access-Control-Allow-Origin': '*'
        });
        res.end(svg);
        return;
      }

      // Checkout Page: GET /checkout/:id
      const checkoutMatch = pathname.match(/^\/checkout\/([^/]+)$/);
      if (checkoutMatch) {
        const paymentId = checkoutMatch[1];
        const state = await this.fetchPaymentState(paymentId);

        const rendered = this.renderHtml(paymentId, state);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0',
          'Pragma': 'no-cache',
          'Expires': '0',
          'Access-Control-Allow-Origin': '*'
        });
        res.end(rendered);
        return;
      }

      // Not found
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Checkout Page Not Found');
    });
  }
}
