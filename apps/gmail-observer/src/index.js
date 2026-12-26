import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GmailObserverServer } from './server.js';
import { GmailPoller } from './gmail-poller.js';

export function startGmailObserver(port = null, options = {}) {
  const finalPort = port || Number(process.env.GMAIL_OBSERVER_PORT || 6003);
  const poller = new GmailPoller(options);
  const observerServer = new GmailObserverServer({ poller, ...options });
  const rawServer = observerServer.createServer();

  // Boot auto-start: if a refresh token is already saved in the DB,
  // resume polling without waiting for a manual connect. The payment
  // API may still be starting, so retry a few times.
  (async () => {
    if (!poller.apiBaseUrl || poller.apiBaseUrl.includes('gauravtesting.online')) {
      poller.apiBaseUrl = `http://127.0.0.1:${process.env.PAYMENT_API_PORT || 6100}`;
    }
    for (let attempt = 0; attempt < 10 && !poller.isRunning; attempt++) {
      await poller.fetchCredentialsFromPaymentApi().catch(() => {});
      if (poller.credentials?.refreshToken) {
        console.log('[Gmail Observer] Saved refresh token found, auto-starting poller');
        poller.start();
        break;
      }
      await new Promise(r => { const t = setTimeout(r, 3000); t.unref?.(); });
    }
  })().catch(() => {});

  return new Promise(resolve => {
    const instance = rawServer.listen(finalPort, () => {
      console.log(`[Gmail Observer] Service listening on port ${finalPort}`);
      resolve({
        poller,
        port: finalPort,
        close: () => new Promise(cb => {
          poller.stop();
          instance.close(cb);
        })
      });
    });
  });
}

// Auto-run if executed directly as main script
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startGmailObserver();
}
