// Observe only the task-owned tab. Google handles login and consent normally;
// this base transport never modifies requests or responses.
const DELEGATED_CALLBACK_PREFIXES = [
  'com.google.sso.770921216749-kqvhihsqd63dr46o88729vktvhod06f5:/authCallback',
  'com.google.sso.532713016892-ev29m8tv9gejefcvvv1o3coj5bhkc1ar:/authCallback'
];

export class NativeAuthTransport {
  constructor(api, relay) {
    this.api = api;
    this.relay = relay;
    this.attached = new Map();

    api.webRequest?.onCompleted?.addListener(
      (details) => {
        const item = this.attached.get(details.tabId);
        if (!item || details.frameId !== 0 || details.statusCode < 400) return;
        try {
          if (new URL(details.url).origin !== 'https://accounts.google.com') return;
        } catch {
          return;
        }
        item.stage = 'google_request_rejected';
        item.googleStatus = details.statusCode;
      },
      { urls: ['https://accounts.google.com/*'], types: ['main_frame'] }
    );

    api.webRequest?.onBeforeRedirect?.addListener(
      (details) => {
        if (details.frameId !== 0) return;
        const item = this.attached.get(details.tabId);
        if (!item) return;
        try {
          if (new URL(details.url).origin !== 'https://accounts.google.com') return;
        } catch {
          return;
        }
        this.relay.capture(details.tabId, details.redirectUrl);
      },
      { urls: ['https://accounts.google.com/*'], types: ['main_frame'] }
    );

    const observe = (details) => {
      if (details.frameId === 0 && this.attached.has(details.tabId)) {
        this.relay.capture(details.tabId, details.url);
      }
    };

    const navigationFilter = {
      url: [
        { hostEquals: 'accounts.google.com' },
        ...DELEGATED_CALLBACK_PREFIXES.map((urlPrefix) => ({ urlPrefix }))
      ]
    };

    api.webNavigation?.onBeforeNavigate?.addListener(observe, navigationFilter);
    api.webNavigation?.onCommitted?.addListener(observe, navigationFilter);
    api.webNavigation?.onErrorOccurred?.addListener(observe, navigationFilter);
  }

  async attach(item) {
    this.attached.set(item.target, item);
  }

  async detach(tabId) {
    this.attached.delete(tabId);
  }
}
