interface InpageMessage {
  type: string;
  payload?: any;
  requestId?: string;
}

const pendingRequests = new Map<
  string,
  { resolve: (value: any) => void; reject: (reason: any) => void }
>();

window.addEventListener('message', event => {
  if (event.source !== window) return;
  if (!event.data || event.data.direction !== 'from-page-script') return;

  const message = event.data.message as InpageMessage;

  if (message.type === 'RURU_AUTOFILL_RESPONSE' && message.requestId) {
    const pending = pendingRequests.get(message.requestId);
    if (pending) {
      pendingRequests.delete(message.requestId);
      if (message.payload?.success) {
        pending.resolve(message.payload);
      } else {
        pending.reject(new Error(message.payload?.error || 'Autofill failed'));
      }
    }
  }
});

function sendToBackground(message: InpageMessage): Promise<any> {
  return new Promise((resolve, reject) => {
    const requestId = crypto.randomUUID();
    pendingRequests.set(requestId, { resolve, reject });

    window.postMessage(
      {
        direction: 'from-content-script',
        message: { ...message, requestId },
      },
      window.location.origin
    );

    setTimeout(() => {
      if (pendingRequests.has(requestId)) {
        pendingRequests.delete(requestId);
        reject(new Error('Message timeout'));
      }
    }, 5000);
  });
}

export async function requestAutofill(itemId: string): Promise<void> {
  await sendToBackground({ type: 'AUTOFILL_CREDENTIAL', payload: { itemId } });
}

export async function getPageCredentials(): Promise<any[]> {
  return sendToBackground({ type: 'GET_PAGE_CREDENTIALS' });
}
