import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

function createMockChrome() {
  return {
    runtime: {
      onMessage: {
        addListener: vi.fn(),
      },
    },
  };
}

describe('isTopFrame', () => {
  let isTopFrame: () => boolean;
  let originalWindow: Window & typeof globalThis;
  let originalChrome: any;

  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    originalWindow = global.window;
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
  });

  afterEach(() => {
    global.window = originalWindow;
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  async function setupWindow(windowObj: any): Promise<() => boolean> {
    global.window = windowObj;
    vi.resetModules();
    const contentModule = await import('../src/content/index');
    return (contentModule as any).isTopFrame;
  }

  it('returns true for top-level window', async () => {
    const win = {
      self: {},
      top: {},
    } as any;
    win.self = win;
    win.top = win;

    isTopFrame = await setupWindow(win);
    expect(isTopFrame()).toBe(true);
  });

  it('returns false for iframe', async () => {
    const parentWindow = {} as any;
    const childWindow = {
      self: {},
      top: parentWindow,
    } as any;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });
});

describe('originsMatchExactly', () => {
  let originsMatchExactly: (itemOrigin: string, pageOrigin: string) => boolean;
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
    const contentModule = await import('../src/content/index');
    originsMatchExactly = (contentModule as any).originsMatchExactly;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('returns true for exact same origin', () => {
    expect(originsMatchExactly('https://example.com', 'https://example.com')).toBe(true);
  });

  it('returns false for different scheme (http vs https)', () => {
    expect(originsMatchExactly('https://example.com', 'http://example.com')).toBe(false);
  });

  it('returns false for different host', () => {
    expect(originsMatchExactly('https://example.com', 'https://evil.com')).toBe(false);
  });

  it('returns false for different port', () => {
    expect(originsMatchExactly('https://example.com:8443', 'https://example.com')).toBe(false);
    expect(originsMatchExactly('https://example.com', 'https://example.com:8443')).toBe(false);
  });

  it('returns false for https item on http page', () => {
    expect(originsMatchExactly('https://example.com', 'http://example.com')).toBe(false);
  });

  it('returns false for http item on https page', () => {
    expect(originsMatchExactly('http://example.com', 'https://example.com')).toBe(false);
  });

  it('allows http on localhost', () => {
    expect(originsMatchExactly('http://localhost', 'http://localhost')).toBe(true);
    expect(originsMatchExactly('http://localhost:3000', 'http://localhost:3000')).toBe(true);
  });

  it('allows http on 127.0.0.1', () => {
    expect(originsMatchExactly('http://127.0.0.1', 'http://127.0.0.1')).toBe(true);
    expect(originsMatchExactly('http://127.0.0.1:3000', 'http://127.0.0.1:3000')).toBe(true);
  });

  it('rejects http on non-localhost', () => {
    expect(originsMatchExactly('http://example.com', 'http://example.com')).toBe(false);
    expect(originsMatchExactly('http://192.168.1.1', 'http://192.168.1.1')).toBe(false);
  });

  it('returns false for invalid URLs', () => {
    expect(originsMatchExactly('not-a-url', 'https://example.com')).toBe(false);
    expect(originsMatchExactly('https://example.com', 'not-a-url')).toBe(false);
  });
});

describe('isElementVisible', () => {
  let isElementVisible: (element: HTMLElement) => boolean;
  let originalWindow: Window & typeof globalThis;
  let originalDocument: Document;
  let originalChrome: any;

  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    originalWindow = global.window;
    originalDocument = global.document;
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
  });

  afterEach(() => {
    global.window = originalWindow;
    global.document = originalDocument;
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  async function setupVisibilityTest(elementStyles: Partial<CSSStyleDeclaration> = {}): Promise<() => boolean> {
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: 10,
      left: 10,
      right: 110,
      bottom: 40,
    }));
    element.offsetWidth = 100;
    element.offsetHeight = 30;

    const computedStyle: CSSStyleDeclaration = {
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      position: 'static',
      ...elementStyles,
    } as CSSStyleDeclaration;

    global.window = {
      innerWidth: 1024,
      innerHeight: 768,
      getComputedStyle: vi.fn(() => computedStyle),
      documentElement: { clientWidth: 1024, clientHeight: 768 },
    } as any;

    global.document = {
      createElement: vi.fn(() => element),
      querySelectorAll: vi.fn(() => []),
    } as any;

    const contentModule = await import('../src/content/index');
    return (contentModule as any).isElementVisible;
  }

  it('returns true for visible element', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(true);
  });

  it('returns false for display: none', async () => {
    const checkVisible = await setupVisibilityTest({ display: 'none' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for visibility: hidden', async () => {
    const checkVisible = await setupVisibilityTest({ visibility: 'hidden' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for opacity: 0', async () => {
    const checkVisible = await setupVisibilityTest({ opacity: '0' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for zero width and height', async () => {
    const element = document.createElement('input');
    element.offsetWidth = 0;
    element.offsetHeight = 0;
    element.getBoundingClientRect = vi.fn(() => ({
      width: 0,
      height: 0,
      top: 10,
      left: 10,
      right: 10,
      bottom: 10,
    }));

    global.window = {
      innerWidth: 1024,
      innerHeight: 768,
      getComputedStyle: vi.fn(() => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
      })),
      documentElement: { clientWidth: 1024, clientHeight: 768 },
    } as any;

    const contentModule = await import('../src/content/index');
    const isElementVisible = (contentModule as any).isElementVisible;
    expect(isElementVisible(element)).toBe(false);
  });

  it('returns false for element off-screen (left)', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: 10,
      left: -200,
      right: -100,
      bottom: 40,
    }));
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for element off-screen (right)', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: 10,
      left: 1100,
      right: 1200,
      bottom: 40,
    }));
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for element off-screen (top)', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: -200,
      left: 10,
      right: 110,
      bottom: -170,
    }));
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for element off-screen (bottom)', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: 800,
      left: 10,
      right: 110,
      bottom: 830,
    }));
    expect(checkVisible(element)).toBe(false);
  });
});

describe('getMatchingCredentials origin matching', () => {
  let getMatchingCredentials: (origin: string) => Promise<any[]>;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();

    global.chrome = {
      runtime: {
        sendMessage: vi.fn((msg, cb) => {
          if (msg.type === 'GET_ITEMS') {
            cb({
              success: true,
              items: [
                { id: '1', type: 'password', title: 'Test', username: 'user', password: 'pass', url: 'https://example.com/login' },
                { id: '2', type: 'password', title: 'Test2', username: 'user2', password: 'pass2', url: 'http://localhost:3000/login' },
                { id: '3', type: 'password', title: 'Test3', username: 'user3', password: 'pass3', url: 'https://example.com:8443/login' },
              ],
            });
          }
        }),
      },
    } as any;

    const contentModule = await import('../src/content/index');
    getMatchingCredentials = (contentModule as any).getMatchingCredentials;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('matches exact https origin', async () => {
    const credentials = await getMatchingCredentials('https://example.com');
    expect(credentials).toHaveLength(1);
    expect(credentials[0].id).toBe('1');
  });

  it('does not match http when item is https', async () => {
    const credentials = await getMatchingCredentials('http://example.com');
    expect(credentials).toHaveLength(0);
  });

  it('matches http on localhost', async () => {
    const credentials = await getMatchingCredentials('http://localhost:3000');
    expect(credentials).toHaveLength(1);
    expect(credentials[0].id).toBe('2');
  });

  it('does not match different port', async () => {
    const credentials = await getMatchingCredentials('https://example.com:8443');
    expect(credentials).toHaveLength(1);
    expect(credentials[0].id).toBe('3');
  });

  it('does not match default port when item has explicit port', async () => {
    const credentials = await getMatchingCredentials('https://example.com');
    expect(credentials.some(c => c.id === '3')).toBe(false);
  });
});

describe('isTopFrame', () => {
  let isTopFrame: () => boolean;
  let originalWindow: Window & typeof globalThis;
  let originalChrome: any;

  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    originalWindow = global.window;
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
  });

  afterEach(() => {
    global.window = originalWindow;
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  async function setupWindow(windowObj: any): Promise<() => boolean> {
    global.window = windowObj;
    vi.resetModules();
    const contentModule = await import('../src/content/index');
    return (contentModule as any).isTopFrame;
  }

  it('returns true for top-level window', async () => {
    const win = {
      self: {},
      top: {},
    } as any;
    win.self = win;
    win.top = win;

    isTopFrame = await setupWindow(win);
    expect(isTopFrame()).toBe(true);
  });

  it('returns false for iframe', async () => {
    const parentWindow = {} as any;
    const childWindow = {
      self: {},
      top: parentWindow,
    } as any;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });

  it('returns false for nested iframe', async () => {
    const topWindow = {} as any;
    const middleWindow = {
      top: topWindow,
    } as any;

    const childWindow = {
      self: {},
      top: topWindow,
      parent: middleWindow,
    } as any;

    topWindow.parent = topWindow;
    middleWindow.parent = topWindow;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });

  it('returns false for deeply nested iframe', async () => {
    const topWindow = {} as any;
    const grandparentWindow = {
      parent: topWindow,
    } as any;

    const parentWindow = {
      parent: grandparentWindow,
    } as any;

    const childWindow = {
      self: {},
      top: topWindow,
      parent: parentWindow,
    } as any;

    topWindow.parent = topWindow;
    grandparentWindow.parent = topWindow;
    parentWindow.parent = grandparentWindow;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });

  it('returns false when cross-origin access throws', async () => {
    const parentWindow = {
      get location() {
        throw new Error('Cross-origin access denied');
      },
      parent: null,
    } as any;

    const childWindow = {
      self: {},
      top: parentWindow,
      parent: parentWindow,
    } as any;

    parentWindow.parent = parentWindow;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });
});

describe('showSavePrompt uses closed Shadow DOM', () => {
  let showSavePrompt: (form: any, usernameField: any, passwordField: any, isUpdate?: boolean) => Promise<void>;
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    global.chrome = createMockChrome();

    const attachShadowSpy = vi.fn(() => ({
      appendChild: vi.fn(),
      querySelectorAll: vi.fn(() => []),
    }));

    const createElementMock = vi.fn((tag: string) => {
      if (tag === 'div') {
        return {
          style: {},
          className: '',
          innerHTML: '',
          appendChild: vi.fn(),
          remove: vi.fn(),
          querySelectorAll: vi.fn(() => []),
          attachShadow: attachShadowSpy,
        };
      }
      return {
        style: {},
        textContent: '',
        appendChild: vi.fn(),
      };
    });

    global.document = {
      createElement: createElementMock,
      head: { appendChild: vi.fn() },
      body: { appendChild: vi.fn() },
      querySelectorAll: vi.fn(() => []),
      querySelector: vi.fn(),
    } as any;

    global.window = {
      location: { origin: 'https://example.com', href: 'https://example.com/login' },
      getComputedStyle: vi.fn(() => ({
        position: 'static',
        display: 'block',
        visibility: 'visible',
        opacity: '1',
      })),
      crypto: { randomUUID: vi.fn(() => 'test-uuid') },
    } as any;

    const contentModule = await import('../src/content/index');
    showSavePrompt = (contentModule as any).showSavePrompt;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('creates closed shadow DOM for save prompt', async () => {
    const attachShadowSpy = vi.fn(() => ({
      appendChild: vi.fn(),
      querySelectorAll: vi.fn(() => []),
    }));

    (global.document as any).createElement = vi.fn((tag: string) => {
      if (tag === 'div') {
        return {
          style: {},
          className: '',
          innerHTML: '',
          appendChild: vi.fn(),
          remove: vi.fn(),
          querySelectorAll: vi.fn(() => []),
          attachShadow: attachShadowSpy,
        };
      }
      return {
        style: {},
        textContent: '',
        appendChild: vi.fn(),
      };
    });

    (global.document.head as any).appendChild = vi.fn();
    (global.document.body as any).appendChild = vi.fn();

    (global.window as any).getComputedStyle = vi.fn(() => ({
      position: 'static',
      display: 'block',
      visibility: 'visible',
      opacity: '1',
    }));

    const form = { appendChild: vi.fn() } as any;
    const usernameField = { type: 'text', value: 'testuser' } as any;
    const passwordField = { type: 'password', value: 'testpass' } as any;

    await showSavePrompt(form, usernameField, passwordField, false);

    expect(attachShadowSpy).toHaveBeenCalledWith({ mode: 'closed' });
  });
});

describe('INV-AUTOFILL-1: Autofill only in top frame', () => {
  let isTopFrame: () => boolean;
  let originalWindow: Window & typeof globalThis;
  let originalChrome: any;

  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    originalWindow = global.window;
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
  });

  afterEach(() => {
    global.window = originalWindow;
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  async function setupWindow(windowObj: any): Promise<() => boolean> {
    global.window = windowObj;
    vi.resetModules();
    const contentModule = await import('../src/content/index');
    return (contentModule as any).isTopFrame;
  }

  it('returns false for cross-origin iframe (INV-AUTOFILL-2)', async () => {
    const parentWindow = {
      location: { origin: 'https://parent.com' },
      parent: null,
    } as any;
    parentWindow.parent = parentWindow;

    const childWindow = {
      self: {},
      top: parentWindow,
      parent: parentWindow,
      location: { origin: 'https://child.com' },
    } as any;
    childWindow.self = childWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });

  it('returns false for nested cross-origin iframe', async () => {
    const topWindow = {
      location: { origin: 'https://top.com' },
      parent: null,
    } as any;
    topWindow.parent = topWindow;

    const middleWindow = {
      top: topWindow,
      parent: topWindow,
      location: { origin: 'https://middle.com' },
    } as any;

    const childWindow = {
      self: {},
      top: topWindow,
      parent: middleWindow,
      location: { origin: 'https://child.com' },
    } as any;
    childWindow.self = childWindow;

    topWindow.parent = topWindow;
    middleWindow.parent = topWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });

  it('returns false when cross-origin access throws', async () => {
    const parentWindow = {
      get location() {
        throw new Error('Cross-origin access denied');
      },
      parent: null,
    } as any;

    const childWindow = {
      self: {},
      top: parentWindow,
      parent: parentWindow,
    } as any;
    childWindow.self = childWindow;
    parentWindow.parent = parentWindow;

    isTopFrame = await setupWindow(childWindow);
    expect(isTopFrame()).toBe(false);
  });
});

describe('INV-AUTOFILL-2: Autofill never in hidden iframes', () => {
  let isElementVisible: (element: HTMLElement) => boolean;
  let originalWindow: Window & typeof globalThis;
  let originalDocument: Document;
  let originalChrome: any;

  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    originalWindow = global.window;
    originalDocument = global.document;
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
  });

  afterEach(() => {
    global.window = originalWindow;
    global.document = originalDocument;
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  async function setupVisibilityTest(elementStyles: Partial<CSSStyleDeclaration> = {}): Promise<() => boolean> {
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: 10,
      left: 10,
      right: 110,
      bottom: 40,
    }));
    element.offsetWidth = 100;
    element.offsetHeight = 30;

    const computedStyle: CSSStyleDeclaration = {
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      position: 'static',
      ...elementStyles,
    } as CSSStyleDeclaration;

    global.window = {
      innerWidth: 1024,
      innerHeight: 768,
      getComputedStyle: vi.fn(() => computedStyle),
      documentElement: { clientWidth: 1024, clientHeight: 768 },
    } as any;

    global.document = {
      createElement: vi.fn(() => element),
      querySelectorAll: vi.fn(() => []),
    } as any;

    const contentModule = await import('../src/content/index');
    return (contentModule as any).isElementVisible;
  }

  it('returns false for iframe with display: none', async () => {
    const checkVisible = await setupVisibilityTest({ display: 'none' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for iframe with visibility: hidden', async () => {
    const checkVisible = await setupVisibilityTest({ visibility: 'hidden' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for iframe with opacity: 0', async () => {
    const checkVisible = await setupVisibilityTest({ opacity: '0' });
    const element = document.createElement('input');
    expect(checkVisible(element)).toBe(false);
  });

  it('returns false for zero width and height (hidden iframe)', async () => {
    const element = document.createElement('input');
    element.offsetWidth = 0;
    element.offsetHeight = 0;
    element.getBoundingClientRect = vi.fn(() => ({
      width: 0,
      height: 0,
      top: 10,
      left: 10,
      right: 10,
      bottom: 10,
    }));

    global.window = {
      innerWidth: 1024,
      innerHeight: 768,
      getComputedStyle: vi.fn(() => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
      })),
      documentElement: { clientWidth: 1024, clientHeight: 768 },
    } as any;

    const contentModule = await import('../src/content/index');
    const isElementVisible = (contentModule as any).isElementVisible;
    expect(isElementVisible(element)).toBe(false);
  });

  it('returns false for element off-screen (iframe positioned outside viewport)', async () => {
    const checkVisible = await setupVisibilityTest({});
    const element = document.createElement('input');
    element.getBoundingClientRect = vi.fn(() => ({
      width: 100,
      height: 30,
      top: -200,
      left: -200,
      right: -100,
      bottom: -170,
    }));
    expect(checkVisible(element)).toBe(false);
  });
});

describe('INV-AUTOFILL-3: HTTPS enforcement for origin matching', () => {
  let originsMatchExactly: (itemOrigin: string, pageOrigin: string) => boolean;
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    global.chrome = createMockChrome();
    const contentModule = await import('../src/content/index');
    originsMatchExactly = (contentModule as any).originsMatchExactly;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('rejects HTTP item origin on HTTPS page origin', () => {
    expect(originsMatchExactly('http://example.com', 'https://example.com')).toBe(false);
  });

  it('rejects HTTPS item origin on HTTP page origin', () => {
    expect(originsMatchExactly('https://example.com', 'http://example.com')).toBe(false);
  });

  it('allows HTTP on localhost', () => {
    expect(originsMatchExactly('http://localhost', 'http://localhost')).toBe(true);
    expect(originsMatchExactly('http://localhost:3000', 'http://localhost:3000')).toBe(true);
  });

  it('allows HTTP on 127.0.0.1', () => {
    expect(originsMatchExactly('http://127.0.0.1', 'http://127.0.0.1')).toBe(true);
    expect(originsMatchExactly('http://127.0.0.1:3000', 'http://127.0.0.1:3000')).toBe(true);
  });

  it('rejects HTTP on non-localhost', () => {
    expect(originsMatchExactly('http://example.com', 'http://example.com')).toBe(false);
    expect(originsMatchExactly('http://192.168.1.1', 'http://192.168.1.1')).toBe(false);
  });
});

describe('INV-AUTOFILL-4: AUTOFILL_CREDENTIAL message handler checks top frame', () => {
  let originalChrome: any;
  let originalWindow: Window & typeof globalThis;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    originalWindow = global.window;

    global.chrome = {
      runtime: {
        sendMessage: vi.fn((msg, cb) => {
          if (msg.type === 'GET_CREDENTIALS_FOR_ORIGIN') {
            cb({
              success: true,
              items: [
                { id: '1', type: 'password', title: 'Test', username: 'user', password: 'pass', url: 'https://example.com/login' },
              ],
            });
          }
        }),
        onMessage: { addListener: vi.fn((handler) => (global as any).__onMessageHandler = handler) },
      },
    } as any;

    global.window = {
      self: {},
      top: {},
      location: { origin: 'https://example.com', href: 'https://example.com/login' },
      document: {
        querySelectorAll: vi.fn(() => []),
        createElement: vi.fn(() => ({ style: {}, appendChild: vi.fn() })),
        body: { appendChild: vi.fn() },
      },
      getComputedStyle: vi.fn(() => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
        position: 'static',
      })),
      innerWidth: 1024,
      innerHeight: 768,
      documentElement: { clientWidth: 1024, clientHeight: 768 },
      crypto: { randomUUID: vi.fn(() => 'test-uuid') },
    } as any;
    global.window.self = global.window;
    global.window.top = global.window;

    vi.resetModules();
    await import('../src/content/index');
  });

  afterEach(() => {
    global.chrome = originalChrome;
    global.window = originalWindow;
    vi.restoreAllMocks();
  });

  it('rejects AUTOFILL_CREDENTIAL in iframe', async () => {
    const parentWindow = {
      location: { origin: 'https://parent.com' },
    } as any;

    const childWindow = {
      self: {},
      top: parentWindow,
      location: { origin: 'https://child.com' },
      document: {
        querySelectorAll: vi.fn(() => []),
        createElement: vi.fn(() => ({ style: {}, appendChild: vi.fn() })),
        body: { appendChild: vi.fn() },
      },
      getComputedStyle: vi.fn(() => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
        position: 'static',
      })),
      innerWidth: 1024,
      innerHeight: 768,
      documentElement: { clientWidth: 1024, clientHeight: 768 },
      crypto: { randomUUID: vi.fn(() => 'test-uuid') },
    } as any;
    childWindow.self = childWindow;

    global.window = childWindow;
    vi.resetModules();
    await import('../src/content/index');

    const handler = (global as any).__onMessageHandler;
    const sendResponse = vi.fn();
    await handler({ type: 'AUTOFILL_CREDENTIAL', itemId: '1' }, {}, sendResponse);

    expect(sendResponse).toHaveBeenCalledWith({ success: false, error: 'Autofill only allowed in top frame' });
  });
});