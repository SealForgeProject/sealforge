function _base64ToBytes(value) {
    const binary = atob(String(value ?? ''));
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) {
        bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
}

function _bytesToBase64(bytes) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
    }
    return btoa(binary);
}

async function _encryptPinWithWebCrypto(publicKeySpkiBase64, keyId, pin) {
    if (!window.crypto?.subtle) {
        throw new Error('WebCrypto is unavailable. Use HTTPS to enter the token PIN.');
    }

    const publicKey = await window.crypto.subtle.importKey(
        'spki',
        _base64ToBytes(publicKeySpkiBase64),
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt']);
    const aesKey = await window.crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt']);
    const rawAesKey = new Uint8Array(
        await window.crypto.subtle.exportKey('raw', aesKey));
    const nonce = window.crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(pin);
    let encryptedPin;
    let wrappedKey;

    try {
        encryptedPin = new Uint8Array(await window.crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: nonce, tagLength: 128 },
            aesKey,
            plaintext));
        wrappedKey = new Uint8Array(await window.crypto.subtle.encrypt(
            { name: 'RSA-OAEP' },
            publicKey,
            rawAesKey));

        return {
            version: 1,
            keyId: String(keyId ?? ''),
            wrappedKey: _bytesToBase64(wrappedKey),
            nonce: _bytesToBase64(nonce),
            ciphertext: _bytesToBase64(encryptedPin)
        };
    } finally {
        plaintext.fill(0);
        rawAesKey.fill(0);
        nonce.fill(0);
        encryptedPin?.fill(0);
        wrappedKey?.fill(0);
    }
}

const themeCookieName = 'sealforge-theme';
const navCookieName = 'sealforge-nav';
const navGroupsCookieName = 'sealforge-nav-groups';

function _getCookie(name) {
    const match = document.cookie.match(new RegExp('(?:^| )' + name + '=([^;]+)'));
    return match ? decodeURIComponent(match[1]) : null;
}

window.SealForge = {
    // ── Clipboard ───────────────────────────────────────
    // Copies text to the system clipboard.
    // Tries navigator.clipboard.writeText first (requires secure context —
    // HTTPS or localhost). Falls back to execCommand('copy') via a hidden
    // textarea for plain HTTP environments.
    // Returns a promise that resolves to true on success, false on failure.
    copyToClipboard: async function (text) {
        const value = String(text ?? '');

        // Path 1: modern async clipboard API (secure context only)
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(value);
                return true;
            } catch {
                // Fall through to the legacy fallback — clipboard API may reject
                // even in secure contexts (permission denied, etc.).
            }
        }

        // Path 2: legacy execCommand fallback
        let textarea;
        try {
            textarea = document.createElement('textarea');
            textarea.value = value;
            textarea.style.position = 'fixed';
            textarea.style.left = '-9999px';
            textarea.style.top = '-9999px';
            textarea.style.opacity = '0';
            textarea.setAttribute('readonly', '');
            document.body.appendChild(textarea);

            textarea.focus();
            textarea.select();
            textarea.setSelectionRange(0, value.length);
            return document.execCommand('copy');
        } catch {
            return false;
        } finally {
            textarea?.remove();
        }
    },

    theme: {
        get: function () {
            try {
                return _getCookie(themeCookieName) === 'dark';
            } catch {
                return false;
            }
        },

        set: function (isDarkMode) {
            const mode = isDarkMode ? 'dark' : 'light';
            const root = window.document.documentElement;

            root.dataset.themeMode = mode;
            root.style.colorScheme = mode;
            window.document.cookie = `${themeCookieName}=${mode}; path=/; max-age=31536000; samesite=lax`;

            // Keep .mud-theme-dark in sync without depending on Blazor JS interop.
            // MudBlazor's MudThemeProvider also manages this class, but when the
            // Blazor circuit is down (reconnect modal) we need it in the DOM
            // independently so CSS selectors can style the reconnect dialog.
            root.classList.toggle('mud-theme-dark', isDarkMode);
        },

        initialize: function () {
            const isDarkMode = window.SealForge.theme.get();
            window.SealForge.theme.set(isDarkMode);
            return isDarkMode;
        }
    },

    nav: {
        setCollapsed: function (collapsed) {
            const mode = collapsed ? 'collapsed' : 'expanded';
            window.document.cookie = `${navCookieName}=${mode}; path=/; max-age=31536000; samesite=lax`;
        },

        setCollapsedGroups: function (collapsedKeys) {
            const value = String(collapsedKeys ?? '');
            if (!value) {
                window.document.cookie = `${navGroupsCookieName}=; path=/; max-age=0; samesite=lax`;
                return;
            }
            window.document.cookie = `${navGroupsCookieName}=${value}; path=/; max-age=31536000; samesite=lax`;
        }
    },

    // Verify a stale MFA session and let the server refresh the HttpOnly cookie.
    // The response contains no secret or authentication claims. Optional
    // `messages` supplies localized fallbacks for client-side failures.
    mfaReverify: async function (code, messages) {
        const text = messages || {};
        try {
            const response = await fetch('/auth/mfa-reverify', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ code: String(code ?? '') })
            });

            let payload = {};
            try {
                payload = await response.json();
            } catch {
                // Preserve a useful client-side message for a non-JSON failure.
            }

            return {
                success: response.ok && payload.success === true,
                terminated: payload.terminated === true || response.status === 401,
                attempt: payload.attempt ?? 0,
                attemptsRemaining: payload.attemptsRemaining ?? 0,
                message: payload.message || (response.statusText || text.failed || 'MFA verification failed.')
            };
        } catch {
            return {
                success: false,
                terminated: false,
                attempt: 0,
                attemptsRemaining: 0,
                message: text.unreachable || 'Unable to contact the MFA verification endpoint.'
            };
        }
    },

    downloadArtifact: async function (jobId, messages) {
        const text = messages || {};
        const id = String(jobId ?? '');
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
            return text.invalidId || 'The signing job ID is invalid.';
        }

        try {
            const response = await fetch(`/jobs/${encodeURIComponent(id)}/download-ticket`, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            });
            if (response.redirected) {
                return text.sessionExpired || 'Your session has expired. Sign in again, then retry the download.';
            }
            if (!response.ok) {
                let payload = {};
                try {
                    payload = await response.json();
                } catch {
                    // Preserve a useful message for a non-JSON failure.
                }
                if (payload.error) {
                    return payload.error;
                }
                const template = text.prepareFailed || 'Could not prepare the download ({0}). Try again.';
                return template.replace('{0}', String(response.status));
            }

            const link = document.createElement('a');
            link.href = `/jobs/${encodeURIComponent(id)}/download`;
            link.download = '';
            link.hidden = true;
            document.body.appendChild(link);
            try {
                link.click();
                return null;
            } catch {
                return text.browserFailed || 'The browser could not start the download. Try again.';
            } finally {
                link.remove();
            }
        } catch {
            return text.contactFailed || 'Could not contact the download endpoint. Check your connection and try again.';
        }
    },

    // Returns whether the PIN input currently holds a value (used by the admin
    // token screen to decide whether provisioning a PIN was requested).
    tokenPinHasInput: function (inputId) {
        const input = document.getElementById(String(inputId ?? ''));
        return Boolean(input && input.tagName === 'INPUT' && input.value.length > 0);
    },

    // Reads the password input only in the browser and returns an encrypted
    // envelope. The plaintext value is never passed to Blazor/.NET.
    encryptPinFromInput: async function (publicKeySpkiBase64, keyId, inputId) {
        const input = document.getElementById(String(inputId ?? ''));
        if (!input || input.tagName !== 'INPUT') {
            throw new Error('PIN input is unavailable.');
        }

        const pin = input.value;
        try {
            if (!pin) {
                throw new Error('PIN is required.');
            }
            return await _encryptPinWithWebCrypto(publicKeySpkiBase64, keyId, pin);
        } finally {
            input.value = '';
        }
    },

    // Clears the PIN input value without performing encryption. Called from the
    // Blazor finally path so the plaintext PIN does not persist in the DOM when
    // an earlier step fails (e.g. the worker public key is unavailable).
    clearPinInput: function (inputId) {
        const input = document.getElementById(String(inputId ?? ''));
        if (input && input.tagName === 'INPUT') {
            input.value = '';
        }
    },

    // Focuses a PIN input after the admin unlocks inline editing.
    focusPinInput: function (inputId) {
        const input = document.getElementById(String(inputId ?? ''));
        if (input && input.tagName === 'INPUT') {
            input.focus();
        }
    }
};

// Apply the persisted mode before the page's styles and components are rendered.
window.SealForge.theme.initialize();

window.sealForge = window.sealForge || {};
window.sealForge.copyToClipboard = window.SealForge.copyToClipboard;
window.sealForge.getTheme = function () {
    return window.SealForge.theme.get() ? 'dark' : 'light';
};

window.sealForge.setTheme = function (mode) {
    window.SealForge.theme.set(mode === 'dark');
};

window.sealForge.focusById = function (id) {
    const el = document.getElementById(id);
    if (el && typeof el.focus === 'function') {
        el.focus();
    }
};

// Login realm memory. Storage access can throw (private mode, blocked cookies),
// so every call degrades to "no stored value" instead of breaking the page.
window.sealForge.getStoredRealm = function () {
    try {
        return window.localStorage.getItem('sealforge.login.realm');
    } catch (error) {
        return null;
    }
};

window.sealForge.setStoredRealm = function (realmId) {
    try {
        window.localStorage.setItem('sealforge.login.realm', String(realmId ?? ''));
    } catch (error) {
        // Ignored: remembering the realm is a convenience, not a requirement.
    }
};

// ── Session Activity Observer ────────────────────────────────
// Signals user activity to the server for idle-timeout tracking.
// Listens for pointerdown, keydown, touchstart (NOT mousemove/hover/scroll).
// Filters synthetic events (isTrusted). Throttled to one signal per ~20s.
(function () {
    const THROTTLE_MS = 20000;
    let lastSignal = 0;
    let pending = false;

    function onActivity(event) {
        if (!event || !event.isTrusted) return;

        const now = Date.now();
        if (now - lastSignal < THROTTLE_MS) {
            // Schedule a deferred signal so the last event within the window fires
            if (!pending) {
                pending = true;
                setTimeout(function () {
                    pending = false;
                    notify();
                }, THROTTLE_MS - (now - lastSignal));
            }
            return;
        }

        lastSignal = now;
        pending = false;
        notify();
    }

    function notify() {
        lastSignal = Date.now();
        fetch('/auth/activity', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: '{}'
        }).catch(function () {
            // Silently ignore — activity signal is best-effort
        });
    }

    document.addEventListener('pointerdown', onActivity, { passive: true });
    document.addEventListener('keydown', onActivity, { passive: true });
    document.addEventListener('touchstart', onActivity, { passive: true });
})();
