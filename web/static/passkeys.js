/* Passkeys (WebAuthn): inloggen met Touch ID, vingerafdruk of security key.
 * Gedeeld door het inlogscherm en Settings. De server stuurt de opties als
 * JSON met base64url-velden; de browser-API wil ArrayBuffers. */
(function () {
    'use strict';

    function b64uToBuf(s) {
        s = String(s).replace(/-/g, '+').replace(/_/g, '/');
        while (s.length % 4) s += '=';
        const bin = atob(s);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out.buffer;
    }

    function bufToB64u(buf) {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function descriptors(list) {
        return (list || []).map(function (c) {
            const d = { type: c.type || 'public-key', id: b64uToBuf(c.id) };
            if (c.transports) d.transports = c.transports;
            return d;
        });
    }

    function extensions(cred) {
        try { return cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}; }
        catch (e) { return {}; }
    }

    // Credential -> JSON. toJSON() bestaat pas in recente browsers (Safari 18,
    // Chrome 129), dus met een handmatige variant als terugval.
    function credentialToJSON(cred) {
        if (typeof cred.toJSON === 'function') {
            try { return cred.toJSON(); } catch (e) { /* terugval hieronder */ }
        }
        const r = cred.response;
        const json = {
            id: cred.id,
            rawId: bufToB64u(cred.rawId),
            type: cred.type,
            authenticatorAttachment: cred.authenticatorAttachment || null,
            clientExtensionResults: extensions(cred),
            response: { clientDataJSON: bufToB64u(r.clientDataJSON) },
        };
        if (r.attestationObject) {
            json.response.attestationObject = bufToB64u(r.attestationObject);
            if (typeof r.getTransports === 'function') json.response.transports = r.getTransports();
        } else {
            json.response.authenticatorData = bufToB64u(r.authenticatorData);
            json.response.signature = bufToB64u(r.signature);
            json.response.userHandle = r.userHandle ? bufToB64u(r.userHandle) : null;
        }
        return json;
    }

    async function postJSON(url, csrfToken, body) {
        const res = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': csrfToken,
                'X-Requested-With': 'XMLHttpRequest',
            },
            body: JSON.stringify(body || {}),
        });
        let data = {};
        try { data = await res.json(); } catch (e) { /* lege of geen JSON-body */ }
        if (!res.ok) throw new Error(data.message || ('Request failed (' + res.status + ')'));
        return data;
    }

    // Leesbare melding voor fouten van de browser-API
    function friendlyError(e) {
        if (e && e.name === 'NotAllowedError') return 'Cancelled or timed out. Try again.';
        if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for this site.';
        if (e && e.name === 'SecurityError') return 'Passkeys need HTTPS and a domain name.';
        return (e && e.message) || 'Passkey error';
    }

    function supported() {
        return !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials);
    }

    async function login(csrfToken) {
        const o = await postJSON('/login/passkey/options', csrfToken);
        const cred = await navigator.credentials.get({
            publicKey: {
                challenge: b64uToBuf(o.challenge),
                rpId: o.rpId,
                timeout: o.timeout,
                userVerification: o.userVerification,
                allowCredentials: descriptors(o.allowCredentials),
            },
        });
        const res = await postJSON('/login/passkey/verify', csrfToken, credentialToJSON(cred));
        return res.redirect || '/';
    }

    async function register(csrfToken, password, name) {
        const o = await postJSON('/settings/passkeys/register/options', csrfToken, { password: password });
        const publicKey = {
            rp: o.rp,
            user: { id: b64uToBuf(o.user.id), name: o.user.name, displayName: o.user.displayName },
            challenge: b64uToBuf(o.challenge),
            pubKeyCredParams: o.pubKeyCredParams,
            timeout: o.timeout,
            excludeCredentials: descriptors(o.excludeCredentials),
            authenticatorSelection: o.authenticatorSelection,
            attestation: o.attestation || 'none',
        };
        const cred = await navigator.credentials.create({ publicKey: publicKey });
        const res = await postJSON('/settings/passkeys/register/verify', csrfToken,
                                   { name: name, credential: credentialToJSON(cred) });
        return res.message || 'Passkey added';
    }

    // Voorstel voor een naam, zodat de lijst in Settings herkenbaar is
    function suggestName() {
        const ua = navigator.userAgent || '';
        if (/iPhone/.test(ua)) return 'iPhone';
        if (/iPad/.test(ua)) return 'iPad';
        if (/Android/.test(ua)) return 'Android';
        if (/Macintosh|Mac OS X/.test(ua)) return 'Mac';
        if (/Windows/.test(ua)) return 'Windows';
        if (/Linux/.test(ua)) return 'Linux';
        return 'Passkey';
    }

    window.vmPasskey = {
        supported: supported,
        login: login,
        register: register,
        suggestName: suggestName,
        friendlyError: friendlyError,
    };
})();
