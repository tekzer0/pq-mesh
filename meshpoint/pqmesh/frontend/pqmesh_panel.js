/* pq-mesh page. Admin only. All text from the server goes in through textContent.
 * SPDX-License-Identifier: MIT */
(function () {
    'use strict';

    const API = '/api/pqmesh';

    function el(tag, props = {}, ...children) {
        const node = document.createElement(tag);
        for (const [key, value] of Object.entries(props)) {
            if (key === 'class') node.className = value;
            else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
            else if (value === true) node.setAttribute(key, '');
            else if (value !== false && value != null) node.setAttribute(key, value);
        }
        node.append(...children.filter((c) => c != null));
        return node;
    }

    async function api(path, body) {
        const options = body === undefined ? {} : {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        };
        const res = await fetch(API + path, { credentials: 'same-origin', cache: 'no-store', ...options });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            throw new Error(typeof data.detail === 'string' ? data.detail
                : res.status === 403 ? 'Only an administrator can use this page.' : `Request failed (${res.status})`);
        }
        return data;
    }

    class PqMeshPanel {
        constructor() {
            this.status = null;
            this.open = null;       // node id of the chat on screen
            this.messages = [];
            this.timer = null;
            this.seen = '';
        }

        mount(root) {
            this.error = el('p', { class: 'pqm-error', role: 'alert', hidden: true });
            this.body = el('div', { class: 'pqm-body' });
            root.replaceChildren(el('div', { class: 'plugin-page pqm' },
                el('h2', {}, 'PQ Messages'),
                el('p', { class: 'pqm-warning' }, 'Experimental and not independently audited. '
                    + 'Don\u2019t rely on it where a mistake could hurt someone.'),
                this.error, this.body));
        }

        show() {
            clearInterval(this.timer);
            this.refresh();
            this.timer = setInterval(() => this.refresh(), 2000);
        }

        hide() { clearInterval(this.timer); this.timer = null; }

        async refresh() {
            if (this.busy) return;
            this.busy = true;
            try {
                this.status = await api('/status');
                if (this.open && !this.status.contacts.some((c) => c.id === this.open)) this.open = null;
                this.messages = this.open ? (await api(`/nodes/${this.open}/messages`)).messages : [];
                this.render();
            } catch (e) {
                this.fail(e.message);
            } finally {
                this.busy = false;
            }
        }

        fail(text) { this.error.textContent = text; this.error.hidden = !text; }

        async act(work) {
            this.fail('');
            try { await work(); } catch (e) { this.fail(e.message); return false; }
            this.seen = '';
            await this.refresh();
            return true;
        }

        render() {
            // Rebuild only when something changed, so typing and selections survive the polling.
            const now = JSON.stringify([this.status, this.open, this.messages]);
            if (now === this.seen) return;
            const keep = {};
            for (const input of this.body.querySelectorAll('input[data-keep], textarea[data-keep]')) {
                keep[input.dataset.keep] = [input.value, input === document.activeElement, input.checked];
            }
            this.seen = now;
            const s = this.status;
            this.body.replaceChildren(...(s.state === 'ready' ? this.ready(s) : [this.setup(s)]));
            for (const input of this.body.querySelectorAll('[data-keep]')) {
                const old = keep[input.dataset.keep];
                if (!old) continue;
                [input.value, , input.checked] = old;
                if (old[1]) input.focus();
            }
            const log = this.body.querySelector('.pqm-log');
            if (log) log.scrollTop = log.scrollHeight;
        }

        setup(s) {
            const card = el('section', { class: 'pqm-card' });
            if (s.state === 'unsupported') {
                card.append(el('h3', {}, 'Needs a newer Meshpoint'), el('p', {}, s.reason));
            } else if (s.state === 'no_radio') {
                card.append(el('h3', {}, 'No radio for this plugin'), el('p', {}, s.reason));
            } else if (s.state === 'no_library') {
                card.append(el('h3', {}, 'Install the pq-mesh library'), el('p', {}, s.reason),
                    el('pre', {}, 'git clone https://github.com/tekzer0/pq-mesh\ncd pq-mesh\nmake lib\nsudo make install-lib'),
                    el('p', {}, 'Then restart Meshpoint.'));
            } else if (s.state === 'new' || s.state === 'locked') {
                const locked = s.state === 'locked';
                card.append(el('h3', {}, locked ? 'Locked' : 'Set up'));
                if (locked) {
                    card.append(el('p', {}, s.reason), el('p', {}, 'No calls are made or answered until you create a new '
                        + 'identity. Your contacts must then pair with it again.'));
                }
                card.append(this.identityForm(locked ? 'Create a new identity' : 'Create identity', locked));
            } else {
                card.append(el('p', {}, 'Starting\u2026'));
            }
            return card;
        }

        identityForm(label, replace) {
            const box = el('input', { type: 'checkbox', 'data-keep': 'ack' });
            return el('form', {
                onsubmit: (ev) => {
                    ev.preventDefault();
                    if (replace && !window.confirm('Replace this node\u2019s identity? Every contact must pair again.')) return;
                    this.act(() => api('/identity', { acknowledge: box.checked, replace }));
                },
            }, el('label', { class: 'pqm-check' }, box,
                el('span', {}, 'I\u2019m responsible for making sure encrypted messages are allowed under my local radio '
                    + 'rules and licence.')),
            el('button', { class: 'terminal-button', type: 'submit' }, label));
        }

        ready(s) {
            const out = [el('section', { class: 'pqm-card' },
                el('h3', {}, 'This node'),
                el('p', {}, 'Safety number. Read it to your contact in person or on a call:'),
                el('p', { class: 'pqm-code' }, s.code),
                el('p', { class: 'pqm-muted' }, `Node !${s.node}. A handshake can take up to ${s.airtime.handshake} s of `
                    + `airtime; ${s.airtime.left} s are left this hour.`),
                s.airtime.handshake > s.airtime.left ? el('p', { class: 'pqm-note' },
                    'That isn\u2019t enough for a new handshake. Wait, or use a faster preset.') : null)];

            const id = el('input', { type: 'text', placeholder: '!a1b2c3d4', 'data-keep': 'add', 'aria-label': 'Node id' });
            const list = el('section', { class: 'pqm-card' }, el('h3', {}, 'Contacts'));
            for (const c of s.contacts) list.append(this.contactRow(c));
            for (const h of s.heard) {
                list.append(el('div', { class: 'pqm-contact' }, el('strong', {}, `!${h.id} sent you its key`),
                    this.trustForm(h.id, true)));
            }
            list.append(el('form', {
                class: 'pqm-row',
                onsubmit: async (ev) => {
                    ev.preventDefault();
                    if (await this.act(() => api(`/nodes/${encodeURIComponent(id.value)}/hello`, {}))) {
                        const again = this.body.querySelector('[data-keep="add"]');
                        if (again) again.value = '';
                    }
                },
            }, id, el('button', { class: 'terminal-button', type: 'submit' }, 'Send my key')),
            el('p', { class: 'pqm-muted' }, 'To pair, both sides send their key, then each types in the other\u2019s safety number.'));
            out.push(list);

            const current = s.contacts.find((c) => c.id === this.open);
            if (current) out.push(this.chat(current));
            return out;
        }

        contactRow(c) {
            const state = { secure: 'Secure session', handshake: 'Handshake running', idle: 'No session yet' }[c.link];
            return el('div', { class: 'pqm-contact' },
                el('div', { class: 'pqm-row' },
                    el('strong', {}, c.name), el('span', { class: 'pqm-muted' }, `!${c.id} \u00b7 ${state}`),
                    c.unread ? el('span', { class: 'pqm-unread' }, `${c.unread} new`) : null,
                    el('button', { class: 'terminal-button', type: 'button', onclick: () => { this.open = c.id; this.act(async () => {}); } },
                        'Open')),
                c.note ? el('p', { class: 'pqm-note' }, c.note) : null,
                c.new_code ? el('div', {}, el('p', { class: 'pqm-note' }, 'This node announced a different key. That happens after '
                    + 'a reset or a restore, but it could also be someone else. Check the new safety number with them.'),
                this.trustForm(c.id, false)) : null);
        }

        trustForm(node, isNew) {
            const code = el('input', { type: 'text', placeholder: 'Their safety number', 'data-keep': `code-${node}`,
                'aria-label': 'Safety number', autocomplete: 'off' });
            const name = el('input', { type: 'text', placeholder: 'Name', maxlength: 40, 'data-keep': `name-${node}`, 'aria-label': 'Name' });
            return el('form', {
                class: 'pqm-row',
                onsubmit: (ev) => {
                    ev.preventDefault();
                    this.act(() => api(`/nodes/${node}/trust`, { code: code.value, name: isNew ? name.value : '' }));
                },
            }, isNew ? name : null, code, el('button', { class: 'terminal-button', type: 'submit' }, 'Trust'));
        }

        chat(c) {
            const words = { sending: 'sending\u2026', delivered: 'delivered', received: '', 'not confirmed': 'not confirmed' };
            const text = el('input', { type: 'text', maxlength: 600, placeholder: 'Message', 'data-keep': `text-${c.id}`,
                'aria-label': 'Message', autocomplete: 'off' });
            return el('section', { class: 'pqm-card' },
                el('h3', {}, c.name),
                el('p', { class: 'pqm-muted' }, `Their safety number: ${c.code}`),
                el('div', { class: 'pqm-log', 'aria-live': 'polite' }, ...(this.messages.length ? this.messages.map((m) => el('div', {
                    class: `pqm-msg${m.mine ? ' pqm-msg--mine' : ''}`,
                }, el('div', {}, m.text), el('small', { class: 'pqm-muted' },
                    [new Date(m.time * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), words[m.state]]
                        .filter(Boolean).join(' \u00b7 ')))) : [el('p', { class: 'pqm-muted' }, 'No messages yet.')])),
                el('form', {
                    class: 'pqm-row',
                    onsubmit: async (ev) => {
                        ev.preventDefault();
                        const value = text.value;
                        text.value = '';
                        if (!await this.act(() => api(`/nodes/${c.id}/messages`, { text: value }))) text.value = value;
                    },
                }, text, el('button', { class: 'terminal-button', type: 'submit' }, 'Send')),
                el('p', { class: 'pqm-muted' }, 'Messages are kept in memory only, so a restart clears them.'),
                el('div', { class: 'pqm-row' },
                    el('button', { class: 'terminal-button', type: 'button', onclick: () => this.act(() => api(`/nodes/${c.id}/clear`, {})) }, 'Clear messages'),
                    el('button', { class: 'terminal-button', type: 'button',
                        onclick: () => window.confirm(`Forget ${c.name}?`) && this.act(() => api(`/nodes/${c.id}/forget`, {})) }, 'Forget contact')));
        }
    }

    if (typeof window.registerSidebarPage === 'function') {
        window.registerSidebarPage({ route: 'pqmesh', make: () => new PqMeshPanel() });
    }
    if (typeof module !== 'undefined') module.exports = { PqMeshPanel };
})();
