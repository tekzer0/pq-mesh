/* SPDX-License-Identifier: MIT */
#include "PqChat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"

enum { M_TEXT = 1, M_ACK = 6 }; /* first byte inside every encrypted message */

static void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void PqChat::emitCb(const uint8_t* f, size_t n, void* ctx) {
  PqChat* c = (PqChat*)ctx;
  if (n > PQM_MTU) return;
  if (c->_q_len == QUEUE) { c->_overflow = true; return; } /* lost like any other packet */
  int i = (c->_q_head + c->_q_len++) % QUEUE;
  memcpy(c->_q[i], f, n);
  c->_q_size[i] = (uint8_t)n;
}

int PqChat::saveCb(uint64_t tx, uint64_t high, void* ctx) {
  return ((PqChat*)ctx)->_h->saveCounters(tx, high) ? 0 : -1;
}

bool PqChat::begin(PqHost* host, const uint8_t seed[32], const uint8_t self_prefix[4], uint64_t tx_ctr,
                   const uint8_t* peer_pk, const uint8_t* contact) {
  memset((void*)this, 0, sizeof *this);
  _h = host;
  _air = 600;
  memcpy(_self, self_prefix, 4);
  _salt = (uint8_t)_h->random32();
  if (xwing_keypair_derand(_me.pk, _me.sk, seed)) return false;
  pqm_link_init(&_l, &_me, emitCb, saveCb, tx_ctr, this);
  if (peer_pk && contact) {
    uint8_t kid[PQM_KEYID_BYTES];
    pqm_keyid(kid, peer_pk);
    _paired = pqm_link_set_peer(&_l, peer_pk, _h->loadRxHigh(kid)) == PQM_OK;
    memcpy(_contact, contact, 32);
  }
  return true;
}

bool PqChat::isPaired(const uint8_t contact[32]) const { return _paired && !memcmp(contact, _contact, 32); }

uint32_t PqChat::textId(uint32_t ts, const char* text) const {
  uint8_t h[16], t[4];
  put32(t, ts);
  crypto_blake2b_ctx c;
  crypto_blake2b_init(&c, sizeof h);
  crypto_blake2b_update(&c, t, 4);
  crypto_blake2b_update(&c, (const uint8_t*)text, strlen(text));
  crypto_blake2b_final(&c, h);
  uint32_t id = get32(h);
  return id ? id : 1;
}

void PqChat::later(uint32_t ack) {
  if (_n_confirm < MSGS) _confirm[_n_confirm++] = ack;
}

/* ---------------- what the user types ---------------- */
PqChat::Result PqChat::onUserText(const uint8_t contact[32], uint32_t ts, const char* text, uint32_t* ack,
                                  uint32_t* timeout_ms) {
  *ack = textId(ts, text);
  *timeout_ms = 10000;
  if (!strncmp(text, "/pq", 3) && (text[3] == 0 || text[3] == ' ')) {
    for (int i = 0; i < SEEN; i++) /* the app repeated a command it thinks was lost */
      if (_done[i] == *ack) { later(*ack); return ACCEPTED; }
    _done[_done_i++ % SEEN] = *ack;
    command(contact, text[3] ? text + 4 : "");
    later(*ack);
    return ACCEPTED;
  }
  if (!isPaired(contact)) return NOT_MINE;
  *timeout_ms = secure() ? 14 * _air + 12000 : 60 * _air + 25000;
  for (int i = 0; i < MSGS; i++)
    if (_out[i].used && _out[i].id == *ack) return ACCEPTED; /* already on its way */
  for (int i = 0; i < SEEN; i++)
    if (_done[i] == *ack) { later(*ack); return ACCEPTED; } /* already delivered */
  if (strlen(text) > PQ_MAX_TEXT) {
    notice("Not sent: encrypted messages can be up to 150 characters.");
    return REFUSED;
  }
  for (int i = 0; i < MSGS; i++) {
    if (_out[i].used) continue;
    memset(&_out[i], 0, sizeof _out[i]);
    _out[i].used = true;
    _out[i].id = *ack;
    _out[i].ts = ts;
    strcpy(_out[i].text, text);
    return ACCEPTED;
  }
  notice("Not sent: still working on your earlier messages.");
  return REFUSED;
}

void PqChat::command(const uint8_t contact[32], const char* c) {
  char s[200], fp[40];
  if (!strcmp(c, "id")) {
    pqm_fingerprint(fp, _me.pk);
    snprintf(s, sizeof s, "This radio's safety number: %s", fp);
  } else if (!strcmp(c, "hello")) {
    pqm_link_announce(&_l);
    snprintf(s, sizeof s, "Sending this radio's public key.");
  } else if (!strncmp(c, "trust", 5)) {
    if (!_heard || memcmp(_heard_from, contact, 32)) {
      snprintf(s, sizeof s, isPaired(contact) ? "Already paired with this contact."
                                              : "No key heard from this contact yet. Send /pq hello from their side first.");
    } else {
      pqm_fingerprint(fp, _heard_pk);
      const char* code = c + 5;
      while (*code == ' ') code++;
      bool match = strlen(code) >= 4;
      for (int i = 0; i < 4 && match; i++) {
        char a = code[i] >= 'a' && code[i] <= 'f' ? (char)(code[i] - 32) : code[i];
        match = a == fp[i];
      }
      if (_paired && memcmp(_contact, contact, 32)) {
        snprintf(s, sizeof s, "Already paired with another contact. Send /pq forget in that chat first.");
      } else if (!match) {
        snprintf(s, sizeof s, "Check that their radio shows %s for /pq id. If it matches, send: /pq trust %.4s", fp, fp);
      } else {
        uint8_t kid[PQM_KEYID_BYTES];
        pqm_keyid(kid, _heard_pk);
        failAll("the trusted key changed");
        _n_acks = 0;
        _paired = pqm_link_set_peer(&_l, _heard_pk, _h->loadRxHigh(kid)) == PQM_OK &&
                  _h->savePeer(_heard_pk, contact);
        if (_paired) memcpy(_contact, contact, 32);
        else pqm_link_set_peer(&_l, NULL, 0);
        _want_call = false;
        snprintf(s, sizeof s, _paired ? "Paired. Texts here are now post-quantum encrypted. Their safety number: %s"
                                      : "Could not save that key (%s). Not paired.", fp);
      }
    }
  } else if (!strcmp(c, "forget")) {
    if (!isPaired(contact)) {
      snprintf(s, sizeof s, "Not paired with this contact.");
    } else {
      failAll("pairing removed");
      _n_acks = 0;
      _paired = false;
      _want_call = false;
      pqm_link_set_peer(&_l, NULL, 0);
      snprintf(s, sizeof s, _h->savePeer(NULL, NULL)
                                ? "Pairing removed. Texts here now use normal MeshCore encryption only."
                                : "Pairing removed for now, but it could not be erased from storage.");
    }
  } else if (!strcmp(c, "status")) {
    char d[90];
    _h->debugInfo(d, sizeof d);
    snprintf(s, sizeof s, "%s. %s", !isPaired(contact) ? "Not paired with this contact"
             : secure() ? "Paired, session up" : pqm_link_calling(&_l) ? "Paired, handshake running"
             : "Paired, handshake starts with your next text", d);
#ifdef PQ_TESTING
  } else if (!strncmp(c, "loss ", 5)) {
    _loss = (uint32_t)atoi(c + 5);
    snprintf(s, sizeof s, "Test mode: ignoring %u%% of packets", (unsigned)_loss);
#endif
  } else {
    snprintf(s, sizeof s, "/pq hello: send my key. /pq id: my safety number. /pq trust CODE: pair. "
                          "/pq status. /pq forget");
  }
  _h->showNotice(contact, s);
}

/* ---------------- radio ---------------- */
size_t PqChat::nextPacket(uint8_t* out) {
  if (!_q_len) return 0;
  size_t n = _q_size[_q_head];
  memcpy(out, _q[_q_head], n);
  _q_head = (_q_head + 1) % QUEUE;
  _q_len--;
  memcpy(out + n, _self, 4);
  out[n + 4] = _salt++;
  _quiet = _now;
  return n + PQ_TRAILER;
}

void PqChat::onRadio(const uint8_t* p, size_t len) {
  if (len <= PQ_TRAILER + PQM_FRAME_HDR || p[0] != 'Q') return;
  if (_loss && _h->random32() % 100 < _loss) return;
  const uint8_t* m;
  size_t n;
  _quiet = _now;
  switch (pqm_link_feed(&_l, p, len - PQ_TRAILER, &m, &n)) {
    case PQM_EV_ANNOUNCE: {
      uint8_t from[32];
      char s[200], fp[40];
      if (!_h->findContact(p + len - PQ_TRAILER, from)) return;
      pqm_fingerprint(fp, m);
      if (isPaired(from) && !memcmp(_l.peer_pk, m, XWING_PK_BYTES)) {
        _h->showNotice(from, "Key heard. It is the one you already trust, so there is nothing to do.");
        return;
      }
      memcpy(_heard_pk, m, XWING_PK_BYTES);
      memcpy(_heard_from, from, 32);
      _heard = true;
      snprintf(s, sizeof s, "%sKey heard. Check that their radio shows %s for /pq id. If it matches, send: /pq trust %.4s",
               isPaired(from) ? "WARNING, this is NOT the key you trusted. " : "", fp, fp);
      _h->showNotice(from, s);
      break;
    }
    case PQM_EV_CALL_ANSWERED: _staged_at = _now; _want_call = false; break;
    case PQM_EV_UP_CALLER: _reproof = true; sessionUp(); break;
    case PQM_EV_UP_CALLEE: sessionUp(); onPlain(m, n); break;
    case PQM_EV_MESSAGE: onPlain(m, n); break;
    default: break;
  }
}

void PqChat::sessionUp() {
  _calls = 0;
  _want_call = false;
  for (int i = 0; i < MSGS; i++) {
    _out[i].wait_up = false;
    _out[i].tries = 0;
  }
}

void PqChat::onPlain(const uint8_t* m, size_t n) {
  if (n == 5 && m[0] == M_ACK) {
    uint32_t id = get32(m + 1);
    for (int i = 0; i < MSGS; i++)
      if (_out[i].used && _out[i].id == id) {
        _done[_done_i++ % SEEN] = id;
        drop(i);
        later(id);
        break;
      }
    return;
  }
  if (n < 9 || n > 9 + PQ_MAX_TEXT || m[0] != M_TEXT) return;
  uint32_t id = get32(m + 1);
  if (_n_acks < MSGS) _acks[_n_acks++] = id;
  for (int i = 0; i < SEEN; i++)
    if (_seen[i] == id) return; /* our ack was lost; ack again but show it once */
  _seen[_seen_i++ % SEEN] = id;
  char t[PQ_MAX_TEXT + 1];
  memcpy(t, m + 9, n - 9);
  t[n - 9] = 0;
  _h->showMessage(_contact, get32(m + 5), t);
}

/* ---------------- timers ---------------- */
void PqChat::drop(int i) { /* keep the queue in order */
  for (; i + 1 < MSGS; i++) _out[i] = _out[i + 1];
  memset(&_out[MSGS - 1], 0, sizeof _out[0]);
}

void PqChat::failAll(const char* why) {
  int n = 0;
  for (int i = 0; i < MSGS; i++) n += _out[i].used;
  memset(_out, 0, sizeof _out);
  if (!n) return;
  char s[120];
  snprintf(s, sizeof s, "NOT delivered (%d message%s): %s. Nothing was sent unencrypted.", n, n > 1 ? "s" : "", why);
  notice(s);
}

void PqChat::startCall() {
  _want_call = false;
  _calls = 1;
  _jitter = _h->random32() % 700;
  if (pqm_link_call(&_l, 0) < 0) failAll("could not start the handshake");
}

void PqChat::tick(uint32_t now, uint32_t air, bool radio_idle) {
  _now = now;
  if (air) _air = air;
  while (_n_confirm) _h->confirm(_confirm[--_n_confirm]);
  if (_q_len || !radio_idle) { _quiet = now; return; }
  if (!_paired) return;

  /* Both ends see the channel go quiet at the same moment, and a radio needs a few tens of
     milliseconds to notice the other one sending. So everyone gets a fixed turn, in this
     order: ack from the lower key id, ack from the other, text from the lower, the other. */
  const bool first = memcmp(_l.my_kid, _l.peer_kid, PQM_KEYID_BYTES) < 0;
  const uint32_t turn = first ? 0 : 200;

  if (_n_acks && secure() && past(_quiet, 120 + turn)) {
    uint8_t a[5] = {M_ACK};
    put32(a + 1, _acks[0]);
    for (int i = 1; i < _n_acks; i++) _acks[i - 1] = _acks[i];
    _n_acks--;
    pqm_link_send(&_l, a, sizeof a);
    return;
  }

  if (pqm_link_calling(&_l)) {
    /* If both sides call at once, the lower key id retries first and the other leaves room. */
    uint32_t wait = pqm_link_answer_started(&_l) ? 5 * _air / 2 + 800
                    : (first ? 4 : 20) * _air + 2500;
    if (!past(_quiet, wait + _jitter)) return;
    if (_calls < MAX_CALLS) {
      _calls++;
      _jitter = _h->random32() % 700;
      pqm_link_recall(&_l);
    } else {
      pqm_link_hangup(&_l);
      failAll("the other radio did not answer");
    }
    return;
  }

  if (_n_acks) return; /* that comes first */

  if (_reproof && past(_quiet, 2 * _air + turn)) { /* repeat our proof in case the first was lost */
    _reproof = false;
    if (!_out[0].used) pqm_link_send(&_l, NULL, 0);
    return;
  }

  Out& o = _out[0];
  if (!o.used) return;
  if (!secure() || o.wait_up) {
    /* If we just answered a call from them, give them time to finish it. */
    if (_l.has_staged && !past(_staged_at, 12 * _air + 4000)) return;
    if (past(_quiet, 600 + turn)) startCall();
    return;
  }
  if (o.tries && !past(_quiet, (first ? 2 : 4) * _air + 1500 + _jitter)) return;
  if (!past(_quiet, 600 + turn)) return;
  if (o.tries >= 4) {
    if (o.renewed) {
      failAll("no confirmation from the other radio (it may still have arrived)");
    } else { /* maybe they rebooted and lost the session: make a new one */
      o.renewed = o.wait_up = true;
      startCall();
    }
    return;
  }
  uint8_t m[9 + PQ_MAX_TEXT];
  size_t n = strlen(o.text);
  m[0] = M_TEXT;
  put32(m + 1, o.id);
  put32(m + 5, o.ts);
  memcpy(m + 9, o.text, n);
  o.tries++;
  _jitter = _h->random32() % 700;
  _reproof = false;
  if (pqm_link_send(&_l, m, 9 + n) < 0) o.wait_up = true;
}
