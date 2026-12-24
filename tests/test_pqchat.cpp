/* Two PqChat ends over a simulated half-duplex, lossy MeshCore radio. SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <deque>
#include <map>
#include <string>
#include <vector>
#include "../firmware/meshcore/pq/PqChat.h"

static uint32_t now = 1000;
static int fails = 0;
static void check(bool ok, const char* n) { printf("  [%s] %s\n", ok ? "PASS" : "FAIL", n); fails += !ok; }

struct Node : PqHost {
  uint8_t id[32], other[32], seed[32];
  std::vector<std::string> notices, msgs;
  std::vector<uint32_t> confirms;
  uint64_t tx = 0; std::map<std::string, uint64_t> high;
  std::string pk, ct;
  bool save_ok = true;
  PqChat* c = nullptr;
  uint32_t sending_until = 0, started = 0, rx_ok_from = 0; std::string air_pkt; bool sending = false;
  uint32_t seen_salts = 0; int sent = 0;
  bool findContact(const uint8_t p[4], uint8_t o[32]) override { if (memcmp(p, other, 4)) return false; memcpy(o, other, 32); return true; }
  void showNotice(const uint8_t*, const char* t) override { notices.push_back(t); }
  void showMessage(const uint8_t*, uint32_t, const char* t) override { msgs.push_back(t); }
  void confirm(uint32_t a) override { confirms.push_back(a); }
  bool saveCounters(uint64_t t, uint64_t h) override { if (!save_ok) return false; tx = t; uint8_t k[8]; pqm_keyid(k, (const uint8_t*)pk.data()); high[std::string((char*)k, 8)] = h; return true; }
  bool savePeer(const uint8_t* p, const uint8_t* q) override { pk = p ? std::string((const char*)p, XWING_PK_BYTES) : ""; ct = q ? std::string((const char*)q, 32) : ""; return true; }
  uint64_t loadRxHigh(const uint8_t k[8]) override { auto i = high.find(std::string((const char*)k, 8)); return i == high.end() ? 0 : i->second; }
  uint32_t random32() override { return (uint32_t)rand(); }
  void boot() { if (!c) c = new PqChat; c->begin(this, seed, id, tx, pk.empty() ? nullptr : (const uint8_t*)pk.data(), ct.empty() ? nullptr : (const uint8_t*)ct.data()); }
  std::string last() { return notices.empty() ? "" : notices.back(); }
};
static Node A, B;
static int loss = 0; static bool cut = false;
static const uint32_t AIR = 600, LBT_BLIND = 60;
static std::vector<std::string> sniff;

static void step(uint32_t dt) {
  now += dt;
  Node* n[2] = {&A, &B};
  for (int i = 0; i < 2; i++) {
    Node *s = n[i], *r = n[1 - i];
    if (s->sending && now >= s->sending_until) {
      s->sending = false;
      /* half duplex: whoever was sending during any part of it hears nothing */
      bool deaf = r->sending || (int32_t)(r->rx_ok_from - s->started) > 0;
      s->rx_ok_from = now;
      if (!deaf && !cut && rand() % 100 >= loss) r->c->onRadio((const uint8_t*)s->air_pkt.data(), s->air_pkt.size());
    }
    /* listen before talk, but a real radio needs a moment to notice a transmission */
    if (!s->sending && !(r->sending && now - r->started > LBT_BLIND)) {
      uint8_t p[PQM_MTU + PQ_TRAILER];
      size_t len = s->c->nextPacket(p);
      if (len) { s->air_pkt.assign((char*)p, len); sniff.push_back(s->air_pkt); s->sending = true; s->sent++; s->started = now; s->sending_until = now + 60 + AIR * len / 184; }
    }
    s->c->tick(now, AIR, !s->sending);
  }
}
static void run(uint32_t ms) { for (uint32_t t = 0; t < ms; t += 20) step(20); }
static PqChat::Result say(Node& n, const char* t, uint32_t* ack = nullptr, uint32_t ts = 0) {
  uint32_t a, to; static uint32_t clk = 1800000000; if (!ts) ts = ++clk;
  auto r = n.c->onUserText(n.other, ts, t, &a, &to); if (ack) *ack = a; return r;
}
static bool confirmed(Node& n, uint32_t a) { for (auto x : n.confirms) if (x == a) return true; return false; }
static std::string code(Node& n) { say(n, "/pq id"); std::string s = n.last(); return s.substr(s.rfind(' ') + 1, 4); }
static void pair() {
  std::string a = code(A), b = code(B);
  for (int i = 0; i < 40 && (A.pk.empty() || B.pk.empty()); i++) {
    say(A, "/pq hello"); run(9000); say(B, ("/pq trust " + a).c_str());
    say(B, "/pq hello"); run(9000); say(A, ("/pq trust " + b).c_str()); run(100);
  }
}
static void fresh() {
  for (Node* n : {&A, &B}) { n->notices.clear(); n->msgs.clear(); n->confirms.clear(); n->tx = 0; n->high.clear(); n->pk = n->ct = ""; n->sending = false; n->started = n->rx_ok_from = now; n->save_ok = true;
    for (int i = 0; i < 32; i++) n->seed[i] = (uint8_t)rand(); }
  for (int i = 0; i < 32; i++) { A.id[i] = B.other[i] = (uint8_t)rand(); B.id[i] = A.other[i] = (uint8_t)rand(); }
  loss = 0; cut = false; A.boot(); B.boot();
}

int main() {
  srand(5);
  uint32_t a, b;
  printf("PqChat over a simulated MeshCore radio (link state %u bytes, chat %u bytes)\n", (unsigned)sizeof(pqm_link), (unsigned)sizeof(PqChat));
  fresh();
  check(PQM_MTU + PQ_TRAILER <= 184, "frames fit a MeshCore packet");
  check(say(A, "hi") == PqChat::NOT_MINE, "unpaired texts are left to MeshCore");
  say(A, "/pq trust 1234"); check(A.last().find("No key heard") == 0, "can't trust before hearing a key");
  say(A, "/pq hello"); run(9000);
  check(B.last().find("Key heard") == 0, "key shows up in the right chat");
  say(B, "/pq trust"); check(B.pk.empty(), "trust without the code is refused");
  say(B, "/pq trust ZZZZ"); check(B.pk.empty(), "trust with a wrong code is refused");
  pair(); check(!A.pk.empty() && !B.pk.empty(), "both paired");
  say(A, "/pq hello"); run(9000); check(B.last().find("Key heard. It is the one you already trust") == 0, "repeating hello is harmless");
  sniff.clear();
  check(say(A, "meet at the old mill", &a) == PqChat::ACCEPTED, "paired text accepted");
  uint32_t t0 = now; while (!confirmed(A, a) && now - t0 < 120000) run(20);
  printf("      first text, handshake included: %.1f s, %d packets\n", (now - t0) / 1000.0, (int)sniff.size());
  check(B.msgs.size() == 1 && B.msgs[0] == "meet at the old mill" && confirmed(A, a), "first text: handshake, delivery, confirmation");
  bool leak = false; for (auto& s : sniff) leak |= s.find("mill") != std::string::npos; check(!leak, "text never appears on the air");
  t0 = now; say(B, "ok, noon", &b); while (!confirmed(B, b) && now - t0 < 60000) run(20);
  printf("      next text: %.1f s\n", (now - t0) / 1000.0);
  check(A.msgs.size() == 1 && A.msgs[0] == "ok, noon", "reply uses the same session");
  std::string big(150, 'x'); say(A, big.c_str(), &a); run(20000); check(B.msgs.back() == big, "150 characters");
  big += "y"; check(say(A, big.c_str()) == PqChat::REFUSED, "151 characters refused, not cut");
  size_t k = B.msgs.size(); say(A, "again", &a, 77); run(15000); A.confirms.clear(); say(A, "again", &b, 77); run(15000);
  check(B.msgs.size() == k + 1 && confirmed(A, a), "app retry shows the text once and confirms again");
  for (int i = 0; i < 4; i++) { say(A, ("m" + std::to_string(i)).c_str()); }
  k = B.msgs.size(); run(60000);
  check(B.msgs.size() == k + 4 && B.msgs[k] == "m0" && B.msgs[k + 3] == "m3", "four queued texts arrive in order");
  B.boot(); say(A, "after reboot", &a); run(180000);
  check(B.msgs.back() == "after reboot" && confirmed(A, a), "receiver rebooted: new handshake, text delivered");
  A.boot(); say(A, "sender rebooted", &a); run(120000); check(B.msgs.back() == "sender rebooted", "sender rebooted");
  cut = true; sniff.clear(); k = B.msgs.size(); say(A, "lost secret", &a); run(600000);
  leak = false; for (auto& s : sniff) leak |= s.find("secret") != std::string::npos;
  check(!leak && !confirmed(A, a) && A.last().find("NOT delivered") == 0, "out of range: says NOT delivered, nothing in the clear");
  int n0 = A.sent; run(600000); check(A.sent == n0, "and then stops transmitting");
  cut = false; A.boot(); A.save_ok = false; say(A, "no counter", &a); run(60000);
  check(A.last().find("NOT delivered") == 0, "refuses to call if the counter can't be saved"); A.save_ok = true;
  Node old; memcpy(old.seed, B.seed, 32); /* someone else claims to be B */
  for (int i = 0; i < 32; i++) B.seed[i] ^= 0x5a; B.boot(); say(B, "/pq hello"); run(9000);
  check(A.last().find("WARNING") == 0, "a different key for a paired contact raises a warning");
  say(A, "/pq forget"); check(say(A, "x") == PqChat::NOT_MINE, "forget returns to normal MeshCore");

  int ok = 0; double worst = 0, sum = 0; const int BOTH = 300;
  for (int i = 0; i < BOTH; i++) {
    fresh(); pair(); t0 = now; say(A, "from a", &a); if (i % 2) run(20 * (rand() % 40)); say(B, "from b", &b);
    while (!(confirmed(A, a) && confirmed(B, b)) && now - t0 < 400000) run(20);
    double t = (now - t0) / 1000.0; sum += t; if (t > worst) worst = t;
    ok += confirmed(A, a) && confirmed(B, b) && A.msgs.size() == 1 && B.msgs.size() == 1;
  }
  printf("      both sides text at once: %d/%d confirmed both ways, average %.0f s, worst %.0f s\n", ok, BOTH, sum / BOTH, worst);
  check(ok == BOTH, "both sides texting at once");
  check(worst < 90, "and it never drags on");
  for (int l : {5, 10, 20, 30}) {
    ok = 0; int N = 100; double tm = 0;
    for (int i = 0; i < N; i++) { fresh(); pair(); loss = l; t0 = now; say(A, "hello", &a); while (!confirmed(A, a) && now - t0 < 600000 && A.last().find("NOT") != 0) run(20); if (confirmed(A, a) && B.msgs.size() == 1) { ok++; tm += (now - t0) / 1000.0; } }
    printf("      %d%% loss: %d/%d delivered, average %.0f s\n", l, ok, N, tm / (ok ? ok : 1));
    if (l <= 10) check(ok == N, "all delivered");
  }
  printf(fails ? "PQCHAT: %d FAILURES\n" : "ALL PQCHAT TESTS PASSED (%d failures)\n", fails);
  return fails != 0;
}
