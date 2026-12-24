/* SPDX-License-Identifier: MIT */
#include "ui.h"

#include <SPI.h>
#include <U8g2lib.h>
#include <Wire.h>

#define PIN_OLED_CS 6
#define PIN_OLED_DC 18
#define PIN_OLED_RST 15
#define EXPANDER_ADDR 0x43 /* P0 = user button */
#define COLS 10
#define ROWS 5

static U8G2_SSD1306_64X48_ER_F_4W_HW_SPI oled(U8G2_R2 /* the panel is mounted upside down */, PIN_OLED_CS, PIN_OLED_DC, PIN_OLED_RST);
static int idle_level = -1;

static int button_level(void) { /* 0, 1, or -1 if the expander didn't answer */
  Wire.beginTransmission(EXPANDER_ADDR);
  Wire.write(0x0F);
  if (Wire.endTransmission(false) != 0 || Wire.requestFrom(EXPANDER_ADDR, 1) != 1) return -1;
  return Wire.read() & 1;
}

static void exp_set_bit0(uint8_t reg) {
  Wire.beginTransmission(EXPANDER_ADDR);
  Wire.write(reg);
  if (Wire.endTransmission(false) != 0 || Wire.requestFrom(EXPANDER_ADDR, 1) != 1) return;
  uint8_t v = Wire.read() | 1;
  Wire.beginTransmission(EXPANDER_ADDR);
  Wire.write(reg);
  Wire.write(v);
  Wire.endTransmission();
}

void ui_begin(void) {
  exp_set_bit0(0x0D); /* pull-up, not pull-down */
  exp_set_bit0(0x0B); /* pull enabled */
  delay(5);
  idle_level = button_level(); /* whatever it reads now counts as "not pressed" */
  oled.begin();
  oled.sendF("ca", 0xD5, 0xF0); /* fastest refresh, so cameras see the whole screen */
  oled.setFont(u8g2_font_5x8_tr);
}

bool ui_button_pressed(void) {
  static uint32_t last;
  static int same, was_down;
  if (idle_level < 0 || millis() - last < 15) return false;
  last = millis();
  int lv = button_level();
  if (lv < 0) return false;
  int down = lv != idle_level;
  if (down == was_down) {
    same = 0;
    return false;
  }
  if (++same < 2) return false; /* debounce: two samples in a row */
  same = 0;
  was_down = down;
  return down;
}

void ui_show(const char *t, size_t len, const char *foot) {
  char row[ROWS][COLS + 1] = {{0}};
  size_t i = 0;
  for (int r = 0; r < ROWS && i < len; r++) {
    while (i < len && t[i] == ' ') i++;
    size_t n = 0, brk = 0;
    while (n < COLS && i + n < len && t[i + n] != '\n') {
      if (t[i + n] == ' ') brk = n;
      n++;
    }
    bool more = i + n < len && t[i + n] != '\n' && t[i + n] != ' ';
    if (more && brk) n = brk;
    for (size_t k = 0; k < n; k++) row[r][k] = t[i + k] >= 32 && t[i + k] < 127 ? t[i + k] : '?';
    i += n;
    if (i < len && t[i] == '\n') i++;
  }
  oled.clearBuffer();
  for (int r = 0; r < ROWS; r++) oled.drawStr(2, 7 + 8 * r, row[r]);
  if (foot) oled.drawStr(2, 47, foot);
  oled.sendBuffer();
}
