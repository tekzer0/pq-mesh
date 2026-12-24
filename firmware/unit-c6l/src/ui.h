/* Screen and button of the M5Stack Unit C6L, so two nodes can be used with no computer.
 * SPDX-License-Identifier: MIT */
#pragma once
#include <Arduino.h>

void ui_begin(void);                /* after SPI.begin() and board_init() */
bool ui_button_pressed(void);       /* true once per press; call often */
/* Up to 5 lines of 10 characters; the text is word-wrapped. `foot` goes on the last line. */
void ui_show(const char *text, size_t len, const char *foot);
