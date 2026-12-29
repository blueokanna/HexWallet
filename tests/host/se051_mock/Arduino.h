#pragma once
#include <stddef.h>
#include <stdint.h>
#define OUTPUT 2
#define INPUT_PULLDOWN 9
#define LOW 0
#define HIGH 1
inline void pinMode(int, int) {}
inline void digitalWrite(int, int) {}
inline int iso_level = LOW;
inline int digitalRead(int) { return iso_level; }
inline void delay(uint32_t) {}
inline void delayMicroseconds(uint32_t) {}
