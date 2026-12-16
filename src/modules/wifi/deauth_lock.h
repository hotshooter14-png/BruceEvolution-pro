#ifndef DEAUTH_LOCK_H
#define DEAUTH_LOCK_H

#include <Arduino.h>

/**
 * Client Lockout - persistent station kick loop.
 *
 * Additions on top of the stock Bruce deauth code:
 *  - SSID is always visible (picker + live attack screen)
 *  - channel is re-locked every cycle so kicks never land off-channel
 *  - the client is followed across all BSSIDs of the same SSID (mesh lock)
 *  - deauth + disassoc in both directions, randomised reason/seq
 *  - optional CSA frame for PMF/WPA3 networks
 *  - automatic re-discovery if the client reappears
 */
void deauthLockMenu();

#endif // DEAUTH_LOCK_H
