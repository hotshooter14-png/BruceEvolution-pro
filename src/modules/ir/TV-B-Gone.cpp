/*
Last Updated: 05/07/2026
By: Ninja-Jr
Optimizations for speed while maintaining 100% compatibility
Added universal power-off codes auto-run after region-specific codes
Added support for raw IR codes with 32-bit timing values

AGGRESSIVE REBUILD:
- Endless loop over NA + EU + universal parsed + universal raw
- 3x back-to-back repeat per code, 2ms inter-code gap (was 205ms)
- Cheap counter UI instead of per-code progress bar

------------------------------------------------------------
LICENSE:
------------------------------------------------------------
Distributed under Creative Commons 2.5 -- Attribution & Share Alike

*/

#include "TV-B-Gone.h"
#include "WORLD_IR_CODES.h"
#include "core/display.h"
#include "core/mykeyboard.h"
#include "core/sd_functions.h"
#include "core/settings.h"
#include "core/utils.h"
#include "ir_utils.h"
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>

// The TV-B-Gone for Arduino can use either the EU (European Union) or the NA (North America) database of
// POWER CODES EU is for Europe, Middle East, Australia, New Zealand, and some countries in Africa and South
// America NA is for North America, Asia, and the rest of the world not covered by EU

// Two regions!
#define NA 1 // set by a HIGH on REGIONSWITCH pin
#define EU 0 // set by a LOW on REGIONSWITCH pin

// set define to 0 to turn off debug output
#define DEBUG 0
#define DEBUGP(x)                                                                                            \
    if (DEBUG == 1) { x; }

// Shortcut to insert single, non-optimized-out nop
#define NOPP __asm__ __volatile__("nop")

// Not used any more on esp8266, so don't bother
// Tweak this if  cessary to change timing
// -for 8MHz Arduinos, a good starting value is 11
// -for 16MHz Arduinos, a good starting value is 25
#define DELAY_CNT 25

// Aggression knobs
#define IR_REPEAT       3     // back-to-back sends per code (sensor misses)
#define IR_GAP_TENS_US  200   // 2 ms between codes (200 * 10us)

void xmitCodeElement(uint16_t ontime, uint16_t offtime, uint8_t PWM_code);
void quickflashLEDx(uint8_t x);
void delay_ten_us(uint16_t us);
void quickflashLED(void);
uint8_t read_bits(uint8_t count);
#define MAX_WAIT_TIME 65535 // tens of us (ie: 655.350ms)

extern const IrCode *const NApowerCodes[];
extern const IrCode *const EUpowerCodes[];
extern const IrCode *const UniversalParsedCodes[];
extern const uint8_t num_UniversalParsedCodes;
extern const RawIrCode *const UniversalRawCodes[];
extern const uint8_t num_UniversalRawCodes;
extern const uint8_t num_NAcodes;
extern const uint8_t num_EUcodes;

uint8_t bitsleft_r = 0;
uint8_t bits_r = 0;
uint8_t code_ptr;
volatile const IrCode *powerCode;
volatile const RawIrCode *rawPowerCode;

// Semaphore for thread-safe IR transmission - protects IR LED pin access
static SemaphoreHandle_t ir_tx_mutex = NULL;

// Optimized bit reading - combines shift and bit test in single operation
uint8_t read_bits(uint8_t count) {
    uint8_t tmp = 0;

    while (count--) {
        if (bitsleft_r == 0) {
            bits_r = powerCode->codes[code_ptr++];
            bitsleft_r = 8;
        }
        // Shift and OR in one go - faster than separate operations
        tmp = (tmp << 1) | ((bits_r >> --bitsleft_r) & 1);
    }
    return tmp;
}

uint16_t ontime, offtime;
uint8_t i, num_codes;
uint8_t region;

// Microsecond delay using NOPs - keeps timing tight without blocking RTOS
void delay_ten_us(uint16_t us) {
    uint8_t timer;
    while (us != 0) {
        for (timer = 0; timer <= DELAY_CNT; timer++) {
            NOPP;
            NOPP;
        }
        NOPP;
        us--;
    }
}

void quickflashLED(void) {
#if defined(M5LED)
    digitalWrite(IRLED, M5LED_ON);
    delay_ten_us(3000); // 30 ms ON-time delay
    digitalWrite(IRLED, M5LED_OFF);
#endif
}

void quickflashLEDx(uint8_t x) {
    quickflashLED();
    while (--x) {
        delay_ten_us(25000); // 250 ms OFF-time delay between flashes
        quickflashLED();
    }
}

void checkIrTxPin() {
    const std::vector<std::pair<String, int>> pins = IR_TX_PINS;
    int count = 0;
    for (auto pin : pins) {
        if (pin.second == bruceConfigPins.irTx) count++;
    }
    if (count > 0) return;
    else gsetIrTxPin(true);
}

// Mutex setup - one-time initialization
bool init_ir_tx_mutex() {
    if (ir_tx_mutex == NULL) {
        ir_tx_mutex = xSemaphoreCreateMutex();
        if (ir_tx_mutex == NULL) {
            return false;
        }
    }
    return true;
}

void lock_ir_tx() {
    if (ir_tx_mutex != NULL) {
        xSemaphoreTake(ir_tx_mutex, portMAX_DELAY);
    }
}

void unlock_ir_tx() {
    if (ir_tx_mutex != NULL) {
        xSemaphoreGive(ir_tx_mutex);
    }
}

// ---------------------------------------------------------------------------
// Pause handling: SelPress pauses, SelPress resumes, Esc aborts the whole run.
// Returns false when the run must stop.
// ---------------------------------------------------------------------------
static bool irPauseIfRequested() {
    if (!check(SelPress)) return !returnToMenu;

    while (check(SelPress)) vTaskDelay(10 / portTICK_PERIOD_MS);
    displayTextLine("Paused");
    while (!check(SelPress)) {
        if (check(EscPress)) {
            returnToMenu = true;
            return false;
        }
        vTaskDelay(10 / portTICK_PERIOD_MS);
    }
    while (check(SelPress)) vTaskDelay(10 / portTICK_PERIOD_MS);
    return !returnToMenu;
}

// ---------------------------------------------------------------------------
// Counter UI - repainted sparsely so it never becomes the bottleneck
// ---------------------------------------------------------------------------
static uint32_t irSentCount = 0;
static uint32_t irLastPaint = 0;
static const char *irPhaseName = "";

static void irPaint(bool force = false) {
    if (!force && irSentCount - irLastPaint < 25) return;
    irLastPaint = irSentCount;

    drawMainBorderWithTitle("TV-B-Gone");
    tft.setTextSize(FP);
    padprintln("Phase: " + String(irPhaseName));
    padprintln("");
    tft.setTextColor(TFT_GREEN, bruceConfig.bgColor);
    padprintln("Sent: " + String(irSentCount));
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
    padprintln("Repeat x" + String(IR_REPEAT) + "  gap " + String(IR_GAP_TENS_US / 100) + "ms");
    padprintln("");
    padprintln("Looping all codes...");
    padprintln("Press " BTN_ALIAS " = pause");
    tft.drawString("Esc = stop", BORDER_PAD_X, tftHeight - 16);
}

// ---------------------------------------------------------------------------
// Single code transmitters
// ---------------------------------------------------------------------------
static void sendOneParsed(const IrCode *code, IRsend &irsend) {
    uint16_t rawData[300];

    lock_ir_tx();
    powerCode = code;

    const uint8_t freq = powerCode->timer_val;
    const uint8_t numpairs = powerCode->numpairs;
    const uint8_t bitcompression = powerCode->bitcompression;

    code_ptr = 0;
    for (uint8_t k = 0; k < numpairs; k++) {
        uint16_t ti = (read_bits(bitcompression)) * 2;
        rawData[k * 2] = powerCode->times[ti] * 10;
        rawData[(k * 2) + 1] = powerCode->times[ti + 1] * 10;
    }

    irsend.sendRaw(rawData, (numpairs * 2), freq);
    unlock_ir_tx();
    bitsleft_r = 0;
}

static void sendOneRaw(const RawIrCode *code, IRsend &irsend) {
    uint16_t rawData[300];

    lock_ir_tx();
    rawPowerCode = code;

    const uint8_t freq = rawPowerCode->timer_val;
    const uint8_t numpairs = rawPowerCode->numpairs;

    for (uint8_t k = 0; k < numpairs; k++) {
        // Raw data is already in correct format - no multiplication needed
        // Values > 65535 are truncated, matching the custom IR loader behavior
        rawData[k * 2] = (uint16_t)(rawPowerCode->times[k * 2]);
        rawData[(k * 2) + 1] = (uint16_t)(rawPowerCode->times[(k * 2) + 1]);
    }

    irsend.sendRaw(rawData, (numpairs * 2), freq);
    unlock_ir_tx();
    bitsleft_r = 0;
}

// ---------------------------------------------------------------------------
// Batch senders: every code IR_REPEAT times, then a 2 ms gap
// Returns false if the user aborted.
// ---------------------------------------------------------------------------
static bool sendParsedCodeBatch(const IrCode *const *codes, uint8_t count, IRsend &irsend) {
    for (uint8_t idx = 0; idx < count; idx++) {
        for (uint8_t rep = 0; rep < IR_REPEAT; rep++) {
            sendOneParsed(codes[idx], irsend);
            delay_ten_us(IR_GAP_TENS_US);
        }
        irSentCount++;
        irPaint();

        if (!irPauseIfRequested()) return false;
    }
    return true;
}

static bool sendRawCodeBatch(const RawIrCode *const *codes, uint8_t count, IRsend &irsend) {
    for (uint8_t idx = 0; idx < count; idx++) {
        for (uint8_t rep = 0; rep < IR_REPEAT; rep++) {
            sendOneRaw(codes[idx], irsend);
            delay_ten_us(IR_GAP_TENS_US);
        }
        irSentCount++;
        irPaint();

        if (!irPauseIfRequested()) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Main entry: endless aggressive sweep
// ---------------------------------------------------------------------------
void StartTvBGone() {
    if (!init_ir_tx_mutex()) {
        displayRedStripe("Mutex init failed");
        delay(2000);
        return;
    }

    Serial.begin(115200);
#ifdef USE_BOOST
    hal_pmic_enable_otg();
#endif
    checkIrTxPin();
    IRsend irsend(bruceConfigPins.irTx);
    irsend.begin();
    setup_ir_pin(bruceConfigPins.irTx, OUTPUT);

    // determine start region
    options = {
        {"Region NA", [&]() { region = NA; }},
        {"Region EU", [&]() { region = EU; }},
    };
    addOptionToMainMenu();

    loopOptions(options);
    if (returnToMenu) return;

    check(SelPress);

    irSentCount = 0;
    irLastPaint = 0;
    returnToMenu = false;

    // 0 = NA, 1 = EU, 2 = universal parsed, 3 = universal raw
    // The chosen region goes first, then everything else, then it loops.
    uint8_t order[4];
    if (region == NA) {
        order[0] = 0;
        order[1] = 1;
    } else {
        order[0] = 1;
        order[1] = 0;
    }
    order[2] = 2;
    order[3] = 3;

    static const char *phaseNames[4] = {"NA codes", "EU codes", "Universal parsed", "Universal raw"};

    irPaint(true);

    while (!returnToMenu) {
        for (uint8_t slot = 0; slot < 4 && !returnToMenu; slot++) {
            irPhaseName = phaseNames[order[slot]];
            irPaint(true);

            bool ok = true;
            switch (order[slot]) {
                case 0: ok = sendParsedCodeBatch(NApowerCodes, num_NAcodes, irsend); break;
                case 1: ok = sendParsedCodeBatch(EUpowerCodes, num_EUcodes, irsend); break;
                case 2:
                    ok = sendParsedCodeBatch(UniversalParsedCodes, num_UniversalParsedCodes, irsend);
                    break;
                case 3: ok = sendRawCodeBatch(UniversalRawCodes, num_UniversalRawCodes, irsend); break;
            }
            if (!ok) break;

            // brief breather between phases so the LED does not cook
            delay_ten_us(IR_GAP_TENS_US * 20);
        }
    }

    // turnoff LED
    digitalWrite(bruceConfigPins.irTx, LED_OFF);

#ifdef USE_BOOST
    /// DISABLE 5V OUTPUT
    hal_pmic_disable_otg();
#endif

    displayRedStripe("User Stopped");
    delay(1500);
}
