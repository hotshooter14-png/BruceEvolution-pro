/**
 * @file ir_read.cpp
 * @author @im.nix (https://github.com/Niximkk)
 * @author Rennan Cockles (https://github.com/rennancockles)
 * @brief Read IR signals
 * @version 0.2
 * @date 2024-08-03
 */

#include "ir_read.h"
#include "core/display.h"
#include "core/mykeyboard.h"
#include "core/sd_functions.h"
#include "core/settings.h"
#include "custom_ir.h"
#include "ir_utils.h"
#include <IRrecv.h>
#include <IRutils.h>
#include <globals.h>

#if defined(ARDUINO_M5STICK_S3)
#include <M5Unified.h>
#include <driver/rmt_rx.h>

// StickS3's onboard IR receiver (GPIO42) must use the ESP32-S3 RMT RX
// peripheral. IRremoteESP8266's GPIO interrupt receiver cannot capture it.
static rmt_channel_handle_t sticks3IrRxChannel = nullptr;
// Keep a larger capture buffer for long IR frames (notably air-conditioner remotes).
// The RMT channel still uses 128-symbol hardware memory blocks; the driver fills
// this receive buffer across blocks where supported by the ESP32-S3 RMT driver.
static rmt_symbol_word_t sticks3IrRxSymbols[1024];
static volatile bool sticks3IrRxDone = false;
static volatile size_t sticks3IrRxSymbolCount = 0;
static bool sticks3IrRxEnabled = false;
static bool sticks3IrRxReady = false;
static String sticks3IrRxLastError = "not started";

static bool sticks3IrRxCallback(
    rmt_channel_handle_t,
    const rmt_rx_done_event_data_t *eventData,
    void *
) {
    if (eventData == nullptr) return false;
    const size_t capacity = sizeof(sticks3IrRxSymbols) / sizeof(sticks3IrRxSymbols[0]);
    sticks3IrRxSymbolCount = eventData->num_symbols < capacity ? eventData->num_symbols : capacity;
    sticks3IrRxDone = true;
    return true;
}

static bool sticks3IrRxBegin() {
    sticks3IrRxReady = false;
    sticks3IrRxDone = false;
    sticks3IrRxSymbolCount = 0;
    sticks3IrRxLastError = "starting";

    if (sticks3IrRxChannel == nullptr) {
        rmt_rx_channel_config_t channelConfig = {};
        channelConfig.gpio_num = GPIO_NUM_42;
        channelConfig.clk_src = RMT_CLK_SRC_DEFAULT;
        channelConfig.resolution_hz = 1000000; // 1 tick = 1 microsecond
        // ESP32-S3 supports RMT RX DMA. The large capture buffer must use DMA;
        // without DMA, mem_block_symbols must map to whole 48-symbol HW blocks.
        channelConfig.mem_block_symbols = 1024;
        channelConfig.flags.with_dma = true;

        esp_err_t err = rmt_new_rx_channel(&channelConfig, &sticks3IrRxChannel);
        if (err != ESP_OK) {
            sticks3IrRxLastError = String("create: ") + esp_err_to_name(err);
            Serial.printf("StickS3 RMT RX %s\n", sticks3IrRxLastError.c_str());
            return false;
        }

        rmt_rx_event_callbacks_t callbacks = {};
        callbacks.on_recv_done = sticks3IrRxCallback;
        err = rmt_rx_register_event_callbacks(sticks3IrRxChannel, &callbacks, nullptr);
        if (err != ESP_OK) {
            sticks3IrRxLastError = String("callback: ") + esp_err_to_name(err);
            Serial.printf("StickS3 RMT RX %s\n", sticks3IrRxLastError.c_str());
            rmt_del_channel(sticks3IrRxChannel);
            sticks3IrRxChannel = nullptr;
            return false;
        }
    }

    if (!sticks3IrRxEnabled) {
        esp_err_t err = rmt_enable(sticks3IrRxChannel);
        if (err != ESP_OK) {
            sticks3IrRxLastError = String("enable: ") + esp_err_to_name(err);
            Serial.printf("StickS3 RMT RX %s\n", sticks3IrRxLastError.c_str());
            return false;
        }
        sticks3IrRxEnabled = true;
    }

    sticks3IrRxDone = false;
    sticks3IrRxSymbolCount = 0;
    rmt_receive_config_t receiveConfig = {};
    receiveConfig.signal_range_min_ns = 1000;
    receiveConfig.signal_range_max_ns = 30000000; // 30 ms fits the ESP32-S3 RMT idle threshold at 1 MHz (max 32767 ticks).

    esp_err_t err = rmt_receive(
        sticks3IrRxChannel,
        sticks3IrRxSymbols,
        sizeof(sticks3IrRxSymbols),
        &receiveConfig
    );
    if (err != ESP_OK) {
        sticks3IrRxLastError = String("receive: ") + esp_err_to_name(err);
        Serial.printf("StickS3 RMT RX %s\n", sticks3IrRxLastError.c_str());
        return false;
    }
    sticks3IrRxReady = true;
    sticks3IrRxLastError = "OK";
    return true;
}

static void sticks3IrRxStop() {
    sticks3IrRxReady = false;
    sticks3IrRxDone = false;
    if (sticks3IrRxEnabled && sticks3IrRxChannel != nullptr) {
        rmt_disable(sticks3IrRxChannel);
        sticks3IrRxEnabled = false;
    }
}

static String sticks3IrRxTakeRaw() {
    String rawData;
    const size_t count = sticks3IrRxSymbolCount;
    for (size_t i = 0; i < count && i < (sizeof(sticks3IrRxSymbols) / sizeof(sticks3IrRxSymbols[0])); ++i) {
        const uint16_t mark = sticks3IrRxSymbols[i].duration0;
        const uint16_t space = sticks3IrRxSymbols[i].duration1;
        // Keep the serialized timing stream mark-first if a malformed capture
        // begins with a space-only symbol.
        if (i == 0 && mark == 0) continue;
        if (mark > 0) {
            if (rawData.length()) rawData += " ";
            rawData += String(mark);
        }
        if (space > 0) {
            if (rawData.length()) rawData += " ";
            rawData += String(space);
        }
    }
    return rawData;
}

// IRremoteESP8266's installed IRrecv API exposes decode(decode_results*)
// only; it has no public overload accepting an external raw timing buffer.
// Decode NEC directly from the RMT symbols and preserve RAW fallback for
// every protocol that does not match these timings.
static uint8_t sticks3IrRxReverse8(uint8_t value) {
    value = (value >> 4) | (value << 4);
    value = ((value & 0xCC) >> 2) | ((value & 0x33) << 2);
    value = ((value & 0xAA) >> 1) | ((value & 0x55) << 1);
    return value;
}

static bool sticks3IrRxInRange(uint16_t value, uint16_t low, uint16_t high) {
    return value >= low && value <= high;
}

static bool sticks3IrRxTryDecode(decode_results *out) {
    if (out == nullptr) return false;
    memset(out, 0, sizeof(*out));
    out->decode_type = decode_type_t::UNKNOWN;

    const size_t count = sticks3IrRxSymbolCount;
    // One header symbol followed by 32 mark/space data symbols.
    if (count < 33) return false;

    const uint16_t headerMark = sticks3IrRxSymbols[0].duration0;
    const uint16_t headerSpace = sticks3IrRxSymbols[0].duration1;
    if (!sticks3IrRxInRange(headerMark, 8000, 10000) ||
        !sticks3IrRxInRange(headerSpace, 4000, 5000)) return false;

    uint32_t received = 0;
    for (uint8_t bit = 0; bit < 32; ++bit) {
        const rmt_symbol_word_t &symbol = sticks3IrRxSymbols[bit + 1];
        if (!sticks3IrRxInRange(symbol.duration0, 350, 750)) return false;

        const uint16_t space = symbol.duration1;
        if (sticks3IrRxInRange(space, 350, 750)) {
            // bit 0
        } else if (sticks3IrRxInRange(space, 1300, 2100)) {
            received |= (static_cast<uint32_t>(1) << bit);
        } else {
            return false;
        }
    }

    const uint8_t addressLow = received & 0xFF;
    const uint8_t addressHighOrInverse = (received >> 8) & 0xFF;
    const uint8_t command = (received >> 16) & 0xFF;
    const uint8_t commandInverse = (received >> 24) & 0xFF;

    // NEC and NEC-extended both retain the command/inverse pair. Standard
    // NEC uses an address/inverse pair; extended NEC uses a 16-bit address.
    if (static_cast<uint8_t>(~command) != commandInverse) return false;

    uint32_t address = 0;
    if (static_cast<uint8_t>(~addressLow) == addressHighOrInverse) {
        address = addressLow;
    } else {
        address = (static_cast<uint16_t>(addressHighOrInverse) << 8) | addressLow;
    }

    // Match IRremoteESP8266's decodeNEC() representation: matchGeneric()
    // accumulates each transmitted LSB-first byte in bit-reversed form.
    const uint32_t value =
        (static_cast<uint32_t>(sticks3IrRxReverse8(addressLow)) << 24) |
        (static_cast<uint32_t>(sticks3IrRxReverse8(addressHighOrInverse)) << 16) |
        (static_cast<uint32_t>(sticks3IrRxReverse8(command)) << 8) |
        sticks3IrRxReverse8(commandInverse);

    out->decode_type = decode_type_t::NEC;
    out->address = address;
    out->command = command; // Keep the un-inverted 8-bit command for sender.
    out->bits = 32;
    out->value = value;
    out->repeat = false;
    return true;
}
#endif

#define IR_FREQUENCY 38000
#define DUTY_CYCLE 0.330000

String uint32ToString(uint32_t value) {
    char buffer[12] = {0};
    snprintf(
        buffer,
        sizeof(buffer),
        "%02lX %02lX %02lX %02lX",
        value & 0xFF,
        (value >> 8) & 0xFF,
        (value >> 16) & 0xFF,
        (value >> 24) & 0xFF
    );
    return String(buffer);
}

String uint32ToStringInverted(uint32_t value) {
    char buffer[12] = {0};
    snprintf(
        buffer,
        sizeof(buffer),
        "%02lX %02lX %02lX %02lX",
        (value >> 24) & 0xFF,
        (value >> 16) & 0xFF,
        (value >> 8) & 0xFF,
        value & 0xFF
    );
    return String(buffer);
}

IrRead::IrRead(bool headless_mode, bool raw_mode) {
    headless = headless_mode;
    raw = raw_mode;
    setup();
}
bool quickloop = false;

static uint32_t necCommandWithInverse(uint32_t command) {
    return (command & 0xFF) | (((~command) & 0xFF) << 8);
}

static String getParsedProtocolName(const decode_results &r) {
    switch (r.decode_type) {
        case decode_type_t::RC5: return (r.command > 0x3F) ? "RC5X" : "RC5";
        case decode_type_t::RC6: return "RC6";
        case decode_type_t::SAMSUNG: return "Samsung32";
        case decode_type_t::SONY:
            if (r.address > 0xFF) return "SIRC20";
            if (r.address > 0x1F) return "SIRC15";
            return "SIRC";
        case decode_type_t::NEC:
            return (r.address > 0xFF) ? "NECext" : "NEC";
        case decode_type_t::UNKNOWN: return "";
        default: return typeToString(r.decode_type, r.repeat);
    }
}

void IrRead::setup() {
#if defined(ARDUINO_M5STICK_S3)
    // M5Stack explicitly requires the speaker amplifier to be off for IR RX.
    M5.Speaker.end();
    // RMT configures the StickS3 onboard IR RX pin directly.
    if (!sticks3IrRxBegin()) {
        M5.Speaker.begin();
        displayError(String("StickS3 RMT RX: ") + sticks3IrRxLastError, true);
        returnToMenu = true;
        return;
    }
#else
    setup_ir_pin(bruceConfigPins.irRx,
#ifdef BRUCE_EVOLUTION
                 INPUT_PULLUP
#else
                 INPUT
#endif
    );
#ifndef BRUCE_EVOLUTION
    irrecv.enableIRIn();
#endif
#endif

#ifdef USE_BOOST
    hal_pmic_enable_otg();
#endif
    const std::vector<std::pair<String, int>> pins = IR_RX_PINS;
    int count = 0;
    for (auto pin : pins) {
        if (pin.second == bruceConfigPins.irRx) count++;
    }
    if (count == 0) gsetIrRxPin(true);

#if !defined(ARDUINO_M5STICK_S3)
#ifdef BRUCE_EVOLUTION
    {
        unsigned long settleStart = millis();
        unsigned long highSince = 0;
        while (millis() - settleStart < 350) {
            if (check(EscPress)) {
                returnToMenu = true;
                return;
            }
            if (digitalRead(bruceConfigPins.irRx) == HIGH) {
                if (highSince == 0) highSince = millis();
                if (millis() - highSince >= 30) break;
            } else {
                highSince = 0;
            }
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }
    irrecv.enableIRIn(true);
#endif
#endif
    if (headless) return;
    returnToMenu = true;
    std::vector<Option> quickRemoteOptions = {
        {"TV",
         [&]() {
             quickButtons = quickButtonsTV;
             begin();
             return loop();
         }                     },
        {"AC",
         [&]() {
             quickButtons = quickButtonsAC;
             begin();
             return loop();
         }                     },
        {"FAN",
         [&]() {
             quickButtons = quickButtonsFAN;
             begin();
             return loop();
         }                     },
        {"SOUND",
         [&]() {
             quickButtons = quickButtonsSOUND;
             begin();
             return loop();
         }                     },
        {"LED STRIP", [&]() {
             quickButtons = quickButtonsLED;
             begin();
             return loop();
         }},
    };
    options = {
        {"Custom Read",
         [&]() {
             begin();
             return loop();
         }                            },
        {"Quick Remote Setup  ",
         [&]() {
             quickloop = true;
             loopOptions(quickRemoteOptions);
         }                            },
        {"Menu",                 yield},
    };
    loopOptions(options);
#if defined(ARDUINO_M5STICK_S3)
    sticks3IrRxStop();
    // Restore normal speaker availability after leaving IR Read.
    M5.Speaker.begin();
#else
    irrecv.disableIRIn();
#endif
}

void IrRead::loop() {
    returnToMenu = false;
    while (1) {
        if (returnToMenu) break;
        if (check(EscPress)) {
            returnToMenu = true;
            button_pos = 0;
            quickloop = false;
#ifdef USE_BOOST
            hal_pmic_disable_otg();
#endif
            break;
        }

        if (_emulate_mode) {
            if (check(SelPress)) emulate_signal();
            if (check(NextPress)) {
                _emulate_mode = false;
                discard_signal();
            }
            if (check(PrevPress)) {
                _emulate_mode = false;
                save_signal();
            }
        } else {
            if (check(NextPress)) {
                if (quickloop && !_read_signal) {
                    button_pos++;
                    if (button_pos < quickButtons.size()) begin();
                } else {
                    save_signal();
                }
            }
            if (quickloop && button_pos == quickButtons.size()) save_device();
            if (check(SelPress)) {
                if (_read_signal) emulate_signal();
                else save_device();
            }
            if (check(PrevPress)) discard_signal();
            read_signal();
        }
        vTaskDelay(pdMS_TO_TICKS(1));
    }
}

void IrRead::begin() {
    _read_signal = false;

    display_banner();
    if (quickloop) {
        padprintln("Waiting for signal of button: " + String(quickButtons[button_pos]));
        padprintln("Button " + String(button_pos + 1) + " of " + String(quickButtons.size()));
    } else {
        padprintln("Waiting for signal...");
    }

    tft.println("");
    display_btn_options();

    delay(300);
}

void IrRead::cls() {
    drawMainBorder();
    tft.setCursor(BORDER_PAD_X, BORDER_PAD_Y);
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
}

void IrRead::display_banner() {
    cls();
    tft.setTextSize(FM);
    padprintln("IR Read");

    tft.setTextSize(FP);
    padprintln("--------------");
    padprintln("Signals captured: " + String(signals_read));
    tft.println("");
}

void IrRead::display_btn_options() {
    tft.println("");
    tft.println("");
    if (_emulate_mode) {
        padprintln("Press [OK]   to send again");
        padprintln("Press [NEXT] for new signal");
        padprintln("Press [PREV] to save signal");
    } else if (_read_signal) {
        padprintln("Press [OK]   to emulate signal");
        padprintln("Press [NEXT] to save signal");
        padprintln("Press [PREV] to discard");
    } else {
        if (quickloop) padprintln("Press [NEXT] to skip button");
        if (signals_read > 0) { padprintln("Press [OK]   to save device"); }
    }
    padprintln("Press [ESC]  to exit");
}

void IrRead::read_signal() {
#if defined(ARDUINO_M5STICK_S3)
    if (_read_signal || !sticks3IrRxReady || !sticks3IrRxDone) return;
    sticks3IrRxDone = false;
    _captured_raw_signal = sticks3IrRxTakeRaw();
    _raw_frequency = IR_FREQUENCY;
    _raw_frequency_confirmed = false;
    sticks3IrRxStop(); // Disarm while the captured signal is displayed.
    if (_captured_raw_signal.isEmpty()) {
        sticks3IrRxBegin();
        return;
    }
    _read_signal = true;

    // Keep the complete RMT timing capture as RAW on StickS3. The RX
    // peripheral measures mark/space durations, not the remote's carrier.
    // RAW replay is therefore required for testing selectable TX carriers.
    raw = true;

    display_banner();
    padprintln("Protocol: RAW (RMT)");
    padprintln("Symbols: " + String(sticks3IrRxSymbolCount));
    padprint("RAW Data Captured:");
    tft.println(_captured_raw_signal.substring(0, 45) +
                (_captured_raw_signal.length() > 45 ? "..." : ""));
    display_btn_options();
    delay(300);
#else
    if (_read_signal || !irrecv.decode(&results)) return;

    _read_signal = true;

    raw = (results.decode_type == decode_type_t::UNKNOWN) || hasACState(results.decode_type);

    display_banner();

    if (!raw) {
        String proto = getParsedProtocolName(results);
        padprintln("Protocol: " + (proto.length() ? proto : "UNKNOWN"));
        padprintln("Bits: " + String(results.bits));
    }

    padprint("RAW Data Captured:");
    String raw_signal = parse_raw_signal();
    _captured_raw_signal = raw_signal;
    tft.println(raw_signal.substring(0, 45) + (raw_signal.length() > 45 ? "..." : ""));

    display_btn_options();
    delay(500);
#endif
}

void IrRead::discard_signal() {
    if (!_read_signal) return;
    _emulate_mode = false;
    _captured_raw_signal = "";
    _raw_frequency = IR_FREQUENCY;
    _raw_frequency_confirmed = false;
#if defined(ARDUINO_M5STICK_S3)
    sticks3IrRxBegin();
#else
    irrecv.resume();
#endif
    begin();
}

void IrRead::emulate_signal() {
    IRCode code;
    code.type = "raw";
    code.data = _captured_raw_signal;

#if defined(ARDUINO_M5STICK_S3)
    // A confirmed frequency is reused for subsequent presses of Replay.
    // Until the user confirms one, test each common carrier once.
    if (_raw_frequency_confirmed) {
        code.frequency = _raw_frequency;
        display_banner();
        padprintln("Saved carrier: " + String(_raw_frequency / 1000) + " kHz");
        padprintln("Sending captured signal...");
        sendIRCommand(&code);
        display_banner();
        padprintln("Signal sent at " + String(_raw_frequency / 1000) + " kHz");
        display_btn_options();
        _emulate_mode = true;
        return;
    }

    const uint16_t testFrequencies[] = {36000, 38000, 40000, 56000};
    const size_t frequencyCount = sizeof(testFrequencies) / sizeof(testFrequencies[0]);
    bool cancelled = false;
    // Each carrier test must send exactly one frame. Respecting configured
    // repeats here could make volume/channel commands execute several times.
    const auto savedIrTxRepeats = bruceConfigPins.irTxRepeats;
    bruceConfigPins.irTxRepeats = 0;

    for (size_t i = 0; i < frequencyCount; ++i) {
        code.frequency = testFrequencies[i];
        display_banner();
        padprintln("AUTO FREQUENCY TEST");
        padprintln("Test " + String(i + 1) + " of " + String(frequencyCount));
        padprintln("Carrier: " + String(code.frequency / 1000) + " kHz");
        padprintln("Sending captured signal...");
        sendIRCommand(&code);

        // Leave time to observe the device response before the next carrier.
        // Check ESC during the pause so the sweep can be stopped.
        if (i + 1 < frequencyCount) {
            for (uint8_t tick = 0; tick < 40; ++tick) {
                if (check(EscPress)) {
                    cancelled = true;
                    break;
                }
                vTaskDelay(pdMS_TO_TICKS(50));
            }
        }
        if (cancelled) break;
    }
    bruceConfigPins.irTxRepeats = savedIrTxRepeats;

    if (cancelled) {
        options.clear();
        _emulate_mode = true;
        display_banner();
        padprintln("Frequency test cancelled");
        display_btn_options();
        return;
    }

    uint16_t confirmedFrequency = 0;
    options = {
        {"36 kHz worked", [&]() { confirmedFrequency = 36000; }},
        {"38 kHz worked", [&]() { confirmedFrequency = 38000; }},
        {"40 kHz worked", [&]() { confirmedFrequency = 40000; }},
        {"56 kHz worked", [&]() { confirmedFrequency = 56000; }},
        {"None worked / retry", [&]() { confirmedFrequency = 0; }},
    };
    loopOptions(options);
    options.clear();

    if (confirmedFrequency != 0) {
        _raw_frequency = confirmedFrequency;
        _raw_frequency_confirmed = true;
        display_banner();
        padprintln("Carrier confirmed:");
        padprintln(String(_raw_frequency / 1000) + " kHz");
        padprintln("Saved for this capture");
    } else {
        _raw_frequency_confirmed = false;
        display_banner();
        padprintln("No carrier saved");
        padprintln("Press OK to test again");
    }
    display_btn_options();
    _emulate_mode = true;
    return;
#else
    code.frequency = _raw_frequency;
    sendIRCommand(&code);
#endif

    _emulate_mode = true;
    display_banner();
    tft.setTextSize(FP);
    padprintln("Signal emulated!");
    display_btn_options();
}

void IrRead::save_signal() {
    if (!_read_signal) return;
    if (!quickloop) {
        String btn_name = keyboard("Btn" + String(signals_read), 30, "Btn name:");
        if (btn_name == "\x1B") return;
        append_to_file_str(btn_name);
    } else {
        append_to_file_str(quickButtons[button_pos]);
    }
    signals_read++;
    if (quickloop) button_pos++;
    discard_signal();
    delay(100);
}

String IrRead::parse_state_signal() {
    String r = "";
    uint16_t state_len = (results.bits) / 8;
    for (uint16_t i = 0; i < state_len; i++) {
        r += ((results.state[i] < 0x10) ? "0" : "");
        r += String(results.state[i], HEX) + " ";
    }
    r.toUpperCase();
    return r;
}

String IrRead::parse_raw_signal() {

    rawcode = resultToRawArray(&results);
    raw_data_len = getCorrectedRawLength(&results);

    String signal_code = "";

    for (uint16_t i = 0; i < raw_data_len; i++) { signal_code += String(rawcode[i]) + " "; }

    delete[] rawcode;
    rawcode = nullptr;
    signal_code.trim();

    return signal_code;
}

void IrRead::append_to_file_str(const String &btn_name) {
    strDeviceContent += "name: " + btn_name + "\n";

    if (raw) {
        strDeviceContent += "type: raw\n";
        strDeviceContent += "frequency: " + String(_raw_frequency) + "\n";
        strDeviceContent += "duty_cycle: " + String(DUTY_CYCLE) + "\n";
        strDeviceContent += "data: " + _captured_raw_signal + "\n";
    } else {
        strDeviceContent += "type: parsed\n";
        switch (results.decode_type) {
            case decode_type_t::RC5: {
                if (results.command > 0x3F) strDeviceContent += "protocol: RC5X\n";
                else strDeviceContent += "protocol: RC5\n";
                break;
            }
            case decode_type_t::RC6: {
                strDeviceContent += "protocol: RC6\n";
                break;
            }
            case decode_type_t::SAMSUNG: {
                strDeviceContent += "protocol: Samsung32\n";
                break;
            }
            case decode_type_t::SONY: {
                if (results.address > 0xFF) strDeviceContent += "protocol: SIRC20\n";
                else if (results.address > 0x1F) strDeviceContent += "protocol: SIRC15\n";
                else strDeviceContent += "protocol: SIRC\n";
                break;
            }
            case decode_type_t::NEC: {
                strDeviceContent += (results.address > 0xFF) ? "protocol: NECext\n" : "protocol: NEC\n";
                break;
            }
            case decode_type_t::UNKNOWN: {
                Serial.print("unknown protocol, try raw mode");
                return;
            }
            default: {
                strDeviceContent += "protocol: " + typeToString(results.decode_type, results.repeat) + "\n";
                break;
            }
        }

        strDeviceContent += "address: " + uint32ToString(results.address) + "\n";
        strDeviceContent += "command: " + uint32ToString(
            (results.decode_type == decode_type_t::NEC) ? necCommandWithInverse(results.command) : results.command
        ) + "\n";

        strDeviceContent += "bits: " + String(results.bits) + "\n";
        if (hasACState(results.decode_type)) strDeviceContent += "state: " + parse_state_signal() + "\n";
        else if (results.bits > 32)
            strDeviceContent +=
                "value: " + uint32ToString(results.value) + " " + uint32ToString(results.value >> 32) + "\n";
        else strDeviceContent += "value: " + uint32ToStringInverted(results.value) + "\n";
    }
    strDeviceContent += "#\n";
}

void IrRead::save_device() {
    if (signals_read == 0) return;

    String filename = keyboard("MyDevice", 30, "File name:");
    if (filename == "\x1B") return;

    display_banner();

    FS *fs = nullptr;

    bool sdCardAvailable = setupSdCard();
    bool littleFsAvailable = checkLittleFsSize();

    if (sdCardAvailable && littleFsAvailable) {
        options = {
            {"SD Card",  [&]() { fs = &SD; }      },
            {"LittleFS", [&]() { fs = &LittleFS; }},
        };

        if (loopOptions(options) < 0) {
#if defined(ARDUINO_M5STICK_S3)
            sticks3IrRxBegin();
#else
            irrecv.resume();
#endif
            begin();
            return;
        } // Esc cancels the save
    } else if (sdCardAvailable) {
        fs = &SD;
    } else if (littleFsAvailable) {
        fs = &LittleFS;
    };

    if (fs && write_file(filename, fs)) {
        displaySuccess("File saved to " + String((fs == &SD) ? "SD Card" : "LittleFS") + ".", true);
        signals_read = 0;
        strDeviceContent = "";
        if (quickloop) {
            button_pos = 0;
            quickloop = false;
            returnToMenu = true;
            return;
        }
    } else displayError(fs ? "Error writing file." : "No storage available.", true);

    delay(1000);

#if defined(ARDUINO_M5STICK_S3)
    sticks3IrRxBegin();
#else
    irrecv.resume();
#endif
    begin();
}

String IrRead::loop_headless(int max_loops) {
#if defined(ARDUINO_M5STICK_S3)
    while (!sticks3IrRxDone) {
        if (max_loops-- <= 0) {
            Serial.println("timeout");
            sticks3IrRxStop();
            return "";
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    sticks3IrRxDone = false;
    _captured_raw_signal = sticks3IrRxTakeRaw();
    sticks3IrRxStop();
    if (_captured_raw_signal.isEmpty()) return "";
    raw = true;

    String r = "Filetype: IR signals file\n";
    r += "Version: 1\n";
    r += "#\n";
    r += "#\n";
    strDeviceContent = "";
    append_to_file_str("Unknown");
    r += strDeviceContent;
    return r;
#else
    while (!irrecv.decode(&results)) {
        max_loops -= 1;
        if (max_loops <= 0) {
            Serial.println("timeout");
            return "";
        }
        delay(1000);
    }

    irrecv.disableIRIn();

    if (!raw && results.decode_type == decode_type_t::UNKNOWN) {
        Serial.println("# decoding failed, try raw mode");
        return "";
    }

    if (results.overflow) displayWarning("buffer overflow, data may be truncated", true);

    String r = "Filetype: IR signals file\n";
    r += "Version: 1\n";
    r += "#\n";
    r += "#\n";

    strDeviceContent = "";
    append_to_file_str("Unknown");
    r += strDeviceContent;

    return r;
#endif
}

bool IrRead::write_file(String filename, FS *fs) {
    if (fs == nullptr) return false;

    if (!(*fs).exists("/BruceIR")) (*fs).mkdir("/BruceIR");

    while ((*fs).exists("/BruceIR/" + filename + ".ir")) {
        int ch = 1;
        int i = 1;

        displayWarning("File \"" + String(filename) + "\" already exists", true);
        display_banner();

        options = {
            {"Append number", [&]() { ch = 1; }},
            {"Overwrite ",    [&]() { ch = 2; }},
            {"Change name",   [&]() { ch = 3; }},
        };

        if (loopOptions(options) < 0) return false; // Esc cancels saving

        switch (ch) {
            case 1:
                filename += "_";
                while ((*fs).exists("/BruceIR/" + filename + String(i) + ".ir")) i++;
                filename += String(i);
                break;
            case 2: (*fs).remove("/BruceIR/" + filename + ".ir"); break;
            case 3:
                filename = keyboard(filename, 30, "File name:");
                if (filename == "\x1B") return false;
                display_banner();
                break;
        }
    }

    File file = (*fs).open("/BruceIR/" + filename + ".ir", FILE_WRITE);

    if (!file) { return false; }

    file.println("Filetype: Bruce IR File");
    file.println("Version: 1");
    file.println("#");
    file.println("# " + filename);
    file.print(strDeviceContent);

    file.close();
    delay(100);
    return true;
}
