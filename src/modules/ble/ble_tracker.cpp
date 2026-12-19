#include "ble_tracker.h"

#include <algorithm>
#include <vector>
#include <string>
#include <utility>

#include "core/display.h"
#include "core/radio_mem.h"
#include "core/utils.h"
#include "modules/ble/ble_common.h"
#include <globals.h>

namespace {

enum class TrackerFilter : uint8_t {
    Everything,
    Apple,
    Samsung,
    Tile,
    MetaGlasses,
    DroneRID,
    BugSweep
};

struct TrackerRow {
    String name;
    String mac;
    int rssi = -100;
    TrackerFilter kind = TrackerFilter::Everything;
};

static const char *filterName(TrackerFilter f) {
    switch (f) {
        case TrackerFilter::Everything: return "Everything";
        case TrackerFilter::Apple: return "Apple";
        case TrackerFilter::Samsung: return "Samsung";
        case TrackerFilter::Tile: return "Tile";
        case TrackerFilter::MetaGlasses: return "Meta Glasses";
        case TrackerFilter::DroneRID: return "Drone RID";
        case TrackerFilter::BugSweep: return "Bug Sweep";
    }
    return "Everything";
}

static TrackerFilter classify(const NimBLEAdvertisedDevice *d) {
    if (!d) return TrackerFilter::Everything;

    if (d->haveManufacturerData()) {
        const std::string md = d->getManufacturerData();
        if (md.size() >= 3) {
            const uint16_t company = (uint8_t)md[0] | ((uint16_t)(uint8_t)md[1] << 8);
            const uint8_t subtype = (uint8_t)md[2];
            if (company == 0x004C) return TrackerFilter::Apple;
            if (company == 0x0075) return TrackerFilter::Samsung;
            (void)subtype;
        }
    }

    if (d->isAdvertisingService(NimBLEUUID((uint16_t)0xFEED)) ||
        d->isAdvertisingService(NimBLEUUID((uint16_t)0xFD84))) return TrackerFilter::Tile;

    // ASTM Remote ID service UUID used by BLE Remote ID broadcasts.
    if (d->isAdvertisingService(NimBLEUUID((uint16_t)0xFFFA))) return TrackerFilter::DroneRID;

    String name = d->haveName() ? String(d->getName().c_str()) : String("");
    name.toLowerCase();
    if (name.indexOf("ray-ban") >= 0 || name.indexOf("meta") >= 0) return TrackerFilter::MetaGlasses;

    return TrackerFilter::Everything; // unclassified advertisement
}

static bool matches(TrackerFilter selected, TrackerFilter found) {
    if (selected == TrackerFilter::Everything) return true;
    if (selected == TrackerFilter::BugSweep) return found == TrackerFilter::Everything;
    return selected == found;
}

static bool startTrackerStack(bool &ownedStack, BLEScan *&scan) {
    ownedStack = !BLEDevice::isInitialized();
    if (!radioHasMemForBle() || !radioSafeBleInit("")) {
        displayError(radioLowRamError("Low RAM: free WiFi/SD"));
        return false;
    }

    scan = BLEDevice::getScan();
    if (!scan) {
        if (ownedStack) radioSafeBleDeinit();
        displayError("BLE scanner unavailable");
        return false;
    }

    scan->setActiveScan(true);
    scan->setInterval(100);
    scan->setWindow(80);
    scan->setDuplicateFilter(false);
    scan->setMaxResults(100);
    return true;
}

static void stopTrackerStack(bool ownedStack, BLEScan *scan) {
    if (scan && BLEDevice::isInitialized()) {
        if (scan->isScanning()) scan->stop();
        scan->clearResults();
    }
    if (ownedStack && BLEDevice::isInitialized()) radioSafeBleDeinit();
}

static String trackerDisplayName(const NimBLEAdvertisedDevice *d, TrackerFilter kind) {
    String advertised = (d && d->haveName()) ? String(d->getName().c_str()) : String("");
    String lower = advertised;
    lower.toLowerCase();

    switch (kind) {
        case TrackerFilter::Apple:
            if (lower.indexOf("airtag") >= 0) return "Apple (AirTag)";
            if (lower.indexOf("find my") >= 0 || lower.indexOf("findmy") >= 0) return "Apple (Find My)";
            if (lower.indexOf("iphone") >= 0) return "Apple (iPhone)";
            if (lower.indexOf("ipad") >= 0) return "Apple (iPad)";
            return advertised.length() ? String("Apple (") + advertised + ")" : String("Apple device");
        case TrackerFilter::Samsung:
            if (lower.indexOf("smarttag") >= 0) return "Samsung (SmartTag)";
            if (lower.indexOf("galaxy") >= 0) return String("Samsung (") + advertised + ")";
            return advertised.length() ? String("Samsung (") + advertised + ")" : String("Samsung device");
        case TrackerFilter::Tile:
            return advertised.length() ? String("Tile (") + advertised + ")" : String("Tile");
        case TrackerFilter::MetaGlasses:
            return advertised.length() ? String("Meta Glasses (") + advertised + ")" : String("Meta Glasses");
        case TrackerFilter::DroneRID:
            return advertised.length() ? String("Drone RID (") + advertised + ")" : String("Drone RID");
        case TrackerFilter::BugSweep:
            return advertised.length() ? String("Unclassified (") + advertised + ")" : String("Unclassified BLE");
        case TrackerFilter::Everything:
        default:
            return advertised.length() ? advertised : String("Unclassified BLE");
    }
}
static bool scanWindow(BLEScan *scan, uint32_t seconds, TrackerFilter filter, std::vector<TrackerRow> &rows) {
    if (!scan || !BLEDevice::isInitialized()) return false;
    if (scan->isScanning()) scan->stop();
    scan->clearResults();
    if (!scan->start(seconds * 1000UL, false)) return false;

    const uint32_t started = millis();
    while (scan->isScanning()) {
        if (check(EscPress)) {
            scan->stop();
            return false;
        }
        if (millis() - started > (seconds * 1000UL + 700UL)) break;
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    if (scan->isScanning()) scan->stop();
    vTaskDelay(pdMS_TO_TICKS(80));

    BLEScanResults results = scan->getResults();
    for (int i = 0; i < results.getCount() && rows.size() < 80; ++i) {
        const NimBLEAdvertisedDevice *d = results.getDevice(i);
        if (!d) continue;
        TrackerFilter kind = classify(d);
        if (!matches(filter, kind)) continue;

        TrackerRow row;
        row.mac = String(d->getAddress().toString().c_str());
        row.name = trackerDisplayName(d, kind);
        row.rssi = d->getRSSI();
        row.kind = kind;
        bool duplicate = false;
        for (auto &existing : rows) {
            if (existing.mac == row.mac) {
                existing.rssi = row.rssi;
                if (existing.name == "BLE device" && row.name != "BLE device") existing.name = row.name;
                duplicate = true;
                break;
            }
        }
        if (!duplicate) rows.push_back(row);
    }
    std::sort(rows.begin(), rows.end(), [](const TrackerRow &a, const TrackerRow &b) {
        return a.rssi > b.rssi;
    });
    return true;
}

static void showTrackerList(const std::vector<TrackerRow> &rows, String &selectedMac, String &selectedName) {
    std::vector<Option> deviceOptions;
    deviceOptions.reserve(rows.size() + 1);
    for (const auto &row : rows) {
        String label = row.name + " " + row.mac.substring(12) + " " + String(row.rssi) + "dBm";
        deviceOptions.emplace_back(label, [&, mac = row.mac, name = row.name]() { selectedMac = mac; selectedName = name; });
    }
    deviceOptions.emplace_back("Back", []() {});
    int choice = loopOptions(deviceOptions, MENU_TYPE_SUBMENU, "Tracker targets");
    if (choice < 0 || choice >= (int)rows.size()) selectedMac = "";
}

static void drawHuntScreen(const String &name, const String &mac, int rssi, bool signal, uint32_t pulse) {
    drawMainBorderWithTitle("HUNT");
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
    tft.drawCentreString(name.substring(0, 26), tftWidth / 2, 23, 1);
    tft.drawCentreString(mac.substring(12), tftWidth / 2, 36, 1);

    const String status = signal ? "SIGNAL" : "NO SIGNAL";
    tft.drawCentreString(status, tftWidth / 2, 51, 2);
    tft.drawCentreString(signal ? String(rssi) + " dBm" : String("--- dBm"), tftWidth / 2, 73, 4);

    const int x = 14, y = 101, w = tftWidth - 28, h = 13;
    tft.drawRect(x, y, w, h, bruceConfig.priColor);
    int fill = signal ? constrain((rssi + 100) * w / 60, 0, w - 2) : 0;
    if (fill > 0) tft.fillRect(x + 1, y + 1, fill, h - 2, signal ? TFT_GREEN : bruceConfig.bgColor);

    if (signal) {
        const int pulseWidth = 8 + (int)(pulse % 18);
        tft.fillRect(x + 1, y + 17, min(w - 2, pulseWidth), 3, bruceConfig.priColor);
        tft.drawCentreString(rssi > -55 ? "VERY CLOSE" : rssi > -70 ? "CLOSER" : rssi > -85 ? "WEAK SIGNAL" : "MOVE CLOSER",
                             tftWidth / 2, 128, 1);
    } else {
        tft.drawCentreString("no signal - move", tftWidth / 2, 128, 1);
    }
    tft.drawCentreString("ESC: stop hunting", tftWidth / 2, tftHeight - 16, 1);
}

static void huntTarget(BLEScan *scan, const String &mac, const String &name) {
    int lastRssi = -100;
    uint32_t lastSeen = 0;
    uint32_t lastDraw = 0;
    while (!check(EscPress)) {
        std::vector<TrackerRow> rows;
        if (!scanWindow(scan, 1, TrackerFilter::Everything, rows)) break;
        for (const auto &row : rows) {
            if (row.mac.equalsIgnoreCase(mac)) {
                lastRssi = row.rssi;
                lastSeen = millis();
                break;
            }
        }
        bool signal = lastSeen != 0 && (millis() - lastSeen) < 3500;
        if (millis() - lastDraw > 250) {
            lastDraw = millis();
            drawHuntScreen(name, mac, lastRssi, signal, millis() / (signal ? (lastRssi > -55 ? 80 : lastRssi > -70 ? 160 : 300) : 1200));
        }
        vTaskDelay(pdMS_TO_TICKS(30));
    }
    if (scan && scan->isScanning()) scan->stop();
}

} // namespace

void bleTrackerMenu() {
    const std::vector<std::pair<const char *, TrackerFilter>> filters = {
        {"Everything", TrackerFilter::Everything},
        {"Apple", TrackerFilter::Apple},
        {"Samsung", TrackerFilter::Samsung},
        {"Tile", TrackerFilter::Tile},
        {"Meta Glasses", TrackerFilter::MetaGlasses},
        {"Drone RID", TrackerFilter::DroneRID},
        {"Bug Sweep", TrackerFilter::BugSweep},
    };

    std::vector<Option> filterOptions;
    TrackerFilter selectedFilter = TrackerFilter::Everything;
    for (const auto &entry : filters) {
        filterOptions.emplace_back(entry.first, [&, filter = entry.second]() { selectedFilter = filter; });
    }
    filterOptions.emplace_back("Back", []() {});
    int filterChoice = loopOptions(filterOptions, MENU_TYPE_SUBMENU, "Tracker filter");
    if (filterChoice < 0 || filterChoice >= (int)filters.size()) return;

    bool ownedStack = false;
    BLEScan *scan = nullptr;
    if (!startTrackerStack(ownedStack, scan)) return;

    std::vector<TrackerRow> rows;
    drawMainBorderWithTitle("Tracker scan");
    tft.drawCentreString(filterName(selectedFilter), tftWidth / 2, 38, 1);
    if (selectedFilter == TrackerFilter::BugSweep) {
        tft.drawCentreString("Unclassified only - not proof", tftWidth / 2, 49, 1);
    }
    tft.drawCentreString("Scanning nearby BLE...", tftWidth / 2, 58, 1);
    bool scanned = scanWindow(scan, 5, selectedFilter, rows);

    String selectedMac;
    String selectedName;
    if (scanned && !rows.empty()) {
        showTrackerList(rows, selectedMac, selectedName);
        if (selectedMac.length()) huntTarget(scan, selectedMac, selectedName);
    } else if (scanned) {
        displayInfo(selectedFilter == TrackerFilter::BugSweep
                        ? "No unclassified BLE advertisements found"
                        : "No matching BLE devices found", true);
    }

    stopTrackerStack(ownedStack, scan);
}
