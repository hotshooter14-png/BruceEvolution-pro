# IRcito v1.5.0 port notes (unverified build)

Reference: WhippedFlunky/IRcito v1.5.0, commit `28cfb474c6dba78a2c77770a20853d9d52267103`.
Target: `feature/ircito-ir-port`, based on `fix/sticks3-rmt-ir-receive` at `0739ed8101cd4d5233533ac8356dbb4a2f40da62`.

## Files changed

- **Added** `src/modules/ir/ircito/ir_pipeline.h`: reusable run normalization, glitch filtering, Sony SIRC12 and NEC decoding, and ambiguous-match rejection from IRcito.
- **Changed** `src/modules/ir/ir_read.cpp`: routes StickS3 RMT captures through the IRcito pipeline; unsupported/ambiguous frames retain Bruce's RAW fallback.
- **Added** `IR_PORT_NOTES.md`.
- **Removed** none.
- **Unchanged** `ir_read.h`, `ir_utils.*`, `custom_ir.*`, `IRMenu.*`, `platformio.ini`, board definitions, partition CSVs, and unrelated subsystems.

## Public API

Preserved Bruce entry points and signatures:
- `IrRead(bool headless_mode = false, bool raw_mode = false)`
- `IrRead::setup()`, `loop()`, `quickLoop()`, `loop_headless(int)`

No menu item or existing call site changed. New internal API in namespace `ir`: `Run`, `Merge`, `Protocol`, `DecodeResult`, `normalize()`, `deglitch()`, `decodeSony()`, `decodeNec()`, and `decode()`.

## NVS key layout

No IRcito storage layer is active in this commit. No NVS namespace or key is created, read, migrated, or erased. Bruce's existing filesystem save behavior remains. IRcito's proposed `ircito` namespace, 4×4 remote/button slots, A/B blobs, CRC/version headers, 4096-byte RAW budget, and macro keys are not yet integrated.

## Behavior differences

- RMT captures are normalized using their actual RMT level fields.
- Safe short glitches are merged in one forward pass.
- Sony SIRC12 and NEC are decoded; unsupported or ambiguous captures remain RAW.
- The original RMT capture array is not modified by normalization.
- Bruce's display, button flow, quick setup, save/emulate flow, and non-StickS3 IRremoteESP8266 path remain.
- The previous StickS3-specific NEC-only timing decoder is replaced by the IRcito pipeline.

## Arduino-ESP32 3.3.9/3.3.10 substitutions

The imported pipeline is hardware-independent C++ and uses a templated RMT-symbol adapter. It does not import standalone IRcito `main.cpp` or call Arduino-specific RMT APIs. Bruce's existing ESP-IDF RMT RX channel setup/callbacks remain the hardware adapter. No IRcito TX carrier API substitution has been implemented yet.

## Not ported in this commit

- Persistent IRcito storage, crash-safe A/B slot writes, remote/button names, 4×4 slots.
- RAW carrier selection (36/38/40 kHz) and RMT TX carrier application.
- Sony/NEC/RAW protocol-aware hold/repeat TX.
- Macros, macro storage, rename editor, USB backup/import.
- Standalone TV-B-Gone dataset/UI.
- Standalone IRcito UI and power/RMT lifecycle.

These were not grafted into Bruce's menu or storage without a full integration review.

## Known risks / untested paths

- Build not run; this commit is intentionally unverified.
- RMT polarity and symbol boundaries must be checked on the physical StickS3. The decoder expects active-low marks and high spaces.
- Sony SIRC12 and NEC timing tolerances need real-remote validation; unusual NEC-like frames may remain RAW.
- The 256-run stack buffer and 32-entry merge log have not been measured against task stack limits.
- Existing RAW serialization/replay was not changed or physically verified.
- Repeated captures, noisy ambient IR, long AC frames, and speaker/EXT_5V coexistence remain untested.

## Local build

Enable `m5stack-sticks3` by uncommenting its entry under `[platformio] default_envs` if using plain `pio run`. Explicit command:

```sh
pio run -e m5stack-sticks3
```

Do not change board configuration, partition layout, or framework versions for this port. `platformio.ini` was not modified.
