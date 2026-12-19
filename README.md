# msi-monitor-fw: MSI monitor firmware tool for Linux

MSI supports firmware updates for its gaming monitors only through **MSI Gaming Intelligence**, a Windows application. `msi_monitor_fw.py` does the same job on Linux, as a single Python script with no dependencies. It talks to the monitor over USB HID (`hidraw`).

It can:
- identify your monitor and show which firmware targets the vendor app supports for it;
- check firmware files before use (correct model, correct chip family, the vendor app's own rules);
- back up and **flash the scaler firmware** on monitors with a Realtek scaler;
- back up and **flash the AI Care sensor**;
- run read-only **probes** on monitors with Novatek and MediaTek scalers;
- read the monitor's OSD settings.

> [!CAUTION]
> **This tool can brick your monitor.** Firmware flashing is inherently risky. A failed or wrong update can leave the monitor without a picture, stuck in a boot loop, or permanently unusable, and it may void your warranty. This is an unofficial tool built by reverse-engineering MSI's Windows app; it has been tested on **one** monitor model only. **You use it entirely at your own risk.** Read the [Disclaimer](#disclaimer) and [Safety](#safety) before writing anything to your device.

---

## Contents

- [Disclaimer](#disclaimer)
- [What is supported](#what-is-supported)
- [Supported models](#supported-models)
- [Requirements and setup](#requirements-and-setup)
- [Usage](#usage)
- [Safety](#safety)
- [Troubleshooting](#troubleshooting)
- [Help wanted: probe logs](#help-wanted-probe-logs)
- [How it works](#how-it-works)
- [Files](#files)
- [License and legal](#license-and-legal)

---

## Disclaimer

**Using this tool may brick your device.** By using it you accept the following.

- **No affiliation:** this is an independent, unofficial project. It is not made, endorsed or supported by MSI (Micro-Star International), or by any chip vendor.
- **Reverse-engineered:** every protocol was reconstructed by reverse-engineering MSI Gaming Intelligence. Nothing is based on vendor documentation. The reconstruction may be wrong or incomplete, and it may not match your monitor's hardware revision or firmware.
- **Minimal hardware testing:** only one model, the MSI MPG 341CQR QD-OLED X36, has been flashed with this tool. Every other model is untested, even where the tool offers a function for it.
- **Bricking is possible:**
  - writing firmware can fail through a bug, a wrong file, a USB disconnect, a power cut or an unexpected hardware difference;
  - the result can be a monitor that shows no picture, boot-loops, or cannot be recovered without special equipment or a repair by the manufacturer;
  - even the read-only probes put the monitor's display processor into a special programming mode.
- **Warranty:** modifying your monitor's firmware with unofficial tools may void your warranty.
- **Your responsibility:** this software is provided "as is", without warranty of any kind. The authors and contributors are not liable for any damage to hardware, data loss or other harm resulting from its use (see the MIT License). If you cannot afford to lose the monitor, use MSI's official Windows app or contact MSI support instead.

---

## What is supported

The vendor app can update up to four parts of a monitor. Which parts depends on the model.

| Part | What it is | Support in this tool |
|---|---|---|
| **Scaler** | The main display processor; its firmware is the "monitor firmware" | **Realtek:** probe + backup + flash<br>**Novatek, MediaTek:** probe only (see below) |
| **AI Care sensor** | Presence / ambient-light sensor (Egis EV6xx) on some QD-OLED models | probe + backup + flash |
| **MCU** | The Nuvoton USB controller inside the monitor | version display + firmware file check (no flashing) |
| **Joystick / Navi key** | Fintek chips on 2 models | not supported |

### Support levels

- **Flash:** full update with pre-flight checks, a full flash backup, verification, and a confirmation prompt.
- **Probe:**
  - Identifies the chip and checks that the protocol works on your monitor. **Nothing is erased or written.**
  - Saves the data the vendor app would restore after an update. On Novatek monitors that is EDIDs, colour calibration and the serial number. On MediaTek monitors it is an optional full flash dump.
  - The monitor's picture goes dark for a moment while the scaler restarts.
- **Novatek and MediaTek have no write path yet.** Their update protocols were decoded from the vendor software, but nobody has run them on a real monitor yet. Writing stays disabled until probe logs from real monitors confirm the protocol (see [Help wanted](#help-wanted-probe-logs)).

### What has actually been tested on hardware

| Model | Tested |
|---|---|
| MPG 341CQR QD-OLED X36 | Scaler probe, backup and flash (FW 015 → 021), AI Care sensor probe and backup, `info`, `settings-dump` |
| Every other model | **Untested.** The code follows the vendor app's tables and protocols, but has not run on that hardware. |

Realtek flashing is also restricted to one scaler chip type: type 0x47, the RTD2739 family used in the X36 and X50. On any other Realtek chip the tool identifies the chip, reports it, and stops.

---

## Supported models

These are all the models for which MSI Gaming Intelligence offers a firmware update. The tool reads the model from the monitor; you never pick it by hand.

Columns:
- **Code** is MSI's internal model number (`ModelType`). The monitor reports it over USB.
- **✔ tested** marks hardware-tested functions. Everything else follows the vendor app but is untested.

| Model | Code | Scaler chip | Scaler support | AI Care sensor | MCU |
|---|---|---|---|---|---|
| MPG273CQR | 43 | Novatek NT684xx | probe | – | – |
| MPG273CQRX-QD | 44 | Novatek NT685xx | probe | – | – |
| MPG323CQR | 45 | Novatek NT684xx | probe | – | – |
| MAG274QRF | 52 | Novatek NT684xx | probe | – | – |
| MAG274QRF-QD | 53 | Novatek NT684xx | probe | – | – |
| MAG324CP | 56 | Novatek NT684xx | probe | – | – |
| MAG301RF | 62 | Novatek NT684xx | probe | – | – |
| MPG341QR | 65 | Novatek NT685xx | probe | – | – |
| MAG273R2 | 66 | Novatek NT684xx | probe | – | – |
| MAG274R2 | 68 | Novatek NT684xx | probe | – | – |
| MAG2742 | 69 | Novatek NT684xx | probe | – | – |
| MPG321QRF-QD | 70 | Novatek NT685xx | probe | – | – |
| MPG321UR-QD | 71 | Novatek NT685xx | probe | – | file check |
| MAG2732 | 72 | Novatek NT684xx | probe | – | – |
| MAG321QR | 75 | Novatek NT684xx | probe | – | – |
| MAG274QRX | 76 | Novatek NT685xx | probe | – | – |
| MAG274CP | 79 | Novatek NT684xx | probe | – | – |
| MAG281URF | 80 | Novatek NT685xx | probe | – | – |
| MAG281URV | 81 | Novatek NT684xx | probe | – | – |
| MPG273CQR-QD | 82 | Novatek NT684xx | probe | – | – |
| MPG321UR-QD Xbox Edition | 83 | Novatek NT685xx | probe | – | file check |
| MAG321QR-QD | 94 | Novatek NT685xx | probe | – | – |
| MAG 275CQRXF | 95 | Novatek NT685xx | probe | – | – |
| MEG 342C QD-OLED | 96 | Novatek NT685xx | probe | – | file check |
| MAG 325CQRXF | 97 | Novatek NT685xx | probe | – | – |
| MAG 325CQRF-QD | 98 | Novatek NT685xx | probe | – | – |
| MAG 275CQRF-QD | 99 | Novatek NT685xx | probe | – | – |
| MAG 323UPF | 100 | Novatek NT685xx | probe | – | – |
| MAG 274UPF | 101 | Novatek NT685xx | probe | – | – |
| MAG 322UPF | 104 | Novatek NT685xx | probe | – | – |
| MAG 341CQP QD-OLED | 105 | Novatek NT685xx | probe | – | file check |
| MPG 491CQP QD-OLED | 107 | Novatek NT685xx | probe | – | file check |
| MPG 274URF QD | 109 | Novatek NT685xx | probe | – | file check |
| MPG 271QRX QD-OLED | 110 | Novatek NT685xx or Realtek (by FW) | probe (FW 0xx/2xx), probe + flash (FW 1xx) | – | file check |
| MPG 321URX QD-OLED | 111 | Novatek NT685xx | probe | – | file check |
| MPG 275CQRXF | 114 | Novatek NT685xx | probe | – | file check |
| MPG 325CQRXF | 115 | Novatek NT685xx | probe | – | file check |
| MPG 341CQPX QD-OLED | 117 | Novatek NT685xx | probe | – | file check |
| MAG 275CQRF QD E2 | 119 | Novatek NT685xx | probe | – | file check |
| MPG 345CQR QD | 120 | Novatek NT685xx | probe | – | file check |
| MAG 325CQRF QD E2 | 123 | Novatek NT685xx | probe | – | file check |
| MPG 491CQPX QD-OLED | 124 | Novatek NT685xx | probe | – | file check |
| MPG 321CURX QD-OLED | 125 | Novatek NT685xx | probe | – | file check |
| MPG 322URX QD-OLED | 126 | Realtek | probe + flash | – | file check |
| MPG 272URX QD-OLED | 127 | Realtek | probe + flash ² | – | file check |
| MPG 321URXW QD-OLED | 128 | Novatek NT685xx | probe | – | file check |
| MAG 322URDF E16 | 129 | Realtek | probe + flash | – | – |
| MAG 272URDF E16 | 130 | Realtek | probe + flash | – | – |
| MPG 346CQRF X24 | 131 | Novatek NT685xx | probe ¹ | – | – |
| MPG 242R X60N | 134 | Realtek | probe + flash | – | – |
| MPG271QR-QD-OLED-X50 | 135 | Realtek | probe + flash | flash | file check |
| MPG341CQR-QD-OLED-X36 | 137 | Realtek | probe + flash ✔ tested | flash (probe ✔ tested) | file check |
| MPG322UR-QD-OLED-X24 | 142 | Realtek | probe + flash | flash | file check |
| MAG271KPD7 | 144 | Realtek | probe + flash | – | file check |
| MEG-X | 145 | Novatek NT685xx | probe | flash | file check |
| MAG322URD16 | 147 | MediaTek | probe + flash dump | – | file check |
| MPG-OLED-322URDY24 | 149 | Realtek | probe + flash | flash | file check |
| MAG401QR20 | 153 | MediaTek | probe + flash dump | – | file check |

¹ The vendor app lists the MPG 346CQRF X24, but its update can never be started from the app.
² The vendor app refuses scaler updates on the MPG 272URX QD-OLED with firmware 100–110. This tool enforces the same rule.

**AI Care sensor flashing** requires the EV620 sensor chip, which is the one in the X36. Before writing anything, the tool reads the chip ID and refuses any other chip.

Models that the vendor app knows but cannot update are listed by `./msi_monitor_fw.py models --all`.

---

## Requirements and setup

- Linux with `hidraw` (any normal desktop kernel).
- Python 3.9 or newer (developed with 3.14). Only the standard library is used.
- The monitor connected to the PC with its **USB upstream cable** (USB-B or USB-C). Video alone is not enough: the tool talks to the monitor over USB.
- The monitor switched on and **awake**. In standby the USB controller answers, but the scaler does not.
- Recommended: `systemd-inhibit`. The tool uses it automatically to keep the PC from sleeping during a flash.

### USB permissions

Your user needs read/write access to the monitor's `hidraw` node, and to the sensor's node if your model has one. Install this udev rule as `/etc/udev/rules.d/70-msi-monitor.rules`:

```
# MSI monitor USB controller (all supported models)
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1462", ATTRS{idProduct}=="3fa4", TAG+="uaccess"
# AI Care sensor (Egis), several vendor IDs are in use
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="2ce3", TAG+="uaccess"
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="36ef", TAG+="uaccess"
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="ef36", TAG+="uaccess"
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="e32c", TAG+="uaccess"
```

Then reload and re-plug the monitor's USB cable:

```
sudo udevadm control --reload-rules && sudo udevadm trigger --subsystem-match=hidraw
```

Running the tool with `sudo` also works. Backups are then handed back to your user.

### Close other programs that use the monitor

**Quit OpenRGB**, and any other software that controls monitor RGB or settings, before running the tool. Their USB traffic would interleave with the tool's. The tool checks for other processes that have the device open and refuses to start if it finds one.

### AI Care sensor: make it visible on USB

The sensor appears on USB only when these OSD settings are on: **AI Care Sensor = On** and **Active Mode = System Mode**. In *Monitor Mode* the monitor uses the sensor internally and the PC cannot see it. The vendor app requires the same settings. Check with `lsusb` (on the X36 the sensor shows up as `36ef:5450 EgisVision Inc. HPD Sensor`).

### Firmware files

The tool does not include and does not download firmware. Get the files for your model from MSI's support/download page; they are often bundled with or offered through MSI Gaming Intelligence. Keep the original file names:
- AI Care sensor files must start with the model prefix, e.g. `MPG_341CQR_QD-OLED_X36_V…`.
- Some scaler files have file-name rules too.

The tool checks all of this.

---

## Usage

```
./msi_monitor_fw.py [--hidraw /dev/hidrawN] [--log FILE] [--trace] <command> [options]
```

Global options:
- `--log FILE` appends everything to a log file. Recommended for every write and every probe.
- `--trace` prints every USB packet to stderr.
- `--hidraw` selects the monitor when more than one is connected.

### Recommended order

```
./msi_monitor_fw.py models                      # 1. what the tool supports, per model
./msi_monitor_fw.py check-files FIRMWARE.bin    # 2. offline: is this file right and for which model?
./msi_monitor_fw.py info                        # 3. identify the monitor (passive)
./msi_monitor_fw.py scaler-probe --file FIRMWARE.bin --dump backups/scaler_flash.bin
./msi_monitor_fw.py scaler-flash FIRMWARE.bin --backup backups/scaler_flash.bin --dry-run
./msi_monitor_fw.py scaler-flash FIRMWARE.bin --backup backups/scaler_flash.bin
```

### Commands

#### `models [--all]`

Lists every model with an update in the vendor app: model code, scaler family, what this tool can do, and whether the model has an MCU, sensor or joystick update. `--all` adds the models that have no update at all.

#### `check-files FILE… [--model NAME]`

Offline check; no monitor needed. For each file, the tool:
1. works out what the file is: Realtek scaler, Novatek scaler, MediaTek scaler, MCU or AI Care sensor;
2. finds the model it was built for, from the model index embedded in the file;
3. runs the vendor app's checks: model index, chip family, panel name (where required), sensor file-name prefix, sensor checksums.

`--model` additionally requires the file to match a model. It accepts a name fragment (`x36`, `"MPG 271QRX"`) or the model code.

```
./msi_monitor_fw.py check-files MSI_MPG_341CQR_QD-OLED_X36_V021_0090.bin MPG_341CQR_QD-OLED_X36_V1.6.2.bin
```

#### `info [--sensor]`

Passive identification. It lists the USB devices, the MCU version, the model, the running scaler firmware, the panel and HW version, and what the tool supports for this monitor. Nothing is changed. `--sensor` also reads the AI Care sensor's version registers.

#### `scaler-probe [--file F] [--dump F] …`

Checks everything needed for a scaler update **without writing anything**. The steps depend on the scaler family.

**Realtek:**
1. Handshake with the running firmware and read the dual-image layout.
2. Enter ISP mode and identify the scaler chip and SPI flash.
3. Run a read self-test against the chip's hardware CRC, then read the running image's info block.
4. Restart the scaler.

`--dump F` saves the whole SPI flash (about 17 min for 8 MiB).

**Novatek:**
1. Save, with read-only commands, what the vendor app backs up: per-port EDIDs on the older "400 series" models, colour calibration and serial number on the NT685xx models. `--backup-prefix P` chooses the file names; `--no-isp` stops after this step.
2. After a confirmation (`--yes` skips it): enter ISP, read the chip ID, leave ISP.
3. Wait about 30 s for the scaler to restart.

**MediaTek:**
1. After a confirmation: enter ISP and read the SPI flash ID.
2. Read the model index, firmware version and panel name stored in the flash, and compare them with the monitor.
3. Optionally dump the whole flash with `--dump F`. 32 random pages are read a second time as a spot check.
4. Leave ISP and wait for the scaler to restart.

`--file F` also checks the firmware file against the connected monitor: model, panel, and the firmware-generation rules.

#### `scaler-flash FILE --backup F [--dry-run] [--yes]` (Realtek only)

1. Runs every `scaler-probe` check. Any failure stops the update before anything is written.
2. If the backup file `F` exists, verifies it against the flash; otherwise creates it.
3. Shows a summary and asks you to type `FLASH`. `--yes` skips this prompt; `--dry-run` stops before it.
4. Writes the new image into the **inactive** firmware slot and verifies every 64 KiB block against the chip's hardware CRC.
5. Only then switches the boot flag to the new image. Until that last step, the old image stays the one that boots.

Ctrl-C is ignored while writing, and the PC is kept awake.

On Novatek and MediaTek monitors the command refuses to run and explains why.

#### `scaler-reset [--family realtek|novatek-uart|novatek-i2c|mtk]`

Leaves a stuck ISP session by making the scaler restart. Use it if a probe was interrupted and the screen stays dark. A stuck scaler cannot report its model, so the tool may ask for `--family`; the right value for your model is shown by `models`.

#### `sensor-probe [--file F] [--dump F] [--wait SEC]`

AI Care sensor checks without writing: chip ID, firmware and weight versions, the stored serial number, and the flash header. `--dump F` saves the 256 KiB flash (read twice and compared). `--wait SEC` waits for the sensor to appear on USB; you can toggle the sensor in the OSD meanwhile.

#### `sensor-flash FILE --backup F [--dry-run] [--yes] [--wait SEC]`

Flashes the AI Care sensor:
1. Runs the probe checks, then verifies or creates the backup.
2. Asks for confirmation.
3. Writes the code and weight regions and reads them back.
4. Resets the sensor and checks the versions and the weight CRC.
5. Restores the serial number.

#### `settings-dump [--out PREFIX] [--raw] [--from PREFIX]`

Reads all OSD settings (read-only) and saves them as `PREFIX_get.bin` and `PREFIX_beh.bin`. On the X36 the values are decoded into named settings. On other models the buffers are only saved and hex-dumped, because their setting map is not known. `--from` decodes a saved dump offline.

---

## Safety

- **Always back up and dry-run first:**
  1. `scaler-probe --dump`, or `scaler-flash --backup`, which creates the backup automatically;
  2. then `--dry-run`;
  3. then the real flash.
  
  Keep the backup files. On Realtek models the flash also contains your OSD settings and calibration.
- **Do not power off the monitor or unplug USB while it is flashing.** On Realtek models the previously running image stays bootable until the very last step. If a flash fails part-way, re-run it.
- **After a Realtek scaler update, cold power-cycle the monitor.** On the X36 the new firmware boot-looped after the tool's soft reset: black screen, orange LED, the USB hub resetting every few seconds. Switching the monitor off, unplugging mains power for about 30 seconds and switching it on again fixed it. Expect this.
- **Probes on untested models are experimental.** Nothing is written, but the scaler is put into ISP mode. If the screen stays dark afterwards, run `scaler-reset`; if that does not help, power-cycle the monitor.
- **Use the right file.** The tool refuses files for other models, but it cannot judge whether a particular firmware version is a good idea for your unit. Only use firmware MSI published for your exact model.
- Use the monitor over DisplayPort or HDMI as usual; only the USB connection is used for flashing.

---

## Troubleshooting

| Message / symptom | Cause and fix |
|---|---|
| `MSI monitor HID interface 1462:3FA4 MI_00 not found` | Connect the monitor's USB upstream cable to this PC and check `lsusb`. |
| `no permission to open /dev/hidrawN` | Install the udev rule (see [USB permissions](#usb-permissions)) or use `sudo`. |
| `… is also open by: openrgb …` | Quit that program; the tool needs exclusive access. |
| `no answer to the model query: is the monitor in standby?` | Wake the monitor (show a picture on it) and retry. |
| `model index 0x.. is not in msi_monitor_models.json` | The vendor app does not know this monitor either. Keep `msi_monitor_models.json` next to the script. |
| `AI Care sensor not found on USB` | Set *AI Care Sensor = On* and *Active Mode = System Mode* in the OSD, or use `--wait 60` and toggle it. |
| Sensor drops off USB repeatedly | The kernel's `hid_sensor_hub` driver may be powering it down; blacklist that module while flashing. |
| Screen dark after a probe or an interrupted run | `./msi_monitor_fw.py scaler-reset`, then cold power-cycle the monitor. |
| Black screen, orange LED, USB reconnecting every few seconds after a Realtek flash | Cold power-cycle: off, unplug mains for 30 s, on. |
| `scaler type 0x.. … only type 0x47 is implemented` | Your Realtek chip is not supported for writing yet. Please report the ID. |

---

## Help wanted: probe logs

Write support for Novatek and MediaTek monitors, and for other Realtek chips, depends on logs from real hardware. If you own one of these monitors, run:

```
./msi_monitor_fw.py --log probe.log info
./msi_monitor_fw.py --log probe.log scaler-probe
```

Then share `probe.log` in an issue. The probe does not write to the monitor. Remove the serial number from the log if you prefer. A USB capture of the Windows app doing a real update helps even more: Wireshark with USBPcap, filtered to the monitor's USB controller `1462:3fa4`.

---

## How it works

Every supported model has the same USB controller inside: a Nuvoton MCU at **`1462:3FA4`, interface 0**. The vendor app reaches everything else through it, and so does this tool.

| HID report | Used for |
|---|---|
| `0x01` | MCU commands: model, firmware version, panel name, settings (short ASCII commands such as `5800140\r`) |
| `0x02` / `0x04` | Novatek scaler ISP frames, sent by the MCU over UART / I2C |
| `0x05` | Generic I2C bridge, used for the Realtek and MediaTek scaler ISP |
| feature `0x11` | 256-byte OSD settings buffer ("LongCMD") |

The AI Care sensor is a separate USB HID device behind the same USB hub. It uses its own vendor protocol (feature report `0x0E`).

The model list (`msi_monitor_models.json`) and all protocols come from static analysis of MSI Gaming Intelligence. No vendor code is included or executed.

Each update family follows the sequence of the Windows app:
- **Realtek:** dual-image flash, written to the inactive slot first.
- **Novatek:** ISP over the MCU's UART or I2C link.
- **MediaTek:** MStar ISP over the I2C bridge.
- **AI Care sensor:** Egis HID protocol.

---

## Files

| File | Purpose |
|---|---|
| `msi_monitor_fw.py` | The firmware tool (single script, Python standard library only) |
| `msi_monitor_models.json` | Model registry; must stay in the same directory as the script |
| `README.md` | This file |

Install by cloning the repository and running the script from it:

```
git clone <repository URL> msi-firmware-updater
cd msi-firmware-updater
./msi_monitor_fw.py models
```

Backups and dumps are written to `backups/` by default. They contain data specific to your monitor, such as its serial number and calibration, so do not commit or share them.

---

## License and legal

- The code is released under the **MIT License** (see the SPDX headers).
- MSI, Mystic Light and MSI Gaming Intelligence are trademarks of Micro-Star International. Realtek, Novatek, MediaTek, Nuvoton and Egis are trademarks of their respective owners. This project is independent and is not affiliated with, endorsed by, or supported by any of them.
- No MSI software or firmware is distributed with this project.
- **No warranty.** You are responsible for what you flash to your hardware; see the [Disclaimer](#disclaimer).
