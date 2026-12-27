# selfbus-rp235x-ci

Gemeinsame Prüfmittel der RP235x-CI für `software-arm-lib` und `software-arm-incubation`: LPC1115-Regressionsprüfung,
ihre Baseline und zusammengesetzte Actions für die Toolchain.

## Zweck

`scripts/lpc_check.py` baut die LPC1115-Images und vergleicht sie bytegenau mit der Baseline. Ändert ein Commit ein
LPC-Image ungewollt, wird die CI rot.

| Prüfung | Quelle | Regel |
|---|---|---|
| out-cs | `actuators/outputs/out-cs-bim112`, Preset `arm` mit Lib, Toolchain-Datei und Build-Ordner auf der Befehlszeile, Workflow `build-arm-all` | alle 12 BINs gleich der Liste, keins fehlt, keins zu viel; Lib, Toolchain-Datei und Build-Ordner im `CMakeCache.txt` geprüft |
| out8 | `actuators/outputs/out8-bcu1`, Preset `arm`, Workflow `build-arm-all` | alle 24 BINs gleich der Liste, keins fehlt, keins zu viel |
| ft12 | `misc/ft12`, Ninja Multi-Config, Release | Hash gleich, LPC-Vektorsumme 0 |
| bootloader, bootloaderupdater | `firmware_updater/<name>`, Preset `arm`, Build-Preset `release-arm` | Hash gleich |
| ram | ELF der 24 out8-Images, der 12 out-cs-Images und von ft12 | `.data`, `.bss`, `.noinit`, Heap-/Stack-Symbole gleich der RAM-Baseline |
| size | ELF von out-cs, dann out8 | nur Bericht (Markdown), kein Urteil; Grenze = Flash-Region der `.map` des Images |

## Aufruf

```sh
python3 -I -B scripts/lpc_check.py --apps <apps> --lib <software-arm-lib> --arm-toolchain <arm-gnu-toolchain> \
    [--summary "$GITHUB_STEP_SUMMARY"] [--size-report size.md] [--write-hashes hashes.txt]
```

Nur Standardbibliothek, Linux und Windows. `cmake` (3.28 oder neuer) und `ninja` kommen aus dem `PATH`. Ausgabe: je Prüfung
eine Zeile `PASS`/`FAIL`, Einzelheiten eingerückt, am Ende `LPC_CHECK_PASS` (Exit 0) oder `LPC_CHECK_FAILED` (Exit 1);
Exit 2 bei falschem Aufruf. `--help` zeigt alle Optionen. Tests ohne Toolchain:
`python3 -I -B -m unittest discover -s tests`.

In einem Workflow: Apps, Lib und dieses Repo auschecken, dann `.github/actions/setup-ninja` und
`.github/actions/setup-arm-gnu` (Cache, Download, SHA-256-Prüfung vor dem Entpacken), dann das Skript.

## Baseline

`baselines/aktuell.json` zeigt je Gruppe (out8, ft12, bootloader, bootloaderupdater, ram, out-cs) auf eine Datei in
`baselines/`, mit Datum, Grund und Vorgänger (`null` beim ersten Eintrag). Die Gruppe out-cs ist freiwillig: Fehlt ihr Eintrag,
wird out-cs nicht gebaut und die Ausgabe zeigt `out-cs: skipped (no baseline)`; mit Eintrag ist sie Pflicht. Im
`CMakeCache.txt` von out-cs müssen auch `SBLIB_PATH` und `SBLPC_DIR` zur übergebenen Lib gehören, weil ein früher gesetzter Wert
einen neuen `SB_PATH_TO_SBLIB_REPO` überdauert. Hash-Listen haben je Zeile nur `<sha256>  <Dateiname>`. `--baseline-<gruppe> <datei>`
übersteuert den Zeiger für einen Lauf, `--pointer` nimmt einen anderen Zeiger.

**Baseline-Wechsel:** nur wenn eine Änderung ein LPC-Image gewollt ändert. Die Maintainer dieses Repos legen die neue Datei
an (Hashes aus `--write-hashes` eines Laufs auf dem neuen Stand), tragen sie mit Datum, Grund und Vorgänger in
`aktuell.json` ein und committen beides zusammen. Die alte Datei wird entfernt; die Geschichte steht im Git-Log. Die CI der
Firmware-Repos nennt einen festen Commit dieses Repos und übernimmt den Wechsel erst, wenn dieser Commit nachgezogen wird.

## Grenzen

- Prüft nur LPC1115 (out-cs-bim112, out8-bcu1, ft12, Bootloader, Bootloader-Updater); RP2350 und Host-Tests laufen in anderen Jobs.
- Bytegleichheit gilt nur mit derselben Toolchain (Arm GNU Toolchain 14.2.rel1) und denselben Presets.
- Gebaut wird in den Build-Ordnern der Presets im Checkout (`cmake-build/arm`); ft12 unter `--work-dir`.
- Größenbericht: out6-cs (`6Ch`) und das out8 Energy Storage (`8Ch_wo_CS`) entstehen aus out-cs-bim112; ihre Release-Images
  mit Flashstart 0x3000 sind die engsten im Flash.
- Die Linkerskripte der IDE-Projekte prüft das Skript nicht.

---

# selfbus-rp235x-ci (English)

Shared check tools of the RP235x CI for `software-arm-lib` and `software-arm-incubation`: the LPC1115 regression check,
its baseline and composite actions for the toolchain.

## Purpose

`scripts/lpc_check.py` builds the LPC1115 images and compares them byte by byte with the baseline. A commit that changes
an LPC image by accident turns the CI red.

| Check | Source | Rule |
|---|---|---|
| out-cs | `actuators/outputs/out-cs-bim112`, preset `arm` with library, toolchain file and build folder on the command line, workflow `build-arm-all` | all 12 BINs equal to the list, none missing, none extra; library, toolchain file and build folder checked in `CMakeCache.txt` |
| out8 | `actuators/outputs/out8-bcu1`, preset `arm`, workflow `build-arm-all` | all 24 BINs equal to the list, none missing, none extra |
| ft12 | `misc/ft12`, Ninja Multi-Config, Release | hash equal, LPC vector checksum 0 |
| bootloader, bootloaderupdater | `firmware_updater/<name>`, preset `arm`, build preset `release-arm` | hash equal |
| ram | ELF of the 24 out8 images, the 12 out-cs images and of ft12 | `.data`, `.bss`, `.noinit`, heap/stack symbols equal to the RAM baseline |
| size | ELF of out-cs, then out8 | report only (Markdown), no verdict; limit = flash region of the image's `.map` |

## Usage

```sh
python3 -I -B scripts/lpc_check.py --apps <apps> --lib <software-arm-lib> --arm-toolchain <arm-gnu-toolchain> \
    [--summary "$GITHUB_STEP_SUMMARY"] [--size-report size.md] [--write-hashes hashes.txt]
```

Standard library only, Linux and Windows. `cmake` (3.28 or newer) and `ninja` come from the `PATH`. Output: one line
`PASS`/`FAIL` per check, details indented, last line `LPC_CHECK_PASS` (exit 0) or `LPC_CHECK_FAILED` (exit 1); exit 2 on
a wrong call. `--help` lists all options. Tests without a toolchain: `python3 -I -B -m unittest discover -s tests`.

In a workflow: check out apps, lib and this repository, then `.github/actions/setup-ninja` and
`.github/actions/setup-arm-gnu` (cache, download, SHA-256 check before unpacking), then the script.

## Baseline

`baselines/aktuell.json` points per group (out8, ft12, bootloader, bootloaderupdater, ram, out-cs) to one file in
`baselines/`, with date, reason and predecessor (`null` for a first entry). The group out-cs is optional: without its entry
out-cs is not built and the output shows `out-cs: skipped (no baseline)`; with an entry it is mandatory. In the
`CMakeCache.txt` of out-cs, `SBLIB_PATH` and `SBLPC_DIR` must also belong to the given library, because a value set earlier
outlives a new `SB_PATH_TO_SBLIB_REPO`. Hash lists hold only `<sha256>  <file name>` per line. `--baseline-<group> <file>`
overrides the pointer for one run, `--pointer` takes another pointer.

**Changing the baseline:** only when a change alters an LPC image on purpose. The maintainers of this repository add the
new file (hashes from `--write-hashes` of a run on the new state), enter it with date, reason and predecessor in
`aktuell.json` and commit both together. The old file is removed; the history is in the Git log. The CI of the firmware
repositories names a fixed commit of this repository and takes the change only when that commit is moved forward.

## Limits

- Checks LPC1115 only (out-cs-bim112, out8-bcu1, ft12, bootloader, bootloader updater); RP2350 and host tests run in other jobs.
- Byte equality holds only with the same toolchain (Arm GNU Toolchain 14.2.rel1) and the same presets.
- Builds in the build folders of the presets inside the checkout (`cmake-build/arm`); ft12 below `--work-dir`.
- Size report: out6-cs (`6Ch`) and the out8 energy storage (`8Ch_wo_CS`) are built from out-cs-bim112; their Release images
  at Flashstart 0x3000 are the tightest in flash.
- The linker scripts of the IDE projects are not checked.
