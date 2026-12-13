# Post-install qualification

Use the normal installed system and desktop account. Keep the same release, displays, peripherals, power source, brightness and application versions across paired observations. Record the actual kernel, modules, Mesa drivers, firmware and distribution packages. Keep a recovery path and the known working boot intact. Run from a trusted checkout or installed package.

## Boot and resume

Run the first command as soon as the desktop is ready on the first boot. This example expects two distinct DCP pipes on a dock and a third display on NVIDIA. Adjust the requirements for the physical setup. Keep them identical across the pair.

```bash
set -eu
umask 077
outputs=(--require-output dcp:DP:3840x2160@120
         --require-output dcp:DP:3840x2160@120
         --require-output nvidia:HDMI:3840x2160@240 --require-clpc)
capture() {
    local file=$1 rc=0
    shift
    sudo -n bin/aurora-diag gate "$@" --json --log /dev/null > "$file.json" || rc=$?
    printf '%s\n' "$rc" > "$file.rc"
    return "$rc"
}
capture first shipping "${outputs[@]}" || cat first.rc
capture before platform "${outputs[@]}"
```

Exit 0 means the requested checks passed. Exit 1 requires reviewing missing measurements, skips or warnings. Exit 2 means a failure. Never accept truncated JSON, a missing result or inconsistent exit codes. The combined command runs a short headless compute workload and video pipelines. Run it outside other benchmarks. The separate platform command only observes the system.

Each sleep row needs its own fresh `before.json`. Have the machine's controller verify the watchdog, a tested remote reset route, a wake source and rollback before invoking its guarded sleep routine. Leave displays and peripherals attached. After wake, wait for the session and links to settle, then run the following in the same shell.

```bash
capture after shipping "${outputs[@]}" --after-sleep before.json --sleep-mode deep
```

Run separate rows for `s2idle` and `deep`, on AC and battery where available, docked and undocked, after a game and after a browser video. Only expect outputs attached in the chosen scenario. Verify actual kernel suspend mode, one successful suspend, unchanged failures, elapsed suspended time, same boot and recovered devices. Check the full interval's kernel log for faults, recoveries, link timeouts and wake errors. Per-gate log deltas only cover the gate's own window.

For software reconnect, capture a new platform baseline, choose a disposable USB peripheral by port in `details.usb`, and have the controller reconnect only that device. Never cycle storage, an upstream hub, a recovery cable or the active control path. Run `capture replug shipping "${outputs[@]}" --after-usb before.json 2-1.4` with the actual port. A changed USB address with the same product at the same port proves re-enumeration. Exercise the device as well.

## Desktop and power

Use the stock desktop's normal application download and launch workflow with an approved public test app. Verify its published digest and launch it without overrides. Save the download and launch outcomes. Use a pre-authorized Steam account and installed game, with no credentials or account identifiers in the report. Run these checks as the desktop user, substituting the actual PIDs of the running browser, Steam client and game.

```bash
bin/aurora-diag gate session browser --pid "$browser_pid" --json --log /dev/null > browser.json
bin/aurora-diag gate session steam --pid "$steam_pid" --json --log /dev/null > steam.json
bin/aurora-diag gate session proton --pid "$game_pid" --json --log /dev/null > game.json
```

The session check observes a process for one second. It reports CPU ticks, selected library mappings and SME/SVE feature flags. A game using another backend may require separate evidence. Pair the result with actual presented frames, correct image and input, stable frame times, no GPU faults and a clean exit. Retest SME-without-SVE machines using the shipped runtime. Record any illegal instruction, translation fallback or manual workaround as a compatibility finding.

Measure power separately, first on a settled idle desktop, then with a reproducible browser workload running. Add `--max-watts` for a measured board-specific budget. The label describes the workload set up by the caller. The short power sample in `shipping` follows GPU and video work and has no idle attribution.

```bash
capture idle power --scenario idle --seconds 60
capture browsing power --scenario browser --seconds 60
```

## Release decision

- Record first visible output separately from the first DCP driver bind. Check each physical panel, HDMI and dock sink for a stable image and the intended mode. Verify the dock route and link bandwidth independently of KMS.
- Confirm keyboard and trackpad response in U-Boot and again on Linux without a reset workaround. Linux event nodes establish enumeration only. Confirm Wi-Fi transfer and a connected Bluetooth device in use.
- Check thermal response, power limits and sustained performance under the target workload. The bounded GPU probe verifies compute output, activity and performance-state movement. It cannot establish peak sustained performance.
- Retain redacted JSON and actual exit codes for each arm, the release identity and any exceptions. Review files before publishing. Request the final visual and interaction check only after automated coverage and unresolved gaps are explicit.
