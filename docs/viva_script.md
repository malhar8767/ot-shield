# OT-Shield - 5-minute demo script and likely viva questions

## Before the viva (10 min)

```bash
# In WSL as root (or a VM with sudo), from the repo root
sudo bash scripts/demo.sh            # MODE=ALERT_ONLY first - see step 2
```
Open http://localhost:8501 in the Windows browser. Keep `reports/results.md`, `reports/e2e.md`,
`reports/cls_attention.png` and `reports/training/live_hybrid.png` open in tabs.
Have the backup screen recording ready in case the live demo fails.

## Demo flow (5 min)

1. **0:00-0:45 Normal plant.** Dashboard: tank cycling between 30 % and 70 %, pump toggling in AUTO,
   no alerts. "The HMI polls every 500 ms and occasionally writes new setpoints - legitimate writes."

2. **0:45-1:45 Attack with defence OFF.** Start with `MODE=ALERT_ONLY bash scripts/demo.sh`.
   In the Mininet pane: `attacker bash scripts/attack.sh write 25 &`.
   The sensor still raises `unauthorized_write` alerts within ~1 s, but nothing acts:
   manual mode ON, pump forced ON, level climbs past the red 100 % line -> OVERFLOW.
   "Detection alone is not protection."

3. **1:45-2:15 Reset, defence ON.** `sudo bash scripts/demo.sh` (OTSHIELD is the default mode).

4. **2:15-3:30 Attack with defence ON.** `attacker bash scripts/attack.sh write 30 &`.
   - Alert in ~0.5 s, TIER2 within ~1 s: OpenFlow steers the attacker to the scrubber.
   - "Blocked Writes" counter rises: every FC5/FC6 now gets exception 0x01, reads still work.
   - HMI restores the last-known-good setpoints; tank returns to normal, **no overflow**.
   - Show the flows: `mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1` (priority=150, cookie = attacker IP).
   - Then the flood: `attacker bash scripts/attack.sh flood 20 &` -> TIER3 isolation in ~0.3 s,
     HMI keeps polling. Click **Release 10.0.0.66** to show the operator stays in control.

5. **3:30-5:00 Results.** `reports/e2e.md`: ALERT_ONLY 3/3 overflows vs OTSHIELD 0/3, 0 false
   mitigations in 10 min of benign traffic. `reports/results.md`: 4-model table.
   `cls_attention.png`: [CLS] attention on a write window.

Reset the tank at any time: `mininet> sh touch /tmp/otshield/reset_plc.flag`.

## Likely questions (2-line answers)

1. **Why CNN + Transformer?** The CNN reads raw bytes inside each Modbus packet (function code,
   addresses, values) without hand-written parsers; the Transformer reads the order and timing of 32
   packets (bursts, sweeps, write sequences). The ablation table shows what each part contributes.

2. **Your Random Forest scored 1.000 - why not just use it?** On this clean testbed, simple
   statistics are enough, and I report that honestly. The Hybrid is ~6x faster per window on CPU
   (2.2 ms vs 12.5 ms) and learns from raw bytes, so it does not depend on hand-made features when
   attacks change; proving that needs harder, cross-dataset data (future work).

3. **Why SDN instead of a firewall on the PLC?** Legacy PLCs cannot run agents or host firewalls.
   OpenFlow acts at the switch, transparently, in under a second, and can do more than drop:
   it can redirect a suspect to the scrubber.

4. **Why not a normal IT firewall?** It only sees IP and TCP/502, so it cannot tell a legitimate
   FC3 read from a malicious FC6 write. OT-Shield decides on Modbus semantics and sequence context.

5. **How did you avoid data leakage?** No IPs, MACs, ports or transaction IDs as features (MBAP
   bytes 0-1 zeroed), and train/val/test are split by capture file: run3 is never seen in training.

6. **What about false positives?** 10 minutes of benign traffic, including legitimate setpoint
   writes, gave 0 alerts. And by design the HMI is capped at TIER1 and low-confidence alerts only
   log, so a false alarm cannot cut off operators.

7. **Why did blocking need an "HMI restore"?** The attacker's first write lands before any
   detector can see 32 packets. Blocking stops further writes, but the pump is already forced on.
   Restoring last-known-good setpoints is the incident-response step; without it, even a perfect
   block would overflow.

8. **Why ovs-ofctl instead of a controller app?** Fewer moving parts for the MVP and the same
   OpenFlow 1.3 rules a controller would push. Moving them into an os-ken app is future work.

9. **Encrypted Modbus (Modbus/TCP Security, TLS)?** Byte features disappear; the timing, length
   and flag features remain (that is roughly the Transformer-only ablation), or the scrubber could
   terminate TLS as a gateway.

10. **Limitations?** Clean simulated traffic (hence near-perfect scores); one plant, one attacker;
    the flood did not degrade HMI polling even unmitigated, so availability impact is not shown;
    Coimbra data covers only floods. Future work: os-ken controller, CIC Modbus 2023 /
    Edge-IIoTset / TU Wien cross-dataset tests, replay/MITM attacks, calibration + ONNX, P4 parsing.
