# OT-Shield — 5-Minute Viva Demo Script & Q&A

## 5-Minute Live Demo Flow

1. **[0:00–0:45] Normal Plant Operation**
   - Launch `bash scripts/demo.sh` (or show running `tmux` panes + Streamlit dashboard at `http://localhost:8501`).
   - Point out the water tank oscillating smoothly between `low_sp=30%` and `high_sp=70%`, pump toggling in `AUTO` mode, and `HMI` polling cleanly with 0 alerts.

2. **[0:45–2:00] Attack with Defence OFF (Overflow)**
   - Pause/stop the sensor pane (or run in `ALERT_ONLY` mode).
   - From the Mininet CLI: `attacker PYTHONPATH=. .venv/bin/python -m otshield.attacks.write --duration 25 &`
   - Show the tank level climbing past `70%`, breaching the red `100%` line, and triggering `OVERFLOW` on the dashboard KPI & PLC log.

3. **[2:00–2:30] Reset & Enable OT-Shield**
   - Reset plant: `touch /tmp/otshield/reset_plc.flag` (or restart clean) and start the live sensor in `OTSHIELD` mode.
   - Show tank back at ~50% in `AUTO` mode.

4. **[2:30–3:45] Attack with Defence ON (Detect + Mitigate + No Overflow)**
   - Run write attack again: `attacker PYTHONPATH=. .venv/bin/python -m otshield.attacks.write --duration 30 &`
   - Point out the dashboard: alert fires (`unauthorized_write`, `p >= 0.8`), **Tier 2** steers attacker traffic to the Modbus scrubber (or Tier 3 isolates if fallback), **Blocked Writes** counter increments, HMI polls stay green, and **tank level stays safe (no overflow)**.
   - Show `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` in terminal, then demonstrate the dashboard **Release** button.

5. **[3:45–5:00] Offline Results & Attention Figure**
   - Show `reports/results.md` (RF vs CNN-only vs Transformer-only vs Hybrid) and `reports/e2e.md` (`ALERT_ONLY` overflows vs `OTSHIELD` 0 overflows).
   - Show `reports/cls_attention.png` highlighting how `[CLS]` attention focuses on malicious write function codes (`FC5`, `FC6`).

---

## 10 Likely Examiner Questions (2-Line Answers)

1. **Why CNN + Transformer instead of just RandomForest or a single CNN/RNN?**
   The 1D CNN learns local byte-level structure inside each Modbus ADU (function codes, payload patterns) without manual byte offsets, while the Transformer models temporal patterns across 32-ADU windows (bursts, scans, command sequences). Together they capture both payload anomalies and sequence timing.

2. **Why SDN / OpenFlow instead of blocking at the PLC host firewall (`iptables`)?**
   Legacy PLCs run closed proprietary firmware where you cannot install host firewalls or IDS agents. SDN enforces network-level isolation or traffic steering transparently at the switch (`s1`) without modifying the PLC.

3. **Why not a traditional IT firewall?**
   Traditional L3/L4 firewalls only filter IPs and TCP port 502, so they cannot distinguish an unauthorized `FC5/FC6` coil/register write from a legitimate `FC3` read or authorized HMI poll. OT-Shield inspects L7 Modbus semantics and sequence context before actuating L2/L3/L4 OpenFlow rules.

4. **How did you prevent data leakage in your ML pipeline?**
   We strip/exclude IPs, MACs, ports, and zero out MBAP Transaction ID bytes `0-1` so the model cannot memorize host identities or counter artifacts. We also split train, validation, and test strictly by capture file (`run3.pcap` is completely unseen), never by random windows.

5. **How do you prevent false positives from breaking plant operations?**
   Critical control assets like the HMI (`10.0.0.10`) are allowlisted to a maximum of `TIER1` (alert only, never blocked). A 2-second per-host debounce and confidence thresholds (`p >= 0.8` or 3 consecutive recon alerts) prevent transient bursts from triggering isolation.

6. **Why push flows directly with `ovs-ofctl` instead of writing a Ryu/os-ken controller app?**
   `ovs-ofctl` communicates directly with the OpenFlow 1.3 switch (`fail-mode secure`) with sub-millisecond deterministic rules and zero controller-framework overhead for the MVP. Migrating the same rule templates to an `os-ken` controller app is straightforward future work.

7. **How would this scale to a real industrial plant?**
   In a real substation/plant, a SPAN/TAP port mirrors traffic to an out-of-band sensor appliance running batched CPU/ONNX inference (`~few ms` per window), while OpenFlow rules target edge switches closest to compromised field zones. Read-only / safety PLCs remain allowlisted so safety loops are never interrupted.

8. **What happens if Modbus/TCP is encrypted (Modbus/TCP Security over TLS)?**
   With TLS, deep-packet byte features from the CNN are unavailable unless the sensor terminates TLS or receives decrypted metadata from a gateway/proxy. However, our Transformer timing/length/TCP-flag features still operate on encrypted flow metadata, and TLS termination at the scrubber/gateway can restore full visibility.

9. **What are the main limitations of your dataset?**
   Our testbed captures come from a clean simulated Mininet water-tank plant where traffic is less noisy than a multi-vendor factory floor, which can yield near-1.00 F1 scores on synthetic splits. We partially mitigate this by combining Coimbra ICS PCAPs (`ICS_PCAPS`) and holding out an entirely separate capture file (`run3.pcap`).

10. **What is your planned future work?**
    Wrapping OpenFlow actuation inside an `os-ken` SDN controller, cross-dataset evaluation on CIC Modbus 2023 / Edge-IIoTset / TU Wien, detecting replay and MITM attacks, ONNX export with confidence calibration, and offloading Modbus parsing directly to a P4 programmable switch.
