# OT-Shield - slide outline (11 slides)

1. **Title.** OT-Shield: Hybrid CNN + Transformer IDS with tiered SDN/OpenFlow defence for Modbus/TCP.
   One line: stop Modbus attacks before physical damage while keeping operators connected.

2. **Motivation.** FrostyGoop (2024): Modbus/TCP commands disrupted heating in Lviv. RedEcho (2021):
   intrusions into India's power sector. Volt Typhoon (2024): pre-positioning in critical infrastructure.

3. **Problem.** Modbus/TCP has no authentication; any reachable host can write coils/registers.
   Legacy PLCs cannot run agents; IT firewalls see only TCP/502.

4. **Architecture.** (Mermaid diagram from README.) Mininet + OVS (OpenFlow 1.3, fail-mode secure),
   port mirror -> live sensor -> tiered policy -> `ovs-ofctl`; scrubber host; Streamlit dashboard.

5. **Model.** 32-ADU windows per conversation, stride 8. CNN over 64 raw bytes per packet + function
   code + timing/length/flags -> Transformer (3 layers, 4 heads, [CLS]) -> 4 classes.
   No IPs/ports/transaction IDs; split by capture file.

6. **Tiered response.** TIER1 watch -> TIER2 scrub (reads pass, writes get exception 0x01, HMI
   restores setpoints) -> TIER3 isolate. HMI allowlisted; escalate only; manual Release.

7. **Testbed and data.** Water-tank PLC sim, HMI + engineering workstation with legitimate writes,
   recon / write / flood attacks. 4 captures (train run1+2, val run4, test run3) + Coimbra
   ICS_PCAPS flood captures labelled per conversation.

8. **Offline results** (`reports/results.md`). All four models 0.997-1.000 macro-F1 on held-out run3;
   Hybrid 2.2 ms/window vs RF 12.5 ms. Say it plainly: on clean data even RF is near-perfect.
   Show `reports/training/live_hybrid.png` and `cls_attention.png`.

9. **End-to-end results** (`reports/e2e.md`). ALERT_ONLY: tank overflows 3/3. OTSHIELD: 0/3,
   write mitigated in ~1.0 s, flood isolated in ~0.27 s, 0 % HMI polls lost, 0 false mitigations
   in 10 min benign. Then the live demo (or the backup video).

10. **Limitations.** Clean simulated traffic; single switch and plant; flood did not hurt HMI even
    unmitigated; Coimbra only adds floods; BLOCK_HOST matched OTSHIELD because there were no false
    positives to expose the difference.

11. **Future work.** os-ken controller app; CIC Modbus 2023, Edge-IIoTset, TU Wien cross-dataset
    evaluation; replay/MITM; calibration + ONNX; early detection with fewer packets; P4 Modbus parsing.
