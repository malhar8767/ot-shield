# OT-Shield — Presentation Slide Outline (11 Slides)

1. **Title & Pitch**
   - *OT-Shield: Hybrid Deep Learning IDS with Tiered SDN/OpenFlow Mitigation for Modbus/TCP ICS*
   - One-line goal: Stop Modbus attacks before physical damage (tank overflow) while keeping legitimate HMI operations alive.

2. **Motivation — Real-World ICS Attacks**
   - **FrostyGoop (2024):** First malware using raw Modbus/TCP commands to disrupt heating in Lviv, Ukraine (~600 apartment buildings).
   - **RedEcho (2021):** ShadowPad intrusions targeting Indian power grid substations and load dispatch centres.
   - **Volt Typhoon (2023–2024):** Stealthy living-off-the-land persistence inside critical water and energy infrastructure.

3. **Problem Statement & Gaps**
   - Modbus/TCP has no authentication or encryption; any reachable host can write coils/registers.
   - Legacy PLCs cannot run endpoint security; IT firewalls only see TCP/502 and cannot separate malicious writes from normal polling.

4. **System Architecture**
   - Mininet + OVS OpenFlow 1.3 (`s1`, `fail-mode secure`) with `ids_tap` port mirror.
   - Root-namespace Sensor + Policy Engine + Streamlit SOC Dashboard; isolated hosts (`hmi`, `plc1`, `eng_ws`, `scrubber`, `attacker`).

5. **Hybrid CNN + Transformer Model & Leak-Free Design**
   - Input: 32-ADU `(client, server)` conversation windows, stride 8.
   - 1D CNN encodes 64 raw ADU bytes (Transaction ID bytes `0–1` zeroed); Transformer (`[CLS]` + 3 Pre-LN layers) models sequence context.
   - Zero leakage: no IPs/MACs/ports, split strictly by capture file.

6. **Tiered SDN Mitigation & Modbus-Aware Scrubber**
   - Tier 1 Watch (`0.5–0.8` or allowlisted HMI `10.0.0.10`) -> Tier 2 Scrubber Steering (blocks writes `FC 5/6/15/16` with `0x01`, relays reads `FC 1–4`) -> Tier 3 Host Isolation (drop IP + ARP).
   - Escalation-only state machine with 2s per-host debounce and manual Release.

7. **Testbed & Dataset**
   - Simulated water-tank PLC (`level += (6*pump - 2)*dt`), HMI polling every 500 ms + legitimate setpoint writes, Engineering WS.
   - 3 attack scenarios (`recon`, `unauthorized_write`, `flood_dos`) across 3 separate capture files + Coimbra `ICS_PCAPS` (`modbusQueryFlooding` + `normal`).

8. **Offline Results & Ablations (`results.md`)**
   - Comparison table: RandomForest vs CNN-only vs Transformer-only vs Hybrid (Macro-F1, per-class F1, CPU ms/window).
   - `[CLS]` attention visualization (`cls_attention.png`) showing focus on unauthorized write function codes.

9. **Live Demo & End-to-End Evaluation (`e2e.md`)**
   - Side-by-side proof: `ALERT_ONLY` overflows the tank (`>100%`) vs `OTSHIELD` blocks/scrubs in sub-second latency with `0` overflows and minimal HMI disruption.

10. **Limitations**
    - Simulated plant traffic homogeneity; no TLS/encrypted Modbus payload inspection; single-switch testbed; manual `ovs-ofctl` CLI instead of full controller app.

11. **Future Work**
    - `os-ken` / Ryu SDN controller app; cross-dataset benchmarks (CIC Modbus 2023, Edge-IIoTset, TU Wien); replay/MITM detection; ONNX + calibration; P4 in-network Modbus parsing.
