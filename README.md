# OT-Shield: Deep Packet & Sequence IDS with SDN/OpenFlow Defence for ICS

**OT-Shield** protects Modbus/TCP industrial control networks against reconnaissance, unauthorized register/coil writes, and query-flood DoS attacks. A hybrid **CNN + Transformer** model inspects mirrored Modbus ADU windows in real time and drives a tiered **OpenFlow 1.3** mitigation engine (`ovs-ofctl` + a Modbus-aware scrubber) so unauthorized writes cannot overflow the physical plant while legitimate HMI traffic keeps flowing.

---

## Architecture

```mermaid
flowchart LR
    HMI["HMI (10.0.0.10)"] --> S1["OVS Switch s1 (OpenFlow 1.3)"]
    ENG["Eng WS (10.0.0.30)"] --> S1
    ATK["Attacker (10.0.0.66)"] --> S1
    S1 --> PLC["Water-Tank PLC (10.0.0.20:502)"]
    S1 -. "Tier 2 Steer" .-> SCRUB["Modbus Scrubber (10.0.0.50:502)"]
    SCRUB -. "Reads (FC 1-4) Only" .-> PLC
    S1 -- "OVS Mirror (ids_tap)" --> SENSOR["Live Sensor (CNN + Transformer)"]
    SENSOR --> POLICY["Tiered Policy Engine"]
    POLICY -- "ovs-ofctl (Tier 2 / Tier 3)" --> S1
    STATE["/tmp/otshield/*.json*"] --> DASH["Streamlit SOC Dashboard"]
```

### Tiered Mitigation Policy
| Tier | Trigger | OpenFlow / Plant Action |
|---|---|---|
| **NONE** | `p < 0.5` | Normal forwarding |
| **TIER 1 (Watch)** | `0.5 <= p < 0.8`, initial `recon`, or allowlisted HMI (`10.0.0.10`) | Log alert in SOC dashboard; never disrupt HMI |
| **TIER 2 (Scrub)** | `p >= 0.8` `unauthorized_write` or `3x` consecutive `recon` | Steer suspect `-> PLC:502` through Modbus Scrubber (allows reads FC 1-4, blocks writes with exception `0x01`) |
| **TIER 3 (Isolate)** | `p >= 0.8` `flood_dos` (or Tier 2 fallback) | Drop attacker IP & ARP frames at `s1` (`priority=200`) |

---

## Quick Start (Ubuntu 22.04 VM + Colab)

### 1. Setup VM (Day 1 · Block 1)
```bash
bash scripts/setup_vm.sh
source .venv/bin/activate
python scripts/check_env.py
sudo mn --test pingall
```

### 2. Run Interactive Plant Testbed (Day 1 · Block 2)
```bash
sudo .venv/bin/python scripts/run_testbed.py
```

### 3. Collect Labelled PCAPs & Coimbra Dataset (Day 1 · Blocks 3–4)
```bash
sudo .venv/bin/python scripts/collect.py
python scripts/download_coimbra.py
python scripts/prepare_data.py
pytest tests/
```

### 4. Train & Evaluate Models (Day 1 · Block 5)
Use [notebooks/train_colab.ipynb](notebooks/train_colab.ipynb) on Colab GPU (or locally on CPU):
```bash
python -m otshield.model.train --variant all --epochs 15
python -m otshield.model.baseline
python scripts/evaluate.py
```

### 5. Live Demo & End-to-End Experiments (Day 2 · Blocks 6–10)
```bash
# Live tmux demo (Testbed CLI + Live Sensor + Streamlit Dashboard on :8501)
bash scripts/demo.sh

# Automated E2E benchmark (ALERT_ONLY vs BLOCK_HOST vs OTSHIELD)
sudo .venv/bin/python scripts/e2e.py --runs 3
```

---

## Results

- Offline model comparison & `[CLS]` attention figure: generated in `reports/results.md` and `reports/cls_attention.png`.
- End-to-end physical impact comparison (`ALERT_ONLY` overflow vs `OTSHIELD` no-overflow): generated in `reports/e2e.md`.

---

## References & Datasets
- **Coimbra ICS PCAPs**: Cruz et al., [`tjcruz-dei/ICS_PCAPS`](https://github.com/tjcruz-dei/ICS_PCAPS) (Modbus query flooding & normal captures).
- **Real-world motivation**: FrostyGoop ICS malware (2024, Modbus/TCP heating disruption in Lviv), RedEcho (India power sector intrusions), Volt Typhoon (living-off-the-land critical infrastructure persistence).
