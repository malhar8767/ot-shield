# OT-Shield: Hybrid CNN + Transformer IDS with SDN/OpenFlow defence for Modbus/TCP

OT-Shield protects a Modbus/TCP industrial network against reconnaissance, unauthorized coil/register
writes and query-flood DoS. A hybrid **CNN + Transformer** model classifies mirrored Modbus traffic in
real time and drives a tiered **OpenFlow 1.3** response (`ovs-ofctl` + a Modbus-aware scrubber).
**Without OT-Shield the write attack overflows the tank in 3/3 runs; with it, 0/3**, and legitimate
HMI polling is never interrupted.

## Architecture

```mermaid
flowchart LR
    HMI["HMI 10.0.0.10"] --> S1["OVS s1<br/>OpenFlow 1.3, fail-mode secure"]
    ENG["Eng WS 10.0.0.30"] --> S1
    ATK["Attacker 10.0.0.66"] --> S1
    S1 --> PLC["Water-tank PLC<br/>10.0.0.20:502"]
    S1 -. "Tier 2: steer attacker" .-> SCRUB["Modbus scrubber 10.0.0.50<br/>reads pass, writes -> exception 0x01"]
    SCRUB -. "FC 1-4 only" .-> PLC
    S1 -- "port mirror" --> SENSOR["Live sensor (root ns)<br/>32-ADU windows -> Hybrid model"]
    SENSOR --> POLICY["Tiered policy"]
    POLICY -- "ovs-ofctl add-flow" --> S1
    POLICY -. "restore last-known-good" .-> HMI
    SENSOR --> DASH["Streamlit dashboard :8501"]
```

| Tier | Trigger | Action |
|---|---|---|
| NONE | p_attack < 0.5 | nothing |
| TIER1 watch | 0.5 <= p < 0.8, first recon alerts, or any alert on the allowlisted HMI | log + dashboard |
| TIER2 scrub | p >= 0.8 `unauthorized_write`, or 3 recon alerts | OpenFlow rewrites attacker->PLC:502 to the scrubber; reads still work, writes get exception 0x01; HMI restores last-known-good setpoints |
| TIER3 isolate | p >= 0.8 `flood_dos` | drop all IP + ARP from the attacker (priority 200) |

Escalate only, never auto-downgrade; 2 s per-host debounce for watch-level alerts; manual Release
from the dashboard or `scripts/release.py`. Set `mitigation.tier2_fallback_to_tier3: true` in
`configs/default.yaml` to isolate write attackers instead of scrubbing them.

## Results

### Offline detection - held-out capture `run3` (never used for training or model selection)

| Model | Macro-F1 | benign | recon | unauthorized_write | flood_dos | CPU ms / window |
|---|---:|---:|---:|---:|---:|---:|
| Random Forest (window stats) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 12.5 |
| CNN-only | 0.9971 | 1.0000 | 0.9972 | 0.9910 | 1.0000 | 1.2 |
| Transformer-only | 0.9985 | 1.0000 | 0.9986 | 0.9955 | 1.0000 | 1.0 |
| **Hybrid CNN + Transformer** | **0.9985** | 1.0000 | 0.9986 | 0.9955 | 1.0000 | 2.2 |

Test set: 3,036 windows (1,065 benign, 361 recon, 110 write, 1,500 flood after capping).
Confusion matrices: `reports/cm_*.png`; [CLS] attention: `reports/cls_attention.png`;
per-epoch training curves and confusion matrices: `reports/training/`.

### End-to-end in the live testbed (`reports/e2e.md`, 3 runs each, 30 s attacks)

| Policy | Attack | Time to detect (s) | Time to mitigate (s) | Max tank level (%) | Overflow | HMI polls failed |
|---|---|---:|---:|---:|---:|---:|
| ALERT_ONLY | write | 0.63 ± 0.53 | - | 110.0 | **3/3** | 0 % |
| ALERT_ONLY | flood | 0.06 ± 0.08 | - | 71.9 | 0/3 | 0 % |
| BLOCK_HOST | write | 0.51 ± 0.48 | 0.54 ± 0.48 | 77.7 | 0/3 | 0 % |
| BLOCK_HOST | flood | 0.20 ± 0.05 | 0.22 ± 0.05 | 70.3 | 0/3 | 0 % |
| **OTSHIELD** | write | 0.51 ± 0.35 | 1.03 ± 0.43 | 79.9 | **0/3** | 0 % |
| **OTSHIELD** | flood | 0.19 ± 0.04 | 0.27 ± 0.08 | 70.3 | 0/3 | 0 % |

10-minute benign run under OTSHIELD (HMI + engineering workstation, including legitimate setpoint
writes): **0 alerts, 0 false mitigations**. Sensor capture-to-alert latency ~10 ms.

### Read these numbers honestly
- **Near-perfect F1 is expected on a clean simulated plant.** Every model, including the Random
  Forest, separates these attacks almost perfectly. The Hybrid's advantage here is latency (~6x
  faster per window than the RF on CPU), not accuracy. Harder, noisier data is future work.
- **BLOCK_HOST performed as well as OTSHIELD** in these runs because the detector produced no false
  positives. The tiered design matters when it does: BLOCK_HOST would isolate the HMI on a false
  alarm; OTSHIELD caps the HMI at TIER1 and keeps a suspect's reads working.
- **OTSHIELD's write mitigation is ~0.5 s slower** than BLOCK_HOST: when the first window scores
  0.5-0.8 it starts at TIER1 and escalates on the next confident window.
- **The flood never degraded HMI polling**, even unmitigated: the PLC sim keeps up with this
  attacker. Isolation is still verified (flows + dropped traffic), but this testbed does not show the
  availability impact a weaker real PLC would suffer.
- **Blocking alone does not save the tank.** The first forced-pump write lands before any detector
  can react, so the response includes an HMI restore of last-known-good setpoints. ALERT_ONLY never
  triggers it.

## Data

- **Testbed captures** (`scripts/collect.py`): 4 runs mirrored from s1, labelled from
  `attack_log.jsonl` (attacker IP + time window). Split **by file**: run1+run2 train, run4 val,
  run3 test.
- **Coimbra ICS_PCAPS** ([tjcruz-dei/ICS_PCAPS](https://github.com/tjcruz-dei/ICS_PCAPS), release
  MODBUSTCP#1, `captures2.zip`): four `modbusQueryFlooding` captures. Each mixes legitimate polling
  with a flood from 172.27.224.80, so labels are per conversation (attacker -> `flood_dos`, rest
  `benign`), not per file.
- Windows: 32 ADUs per (client, server) conversation, stride 8; a window is an attack if >= 25 % of
  its ADUs are. Flood windows are capped at 1,500 per file (they outnumber everything else ~10:1).
- Leakage controls: no IPs/MACs/ports/transaction IDs as features (MBAP bytes 0-1 zeroed).

## Quick start

### One click (Windows + WSL)

Double-click **Start OT-Shield** (Desktop shortcut, or `Start OT-Shield.bat` in this folder). It
starts the Mininet plant, scrubber, live sensor and both UIs inside WSL and opens the **demo UI at
http://localhost:8080**: animated tank, live network map (attack path, scrubber detour, isolated
link), plain-English timeline and big buttons. The Streamlit analyst view (alert table, raw
mitigations, scrubber log) stays available at http://localhost:8501.

| Button | What happens |
|---|---|
| Defence ON / OFF | switches the sensor between OTSHIELD and ALERT_ONLY and resets the plant |
| Unauthorized write / Modbus flood / Recon scan | launches that attack from the attacker host (10.0.0.66) |
| Reset plant | level back to 50 %, auto mode, all OpenFlow mitigations removed |
| Release (per host) | removes the OpenFlow mitigation for that host |

Suggested demo (about 3 minutes): Defence OFF -> Unauthorized write (tank overflows) -> Reset ->
Defence ON -> Unauthorized write (TIER 2: writes blocked by the scrubber, tank stays safe) ->
Modbus flood (TIER 3: attacker isolated, HMI keeps polling 100 %). Stop with `Stop OT-Shield.bat`.

**Petrol-pipeline scenario.** The demo presents the plant as booster pump station PS-1 on a 42 km petrol
product line (tank farm -> pump P-101 -> line -> terminal). The PLC and its Modbus register map are unchanged
(`otshield/plant_view.py` only maps them): input register 0 = line pressure in % of MAOP (70 bar), coil 0 =
booster pump, coil 1 = manual override, holding registers 0/1 = pump-start / high-pressure trip. The traffic is
therefore identical to the training data and the model needs no retraining. The write attack forces the pump on
and raises the trip, so pressure passes MAOP (overpressure / rupture risk). The pressure model is a simplified
first-order line-pack model.

**Incident report after every attack.** When an attack ends, the controller waits 8 s, collects the
evidence, and writes `reports/incidents/INC-<date>-<time>-<kind>.html` (printable / Save as PDF) plus `.json`. The
demo UI pops up a summary. The report contains:

- the verdict, time to detect and time to mitigate
- a pressure chart with alert and mitigation markers
- process impact
- model output: first-alert probabilities, class split before and after containment, and latency
- the OpenFlow actions, plus the actual `ovs-ofctl dump-flows` rules
- the scrubber's verdicts by function code
- HMI availability
- the MITRE ATT&CK for ICS mapping
- the first alerts as evidence
- recommendations

Each attack button starts from a clean plant, so a report covers exactly one attack. Example reports:
`reports/incidents/samples/`.

**Inside the model, live.** For every conversation the UI shows:

- the exact 32-message window the model judged last (reads, writes, unusual codes, normal and error replies)
- its four output probabilities
- a feed of every inference, benign ones included

Observed: write attacks are classified correctly before containment (100 % in the sample runs). After TIER 2,
the attacker's rejected writes (Modbus exception replies) are mostly labelled *reconnaissance*; the host stays
flagged. In the first ~0.5 s of a flood or a recon scan the model can confuse the two. Both lead to TIER 3
isolation within 0.4-0.9 s, so containment is unaffected.

Everything shown is live: plant values come from the simulated PLC, alerts from the Hybrid model
classifying mirrored packets, badges from the OpenFlow rules actually installed. The moving dots on
the map are illustrative (route and attack state), not one dot per packet.

Keep the black OT-Shield window open while demoing. Requires the one-time WSL setup below
(`/opt/ot-shield` -> this folder, venv at `/opt/otshield-venv`).

### Manual / Linux

Tested on **WSL2 Ubuntu 24.04** (kernel with the `openvswitch` module) and works the same on an
Ubuntu 22.04/24.04 VM. Mininet needs root. `sudo bash scripts/start_otshield.sh` is the Linux
equivalent of the one-click launcher.

```bash
bash scripts/setup_vm.sh && source .venv/bin/activate   # apt + venv (pymodbus pinned to 3.9.2)
python scripts/check_env.py && pytest -q                 # 17 tests
sudo PYTHONPATH=. .venv/bin/python scripts/smoke_testbed.py   # plant runs, write attack overflows

# Day 1: data + models (training is CPU-friendly: ~1 min/epoch; Colab notebook in notebooks/)
sudo PYTHONPATH=. .venv/bin/python scripts/collect.py          # ~30 min, 4 captures
python scripts/download_coimbra.py && python scripts/prepare_data.py
python -m otshield.model.train --variant all && python -m otshield.model.baseline && python scripts/evaluate.py

# Day 2: live defence
sudo bash scripts/demo.sh                                       # tmux: testbed CLI | sensor | dashboard
#   mininet> attacker bash scripts/attack.sh write 30 &         # dashboard: http://localhost:8501
sudo PYTHONPATH=. .venv/bin/python scripts/e2e.py --runs 3      # -> reports/e2e.md (~25 min)
```

## Layout

`otshield/testbed` (topology, PLC, HMI) · `attacks` (recon, write, flood) · `data` (parse, label,
windows) · `model` (hybrid, train, baseline, live plots) · `live/sensor.py` · `mitigate` (policy,
openflow, mitigator) · `scrubber/proxy.py` · `dashboard/app.py` · `scripts/` · `tests/` · `docs/`
(viva script, slide outline).

## References

- Coimbra ICS_PCAPS: Frazao, Abreu, Cruz, Araujo, Simoes, "Denial of Service Attacks: Detecting the
  frailties of machine learning algorithms in the Classification Process", CRITIS 2018,
  DOI 10.1007/978-3-030-05849-4_19. Captures licensed CC BY 3.0.
- FrostyGoop (Dragos, 2024): Modbus/TCP commands used to disrupt heating in Lviv.
- RedEcho (Recorded Future, 2021): intrusions targeting India's power sector.
- Volt Typhoon (CISA AA24-038A, 2024): pre-positioning in US critical infrastructure.
