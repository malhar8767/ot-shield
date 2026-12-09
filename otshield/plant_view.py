"""Petrol-pipeline view of the simulated PLC.

The PLC (testbed/plc_tank.py) and its Modbus register map are unchanged, so the network traffic the
model was trained on is identical. Only the physical meaning shown to people changes:

  register / value      water-tank meaning      petrol-pipeline meaning
  ir0 (level x10)        tank level %            line pressure, % of MAOP (line pack, first-order model)
  coil0                  pump on                 booster pump running
  coil1                  manual mode             local/manual override (auto protection bypassed)
  hr0 / hr1              low / high setpoint     pump start / high-pressure trip (% MAOP)
  level > 100            overflow                overpressure: above MAOP, rupture / spill risk

MAOP = maximum allowable operating pressure of the pipe.
"""

from __future__ import annotations

SCENARIO = {
    "name": "Petrol product pipeline - booster pump station PS-1",
    "product": "Petrol (gasoline)",
    "maop_bar": 70.0,  # maximum allowable operating pressure
    "pump_flow_m3h": 850.0,  # booster pump delivery when running
    "offtake_m3h": 283.0,  # constant delivery to the terminal (2/6 of pump flow, as in the PLC model)
    "segment": "Refinery tank farm -> 42 km, 16-inch line -> Distribution terminal",
}


def bar(pct: float) -> float:
    return round(pct * SCENARIO["maop_bar"] / 100.0, 1)


def describe(state: dict) -> dict:
    """Map a PLC state.json snapshot to pipeline quantities."""
    pct = float(state.get("level", 0.0))
    pump = bool(state.get("pump_on", False))
    manual = bool(state.get("manual_mode", state.get("manual", False)))
    trip = int(state.get("high_sp", 70))
    start = int(state.get("low_sp", 30))
    if pct > 100:
        status, status_text = "critical", "OVERPRESSURE - above MAOP, rupture / spill risk"
    elif pct > max(trip, 75) + 5:
        status, status_text = "serious", "Pressure above normal trip band"
    elif manual:
        status, status_text = "warning", "Manual override - automatic protection bypassed"
    else:
        status, status_text = "good", "Normal operation - automatic pressure control"
    return {
        "pressure_pct": round(pct, 1),
        "pressure_bar": bar(pct),
        "maop_bar": SCENARIO["maop_bar"],
        "pump_on": pump,
        "manual": manual,
        "trip_pct": trip,
        "trip_bar": bar(trip),
        "start_pct": start,
        "start_bar": bar(start),
        "inflow_m3h": SCENARIO["pump_flow_m3h"] if pump else 0.0,
        "offtake_m3h": SCENARIO["offtake_m3h"],
        "overpressure": pct > 100,
        "overpressure_count": int(state.get("overflow_count", 0)),
        "status": status,
        "status_text": status_text,
    }
