# Environmental fault sensors and RoT fail-stop boundary

The [C17 controller](src/env_sensors.c) checks sensor declarations and models
how the root of trust (RoT) responds to faults. The
[sensor contract](../../docs/hardware/environmental-fault-sensors.md) defines
the physical qualification work. [Public API](include/vos_env_sensors.h) ·
[Model](../../proofs/EnvironmentalSensors.v)

## Components and invariants

- **Sensor settings.** `vos_es_validate_sensor` requires fixed enable and
  threshold values, an operating-point table, current qualification evidence
  and an owner. It rejects software overrides and checks each sensor family's
  limits.
- **Dependencies.** `vos_es_check_dependencies` rejects missing dependencies,
  cycles, self-observation and liveness claims that rely solely on the
  monitored resource. This includes the RoT slow clock.
- **Coverage.** `vos_es_validate_topology` checks the [sensor inventory](../../docs/hardware/environmental-fault-sensors.md#2-inventory-generated-from-the-composed-topology)
  against the power rails, clocks, datapaths and physical regions of the
  RoT, both lockstep instances and every core island.
- **Fault response.** Disabled sensors, corrupt settings, open or stuck lines,
  stopped references and unexpected deactivation trip the
  [fail-stop boundary](../../docs/hardware/environmental-fault-sensors.md#4-one-fail-stop-boundary-including-rot-self-fault).
  The latch freezes the affected islands. Software cannot mask it or clear
  it by acknowledging the event. A trip affecting the RoT triggers the
  watchdog independently of firmware and the main clock. Power loss clears
  the latch but holds reset until health checks and reset-table recovery succeed.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_env_sensors`](../../tools/tests/test_env_sensors.py).
