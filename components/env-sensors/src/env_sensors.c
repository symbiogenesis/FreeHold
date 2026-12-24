// SPDX-License-Identifier: Apache-2.0
#include "vos_env_sensors.h"

#include <stddef.h>
#include <string.h>

static int find_sensor_index(const struct vos_es_inventory *inventory, uint32_t sensor_id,
                             uint32_t *out_index)
{
    for (uint32_t i = 0u; i < inventory->sensor_count; ++i) {
        if (inventory->sensors[i].sensor_id == sensor_id) {
            if (out_index != NULL) {
                *out_index = i;
            }
            return 1;
        }
    }
    return 0;
}

static enum vos_es_status validate_supply_cfg(const struct vos_es_supply_cfg *supply)
{
    if (supply->voltage_min_uv == 0u || supply->voltage_min_uv >= supply->voltage_max_uv ||
        supply->hysteresis_uv == 0u ||
        supply->hysteresis_uv >= (supply->voltage_max_uv - supply->voltage_min_uv)) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    return VOS_ES_OK;
}

/* Maximize this pulse's share over jointly admissible periods and widths. */
static int pulse_reaches(const struct vos_es_clock_cfg *clock, uint32_t pulse_max,
                         uint32_t other_min, uint32_t permille)
{
    const uint32_t limit = clock->period_max_ps - other_min;
    const uint32_t pulse = pulse_max < limit ? pulse_max : limit;
    const uint32_t span = pulse + other_min;
    const uint32_t period = span > clock->period_min_ps ? span : clock->period_min_ps;
    return (uint64_t)pulse * 1000u >= (uint64_t)period * permille;
}

static enum vos_es_status validate_clock_cfg(const struct vos_es_clock_cfg *clock)
{
    if (clock->adaptive_ref != 0u) {
        return VOS_ES_ERR_MUTABLE_POLICY;
    }
    if (clock->period_min_ps == 0u || clock->period_min_ps > clock->period_max_ps ||
        clock->high_min_ps == 0u || clock->high_min_ps > clock->high_max_ps ||
        clock->low_min_ps == 0u || clock->low_min_ps > clock->low_max_ps ||
        clock->high_max_ps >= clock->period_max_ps || clock->low_max_ps >= clock->period_max_ps ||
        clock->missing_edge_max_ps == 0u || clock->observer_clock_id == 0u) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    if ((uint64_t)clock->high_min_ps + (uint64_t)clock->low_min_ps > (uint64_t)clock->period_max_ps ||
        (uint64_t)clock->period_min_ps > (uint64_t)clock->high_max_ps + (uint64_t)clock->low_max_ps) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    if (clock->duty_min_permille == 0u || clock->duty_min_permille > clock->duty_max_permille ||
        clock->duty_max_permille >= 1000u) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    if (!pulse_reaches(clock, clock->high_max_ps, clock->low_min_ps, clock->duty_min_permille) ||
        !pulse_reaches(clock, clock->low_max_ps, clock->high_min_ps, 1000u - clock->duty_max_permille)) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    return VOS_ES_OK;
}

static enum vos_es_status validate_timing_cfg(const struct vos_es_timing_cfg *timing)
{
    if (timing->samples_operand != 0u || timing->fixed_public_excitation == 0u) {
        return VOS_ES_ERR_MUTABLE_POLICY;
    }
    if (timing->slack_min_ps == 0u || timing->correspondence_qualified == 0u) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    return VOS_ES_OK;
}

static enum vos_es_status validate_optical_cfg(const struct vos_es_optical_cfg *optical)
{
    if (optical->occludes_backside != 0u) {
        return VOS_ES_ERR_BACKSIDE_OCCLUSION;
    }
    if (optical->photocurrent_trip_na == 0u ||
        optical->dark_current_max_na >= optical->photocurrent_trip_na ||
        optical->site_pitch_um == 0u ||
        optical->site_pitch_um > optical->max_site_pitch_um) {
        return VOS_ES_ERR_INVALID_BANDS;
    }
    return VOS_ES_OK;
}

enum vos_es_status vos_es_validate_sensor(const struct vos_es_sensor *sensor)
{
    if (sensor == NULL || sensor->sensor_id == 0u || sensor->resource_id == 0u ||
        sensor->dep_count > VOS_ES_MAX_DEPS) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    if (sensor->has_pending != 0u) {
        return VOS_ES_ERR_PENDING_FIELD;
    }
    if (sensor->has_owner == 0u || sensor->has_evidence_tuple == 0u ||
        sensor->retired_artifact != 0u || sensor->opp_table_bound == 0u) {
        return VOS_ES_ERR_RETIRED_OR_UNBOUND;
    }
    if (sensor->enable_constant == 0u || sensor->sw_writable_threshold != 0u ||
        sensor->sw_writable_disable != 0u || sensor->dynamic_calibration != 0u ||
        sensor->adds_isa_or_csr != 0u) {
        return VOS_ES_ERR_MUTABLE_POLICY;
    }

    switch (sensor->family) {
    case VOS_ES_FAM_SUPPLY:
        return validate_supply_cfg(&sensor->supply);
    case VOS_ES_FAM_CLOCK:
        return validate_clock_cfg(&sensor->clock);
    case VOS_ES_FAM_TIMING:
        return validate_timing_cfg(&sensor->timing);
    case VOS_ES_FAM_OPTICAL:
        return validate_optical_cfg(&sensor->optical);
    default:
        return VOS_ES_ERR_INVALID_ARG;
    }
}

enum vos_es_status vos_es_check_dependencies(const struct vos_es_inventory *inventory)
{
    if (inventory == NULL || inventory->sensor_count == 0u ||
        inventory->sensor_count > VOS_ES_MAX_SENSORS) {
        return VOS_ES_ERR_INVALID_ARG;
    }

    for (uint32_t i = 0u; i < inventory->sensor_count; ++i) {
        const struct vos_es_sensor *sensor = &inventory->sensors[i];
        if (sensor->dep_count > VOS_ES_MAX_DEPS) {
            return VOS_ES_ERR_INVALID_ARG;
        }
        for (uint32_t j = i + 1u; j < inventory->sensor_count; ++j) {
            if (inventory->sensors[j].sensor_id == sensor->sensor_id) {
                return VOS_ES_ERR_INVALID_ARG;
            }
        }
        if (sensor->health_observer_id == sensor->sensor_id ||
            sensor->ref_resource_id == sensor->resource_id ||
            sensor->uses_only_guarded_liveness != 0u) {
            return VOS_ES_ERR_SELF_OBSERVATION;
        }
        if (sensor->family == VOS_ES_FAM_CLOCK && sensor->clock.is_rot_slow_clock != 0u &&
            sensor->clock.observer_clock_id == sensor->resource_id) {
            return VOS_ES_ERR_SELF_OBSERVATION;
        }
        for (uint32_t dependency = 0u; dependency < sensor->dep_count; ++dependency) {
            if (sensor->dep_sensor_ids[dependency] == sensor->sensor_id) {
                return VOS_ES_ERR_DEPENDENCY_CYCLE;
            }
            if (!find_sensor_index(inventory, sensor->dep_sensor_ids[dependency], NULL)) {
                return VOS_ES_ERR_MISSING_DEPENDENCY;
            }
        }
    }

    /* Bounded iterative 3-color DFS (0 = unvisited, 1 = active, 2 = done). */
    uint8_t color[VOS_ES_MAX_SENSORS];
    uint32_t sensor_stack[VOS_ES_MAX_SENSORS];
    uint32_t next_edge[VOS_ES_MAX_SENSORS];
    memset(color, 0, sizeof(color));

    for (uint32_t start = 0u; start < inventory->sensor_count; ++start) {
        if (color[start] != 0u) {
            continue;
        }
        uint32_t depth = 0u;
        color[start] = 1u;
        sensor_stack[depth] = start;
        next_edge[depth] = 0u;
        ++depth;

        while (depth > 0u) {
            const uint32_t current_index = sensor_stack[depth - 1u];
            const uint32_t edge = next_edge[depth - 1u];
            const struct vos_es_sensor *current_sensor = &inventory->sensors[current_index];
            if (edge < current_sensor->dep_count) {
                next_edge[depth - 1u] = edge + 1u;
                uint32_t dependency_index = 0u;
                (void)find_sensor_index(inventory, current_sensor->dep_sensor_ids[edge],
                                        &dependency_index);
                if (color[dependency_index] == 1u) {
                    return VOS_ES_ERR_DEPENDENCY_CYCLE;
                }
                if (color[dependency_index] == 0u) {
                    color[dependency_index] = 1u;
                    sensor_stack[depth] = dependency_index;
                    next_edge[depth] = 0u;
                    ++depth;
                }
            } else {
                color[current_index] = 2u;
                --depth;
            }
        }
    }

    return VOS_ES_OK;
}

static int sensor_covers_rail_site(const struct vos_es_sensor *sensor,
                                   const struct vos_es_rail_spec *rail,
                                   uint32_t site_id)
{
    return sensor->family == VOS_ES_FAM_SUPPLY &&
           sensor->resource_id == rail->rail_id &&
           sensor->site_id == site_id &&
           (sensor->affected_island_mask & rail->island_mask) == rail->island_mask &&
           (rail->reaches_rot == 0u || sensor->rot_self_fault != 0u);
}

static int sensor_covers_clock_site(const struct vos_es_sensor *sensor,
                                    const struct vos_es_clock_spec *clock,
                                    uint32_t site_id)
{
    return sensor->family == VOS_ES_FAM_CLOCK &&
           sensor->resource_id == clock->clock_id &&
           sensor->site_id == site_id &&
           (sensor->affected_island_mask & clock->island_mask) == clock->island_mask &&
           (clock->reaches_rot == 0u || sensor->rot_self_fault != 0u) &&
           (clock->is_rot_slow_clock == 0u || sensor->clock.is_rot_slow_clock != 0u);
}

static int sensor_covers_datapath(const struct vos_es_sensor *sensor,
                                  const struct vos_es_datapath_spec *datapath)
{
    const uint32_t island_bit =
        (datapath->island_id < VOS_ES_MAX_ISLANDS) ? (1u << datapath->island_id) : 0u;
    return sensor->family == VOS_ES_FAM_TIMING &&
           sensor->resource_id == datapath->datapath_id &&
           island_bit != 0u &&
           (sensor->affected_island_mask & island_bit) == island_bit &&
           (datapath->reaches_rot == 0u || sensor->rot_self_fault != 0u);
}

enum vos_es_status vos_es_validate_topology(const struct vos_es_topology *topology,
                                            const struct vos_es_inventory *inventory)
{
    if (topology == NULL || inventory == NULL) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    if (topology->rail_count == 0u || topology->rail_count > VOS_ES_MAX_RAILS ||
        topology->clock_count == 0u || topology->clock_count > VOS_ES_MAX_CLOCKS ||
        topology->datapath_count == 0u || topology->datapath_count > VOS_ES_MAX_DATAPATHS ||
        topology->region_count == 0u || topology->region_count > VOS_ES_MAX_REGIONS ||
        inventory->sensor_count == 0u || inventory->sensor_count > VOS_ES_MAX_SENSORS) {
        return VOS_ES_ERR_EMPTY_TOPOLOGY;
    }
    if (topology->has_rot == 0u || topology->has_s0 == 0u || topology->has_s1 == 0u) {
        return VOS_ES_ERR_MISSING_BLOCK;
    }

    uint32_t has_rot_datapath = 0u;
    uint32_t has_s0_datapath = 0u;
    uint32_t has_s1_datapath = 0u;
    for (uint32_t i = 0u; i < topology->datapath_count; ++i) {
        if (topology->datapaths[i].block_class == VOS_ES_BLK_ROT) {
            has_rot_datapath = 1u;
        } else if (topology->datapaths[i].block_class == VOS_ES_BLK_S0) {
            has_s0_datapath = 1u;
        } else if (topology->datapaths[i].block_class == VOS_ES_BLK_S1) {
            has_s1_datapath = 1u;
        }
    }
    if (has_rot_datapath == 0u || has_s0_datapath == 0u || has_s1_datapath == 0u) {
        return VOS_ES_ERR_MISSING_BLOCK;
    }

    for (uint32_t i = 0u; i < inventory->sensor_count; ++i) {
        const enum vos_es_status status = vos_es_validate_sensor(&inventory->sensors[i]);
        if (status != VOS_ES_OK) {
            return status;
        }
    }

    const enum vos_es_status dependency_status = vos_es_check_dependencies(inventory);
    if (dependency_status != VOS_ES_OK) {
        return dependency_status;
    }

    for (uint32_t rail_index = 0u; rail_index < topology->rail_count; ++rail_index) {
        const struct vos_es_rail_spec *rail = &topology->rails[rail_index];
        if (rail->site_count == 0u || rail->site_count > VOS_ES_MAX_SITES_PER_NODE) {
            return VOS_ES_ERR_UNCOVERED_RAIL;
        }
        for (uint32_t site = 0u; site < rail->site_count; ++site) {
            int covered = 0;
            for (uint32_t sensor_index = 0u; sensor_index < inventory->sensor_count; ++sensor_index) {
                if (sensor_covers_rail_site(&inventory->sensors[sensor_index], rail,
                                            rail->site_ids[site])) {
                    covered = 1;
                    break;
                }
            }
            if (!covered) {
                return VOS_ES_ERR_UNCOVERED_RAIL;
            }
        }
    }

    for (uint32_t clock_index = 0u; clock_index < topology->clock_count; ++clock_index) {
        const struct vos_es_clock_spec *clock = &topology->clocks[clock_index];
        if (clock->site_count == 0u || clock->site_count > VOS_ES_MAX_SITES_PER_NODE) {
            return VOS_ES_ERR_UNCOVERED_CLOCK;
        }
        for (uint32_t site = 0u; site < clock->site_count; ++site) {
            int covered = 0;
            for (uint32_t sensor_index = 0u; sensor_index < inventory->sensor_count; ++sensor_index) {
                if (sensor_covers_clock_site(&inventory->sensors[sensor_index], clock,
                                             clock->site_ids[site])) {
                    covered = 1;
                    break;
                }
            }
            if (!covered) {
                return VOS_ES_ERR_UNCOVERED_CLOCK;
            }
        }
    }

    for (uint32_t path_index = 0u; path_index < topology->datapath_count; ++path_index) {
        const struct vos_es_datapath_spec *datapath = &topology->datapaths[path_index];
        int covered = 0;
        for (uint32_t sensor_index = 0u; sensor_index < inventory->sensor_count; ++sensor_index) {
            if (sensor_covers_datapath(&inventory->sensors[sensor_index], datapath)) {
                covered = 1;
                break;
            }
        }
        if (!covered) {
            return VOS_ES_ERR_UNCOVERED_DATAPATH;
        }
    }

    for (uint32_t region_index = 0u; region_index < topology->region_count; ++region_index) {
        const struct vos_es_region_spec *region = &topology->regions[region_index];
        if (region->occludes_backside != 0u) {
            return VOS_ES_ERR_BACKSIDE_OCCLUSION;
        }
        if (region->gap_free == 0u || region->declared_pitch_um == 0u) {
            return VOS_ES_ERR_UNCOVERED_REGION;
        }
        int covered = 0;
        int pitch_exceeded = 0;
        for (uint32_t sensor_index = 0u; sensor_index < inventory->sensor_count; ++sensor_index) {
            const struct vos_es_sensor *sensor = &inventory->sensors[sensor_index];
            if (sensor->family == VOS_ES_FAM_OPTICAL && sensor->resource_id == region->region_id &&
                (sensor->affected_island_mask & region->island_mask) == region->island_mask &&
                (region->reaches_rot == 0u || sensor->rot_self_fault != 0u)) {
                if (sensor->optical.site_pitch_um > region->declared_pitch_um) {
                    pitch_exceeded = 1;
                } else {
                    covered = 1;
                    break;
                }
            }
        }
        if (!covered) {
            return pitch_exceeded ? VOS_ES_ERR_PITCH_VIOLATION : VOS_ES_ERR_UNCOVERED_REGION;
        }
    }

    return VOS_ES_OK;
}

enum vos_es_status vos_es_controller_init(struct vos_es_controller *ctrl,
                                          const struct vos_es_topology *topology,
                                          const struct vos_es_inventory *inventory)
{
    if (ctrl == NULL) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    memset(ctrl, 0, sizeof(*ctrl));
    const enum vos_es_status status = vos_es_validate_topology(topology, inventory);
    if (status != VOS_ES_OK) {
        return status;
    }
    ctrl->inventory_valid = 1u;
    ctrl->inventory = *inventory;
    return VOS_ES_OK;
}

static enum vos_es_trip_class classify_sample(const struct vos_es_sensor *sensor,
                                              const struct vos_es_sample *sample)
{
    (void)sample->sw_operand_value;
    if (sample->sensor_disabled != 0u || sample->corrupt_constants != 0u ||
        sample->open_or_stuck_line != 0u || sample->stopped_reference != 0u ||
        sample->broken_transducer != 0u || sample->health_timeout != 0u) {
        return VOS_ES_TRIP_SENSOR_FAULT;
    }
    if (sample->transition_overrun != 0u) {
        return VOS_ES_TRIP_UNEXPECTED_DEACTIVATION;
    }
    if (sample->physically_inactive != 0u) {
        if (sensor->always_on == 0u && sample->table_off_authorized != 0u &&
            sample->consumer_reset_isolated != 0u) {
            return VOS_ES_TRIP_NONE;
        }
        return VOS_ES_TRIP_UNEXPECTED_DEACTIVATION;
    }

    switch (sensor->family) {
    case VOS_ES_FAM_SUPPLY:
        if (sample->voltage_uv < sensor->supply.voltage_min_uv ||
            sample->voltage_uv > sensor->supply.voltage_max_uv) {
            return VOS_ES_TRIP_SUPPLY_EXCURSION;
        }
        return VOS_ES_TRIP_NONE;
    case VOS_ES_FAM_CLOCK:
        if (sample->clock_stopped != 0u ||
            sample->period_ps < sensor->clock.period_min_ps ||
            sample->period_ps > sensor->clock.period_max_ps ||
            sample->high_ps < sensor->clock.high_min_ps ||
            sample->high_ps > sensor->clock.high_max_ps ||
            sample->low_ps < sensor->clock.low_min_ps ||
            sample->low_ps > sensor->clock.low_max_ps ||
            (uint64_t)sample->high_ps + sample->low_ps != sample->period_ps ||
            (uint64_t)sample->high_ps * 1000u < (uint64_t)sensor->clock.duty_min_permille * sample->period_ps ||
            (uint64_t)sample->high_ps * 1000u > (uint64_t)sensor->clock.duty_max_permille * sample->period_ps ||
            sample->edge_gap_ps > sensor->clock.missing_edge_max_ps) {
            return VOS_ES_TRIP_CLOCK_EXCURSION;
        }
        return VOS_ES_TRIP_NONE;
    case VOS_ES_FAM_TIMING:
        if (sample->slack_ps < sensor->timing.slack_min_ps) {
            return VOS_ES_TRIP_TIMING_MARGIN;
        }
        return VOS_ES_TRIP_NONE;
    case VOS_ES_FAM_OPTICAL:
        if (sample->photocurrent_na > sensor->optical.photocurrent_trip_na) {
            return VOS_ES_TRIP_OPTICAL_ILLUMINATION;
        }
        return VOS_ES_TRIP_NONE;
    default:
        return VOS_ES_TRIP_SENSOR_FAULT;
    }
}

enum vos_es_status vos_es_evaluate_step(struct vos_es_controller *ctrl,
                                        const struct vos_es_sample *samples,
                                        uint32_t sample_count,
                                        const struct vos_es_env_context *env)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u || samples == NULL ||
        sample_count == 0u || env == NULL) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    /* Hardware fail-stop boundary ignores sw_mask_requested, rot_cpu_alive,
       main_spine_clock_alive, firmware_mailbox_ready, and transport_ack_requested. */
    (void)env;

    int tripped = 0;
    int rot_bite = 0;

    for (uint32_t i = 0u; i < sample_count; ++i) {
        uint32_t sensor_index = 0u;
        if (!find_sensor_index(&ctrl->inventory, samples[i].sensor_id, &sensor_index)) {
            ctrl->rot_latch = 1u;
            ctrl->rot_watchdog_bite = 1u;
            ctrl->reset_hold = 1u;
            ctrl->last_trip_class = VOS_ES_TRIP_SENSOR_FAULT;
            ctrl->pending_firmware_consume = 1u;
            return VOS_ES_ERR_ROT_BITE;
        }
        const struct vos_es_sensor *sensor = &ctrl->inventory.sensors[sensor_index];
        const enum vos_es_trip_class trip_class = classify_sample(sensor, &samples[i]);
        if (trip_class != VOS_ES_TRIP_NONE) {
            tripped = 1;
            ctrl->rot_latch = 1u;
            ctrl->last_trip_class = (uint32_t)trip_class;
            ctrl->pending_firmware_consume = 1u;
            if (sensor->rot_self_fault != 0u) {
                rot_bite = 1;
                ctrl->rot_watchdog_bite = 1u;
                ctrl->reset_hold = 1u;
            } else {
                ctrl->frozen_island_mask |= sensor->affected_island_mask;
            }
        }
    }

    if (rot_bite || ctrl->rot_watchdog_bite != 0u) {
        return VOS_ES_ERR_ROT_BITE;
    }
    if (tripped) {
        return VOS_ES_ERR_TRIP_LATCHED;
    }
    return VOS_ES_OK;
}

enum vos_es_status vos_es_acknowledge_transport(struct vos_es_controller *ctrl,
                                                uint32_t island_mask)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    (void)island_mask;
    /* Transport acknowledgement cannot clear rot_latch, watchdog bite, or frozen islands. */
    if (ctrl->rot_watchdog_bite != 0u) {
        return VOS_ES_ERR_ROT_BITE;
    }
    if (ctrl->rot_latch != 0u) {
        return VOS_ES_ERR_TRIP_LATCHED;
    }
    return VOS_ES_OK;
}

enum vos_es_status vos_es_power_loss(struct vos_es_controller *ctrl)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    /* Unpowered latch is not claimed retained; hold reset and mark lost interval. */
    ctrl->rot_latch = 0u;
    ctrl->rot_watchdog_bite = 0u;
    ctrl->reset_hold = 1u;
    ctrl->last_trip_class = VOS_ES_TRIP_UNKNOWN_RESET_OR_POWER_LOSS;
    ctrl->pending_firmware_consume = 1u;
    ctrl->lost_accounting_interval = 1u;
    return VOS_ES_ERR_RESET_HELD;
}

enum vos_es_status vos_es_recover_reset(struct vos_es_controller *ctrl,
                                        uint32_t boundary_healthy,
                                        uint32_t reset_table_done)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    if (boundary_healthy == 0u || reset_table_done == 0u || ctrl->rot_latch != 0u) {
        return VOS_ES_ERR_RESET_HELD;
    }
    ctrl->reset_hold = 0u;
    ctrl->rot_watchdog_bite = 0u;
    ctrl->frozen_island_mask = 0u;
    return VOS_ES_OK;
}

enum vos_es_status vos_es_can_release_island(const struct vos_es_controller *ctrl,
                                             uint32_t island_id,
                                             uint32_t constants_ok,
                                             uint32_t enable_ok,
                                             uint32_t health_ok)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u || island_id >= VOS_ES_MAX_ISLANDS) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    if (ctrl->reset_hold != 0u || ctrl->rot_watchdog_bite != 0u) {
        return VOS_ES_ERR_RESET_HELD;
    }
    if ((ctrl->frozen_island_mask & (1u << island_id)) != 0u) {
        return VOS_ES_ERR_TRIP_LATCHED;
    }
    if (constants_ok == 0u || enable_ok == 0u || health_ok == 0u) {
        return VOS_ES_ERR_RETIRED_OR_UNBOUND;
    }
    return VOS_ES_OK;
}

enum vos_es_status vos_es_firmware_consume_event(struct vos_es_controller *ctrl,
                                                 struct vos_es_attested_event *out_event)
{
    if (ctrl == NULL || ctrl->inventory_valid == 0u || out_event == NULL) {
        return VOS_ES_ERR_INVALID_ARG;
    }
    const uint32_t hw_stopped =
        (ctrl->rot_latch != 0u || ctrl->rot_watchdog_bite != 0u || ctrl->reset_hold != 0u) ? 1u : 0u;
    if (ctrl->pending_firmware_consume == 0u || hw_stopped == 0u) {
        return VOS_ES_ERR_NO_HW_STOP;
    }

    struct vos_es_attested_event event;
    memset(&event, 0, sizeof(event));
    event.trip_class = ctrl->last_trip_class;
    event.known_trip = (ctrl->last_trip_class != VOS_ES_TRIP_NONE &&
                        ctrl->last_trip_class != VOS_ES_TRIP_UNKNOWN_RESET_OR_POWER_LOSS)
                           ? 1u
                           : 0u;
    ctrl->recurrent_containment_count += 1u;
    event.recurrent_count = ctrl->recurrent_containment_count;
    event.lost_accounting_interval = ctrl->lost_accounting_interval;

    if (ctrl->event_count < VOS_ES_MAX_ATTESTED_LOG) {
        ctrl->events[ctrl->event_count] = event;
        ctrl->event_count += 1u;
    }
    ctrl->pending_firmware_consume = 0u;
    ctrl->lost_accounting_interval = 0u;
    *out_event = event;
    return VOS_ES_OK;
}
