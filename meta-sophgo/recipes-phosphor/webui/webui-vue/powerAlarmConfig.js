import api from "@/store/api";

export function validPowerLimits(sensor) {
  return (
    Number.isFinite(sensor.warning) &&
    Number.isFinite(sensor.critical) &&
    Number.isFinite(sensor.minimum) &&
    Number.isFinite(sensor.maximum) &&
    sensor.warning >= Math.max(0, sensor.minimum) &&
    sensor.critical > 0 &&
    sensor.warning <= sensor.critical &&
    sensor.critical <= sensor.maximum
  );
}

export function powerAlarmSensor({ data, headers = {} }) {
  if (
    data.ReadingType !== "Power" ||
    data.ReadingUnits !== "W" ||
    !headers.allow?.split(",").some((verb) => verb.trim() === "PATCH")
  ) {
    return null;
  }
  const sensor = {
    uri: data["@odata.id"],
    name: data.Name,
    reading: data.Reading,
    health: data.Status?.Health,
    warning: data.Thresholds?.UpperCaution?.Reading,
    critical: data.Thresholds?.UpperCritical?.Reading,
    minimum: data.ReadingRangeMin,
    maximum: data.ReadingRangeMax,
    saving: false,
  };
  if (!sensor.uri || !validPowerLimits(sensor)) return null;
  sensor.savedWarning = sensor.warning;
  sensor.savedCritical = sensor.critical;
  return sensor;
}

export async function loadPowerAlarmSensors() {
  const { data } = await api.get("/redfish/v1/Chassis");
  const collections = await Promise.all(
    data.Members.map(({ "@odata.id": uri }) => api.get(`${uri}/Sensors`))
  );
  const uris = [
    ...new Set(
      collections.flatMap(({ data }) =>
        data.Members.map((member) => member["@odata.id"])
      )
    ),
  ];
  const responses = await Promise.all(uris.map((uri) => api.get(uri)));
  return responses.map(powerAlarmSensor).filter(Boolean);
}

export async function savePowerAlarmSensor(sensor) {
  if (!validPowerLimits(sensor)) throw new Error("Invalid power thresholds");
  await api.patch(sensor.uri, {
    Thresholds: {
      UpperCaution: { Reading: sensor.warning },
      UpperCritical: { Reading: sensor.critical },
    },
  });
  // Do not show success from a PATCH response alone: verify the live values.
  const updated = powerAlarmSensor(await api.get(sensor.uri));
  if (
    !updated ||
    updated.warning !== sensor.warning ||
    updated.critical !== sensor.critical
  ) {
    throw new Error("Power threshold readback failed");
  }
  return updated;
}
