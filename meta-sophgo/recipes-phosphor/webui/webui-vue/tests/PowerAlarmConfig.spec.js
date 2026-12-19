import api from "@/store/api";
import {
  loadPowerAlarmSensors,
  powerAlarmSensor,
  savePowerAlarmSensor,
  validPowerLimits,
} from "@/views/ResourceManagement/powerAlarmConfig";

jest.mock("@/store/api", () => ({
  get: jest.fn(),
  patch: jest.fn(),
}));

const response = () => ({
  headers: { allow: "GET, HEAD, PATCH" },
  data: {
    "@odata.id": "/redfish/v1/Chassis/SG2042/Sensors/power_PSU2_Input_Power",
    Name: "PSU2 Input Power",
    ReadingType: "Power",
    ReadingUnits: "W",
    Reading: 188.125,
    Status: { Health: "OK" },
    ReadingRangeMin: 0,
    ReadingRangeMax: 3000,
    Thresholds: {
      UpperCaution: { Reading: 1000 },
      UpperCritical: { Reading: 1200 },
    },
  },
});

describe("Power alarm configuration", () => {
  beforeEach(() => jest.resetAllMocks());

  it("keeps real readings, discovered URI and limits", () => {
    const sensor = powerAlarmSensor(response());
    expect(sensor.reading).toBe(188.125);
    expect(sensor.warning).toBe(1000);
    expect(sensor.savedCritical).toBe(1200);
    expect(sensor.uri).toBe(response().data["@odata.id"]);
  });

  it.each([
    ["", 1200],
    [NaN, 1200],
    [-1, 1200],
    [1300, 1200],
    [1000, Infinity],
    [1000, 3001],
    [0, 0],
    [1000, null],
  ])("rejects warning %s and critical %s", (warning, critical) => {
    expect(
      validPowerLimits({ ...powerAlarmSensor(response()), warning, critical })
    ).toBe(false);
  });

  it.each([
    [0, 1],
    [175.25, 210.75],
    [3000, 3000],
  ])("accepts warning %s and critical %s", (warning, critical) => {
    expect(
      validPowerLimits({ ...powerAlarmSensor(response()), warning, critical })
    ).toBe(true);
  });

  it("does not offer editing for read-only power or voltage sensors", () => {
    const readOnly = response();
    readOnly.headers.allow = "GET, HEAD";
    expect(powerAlarmSensor(readOnly)).toBeNull();
    const voltage = response();
    voltage.data.ReadingType = "Voltage";
    expect(powerAlarmSensor(voltage)).toBeNull();
    const absentThreshold = response();
    delete absentThreshold.data.Thresholds.UpperCritical;
    expect(powerAlarmSensor(absentThreshold)).toBeNull();
  });

  it("discovers chassis and sensor URIs without hardcoded PSU or chassis IDs", async () => {
    const sample = response();
    api.get.mockImplementation((uri) => {
      if (uri === "/redfish/v1/Chassis") {
        return Promise.resolve({
          data: {
            Members: [{ "@odata.id": "/redfish/v1/Chassis/OtherBoard" }],
          },
        });
      }
      if (uri.endsWith("/OtherBoard/Sensors")) {
        return Promise.resolve({
          data: { Members: [{ "@odata.id": sample.data["@odata.id"] }] },
        });
      }
      return Promise.resolve(sample);
    });
    const sensors = await loadPowerAlarmSensors();
    expect(api.get).toHaveBeenCalledWith(
      "/redfish/v1/Chassis/OtherBoard/Sensors"
    );
    expect(sensors).toHaveLength(1);
  });

  it("patches real threshold fields, not power cap, then verifies readback", async () => {
    const sensor = {
      ...powerAlarmSensor(response()),
      warning: 175.25,
      critical: 210.75,
    };
    const updated = response();
    updated.data.Thresholds.UpperCaution.Reading = sensor.warning;
    updated.data.Thresholds.UpperCritical.Reading = sensor.critical;
    api.patch.mockResolvedValue({ status: 204 });
    api.get.mockResolvedValue(updated);
    const saved = await savePowerAlarmSensor(sensor);
    expect(api.patch).toHaveBeenCalledWith(sensor.uri, {
      Thresholds: {
        UpperCaution: { Reading: 175.25 },
        UpperCritical: { Reading: 210.75 },
      },
    });
    expect(saved.savedWarning).toBe(175.25);
  });

  it("rejects unauthorized writes without showing success or reading back", async () => {
    api.patch.mockRejectedValue(new Error("403"));
    await expect(
      savePowerAlarmSensor(powerAlarmSensor(response()))
    ).rejects.toThrow("403");
    expect(api.get).not.toHaveBeenCalled();
  });

  it("rejects wrong live values even after HTTP success", async () => {
    api.patch.mockResolvedValue({ status: 204 });
    api.get.mockResolvedValue(response());
    await expect(
      savePowerAlarmSensor({ ...powerAlarmSensor(response()), warning: 500 })
    ).rejects.toThrow("readback");
  });

  it("never submits invalid values", async () => {
    await expect(
      savePowerAlarmSensor({ ...powerAlarmSensor(response()), warning: -1 })
    ).rejects.toThrow("Invalid");
    expect(api.patch).not.toHaveBeenCalled();
  });
});
