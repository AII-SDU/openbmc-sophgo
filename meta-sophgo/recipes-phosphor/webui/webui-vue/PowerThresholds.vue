<template>
  <page-section class="mt-5" :section-title="$t('powerAlarm.title')">
    <p>{{ $t("powerAlarm.description") }}</p>
    <b-alert :show="!!error" variant="danger" role="alert">{{ error }}</b-alert>
    <b-button
      class="mb-3"
      variant="secondary"
      :disabled="busy || saving"
      data-test-id="power-alarms-refresh"
      @click="refresh"
    >
      {{ $t("global.action.refresh") }}
    </b-button>
    <b-table
      responsive
      show-empty
      :items="sensors"
      :fields="fields"
      :busy="busy"
      :empty-text="$t('powerAlarm.empty')"
    >
      <template #cell(reading)="{ value }">
        {{
          Number.isFinite(value)
            ? `${value} W`
            : $t("global.status.notAvailable")
        }}
      </template>
      <template #cell(warning)="{ item, index }">
        <b-form-input
          :id="`power-warning-${index}`"
          v-model.number="item.warning"
          type="number"
          step="any"
          :min="Math.max(0, item.minimum)"
          :max="item.maximum"
          :aria-label="`${item.name} ${$t('powerAlarm.warning')}`"
          :disabled="item.saving || busy"
          :state="valid(item) ? null : false"
          data-test-id="power-alarm-warning"
        />
      </template>
      <template #cell(critical)="{ item, index }">
        <b-form-input
          :id="`power-critical-${index}`"
          v-model.number="item.critical"
          type="number"
          step="any"
          :min="Math.max(0, item.minimum)"
          :max="item.maximum"
          :aria-label="`${item.name} ${$t('powerAlarm.critical')}`"
          :disabled="item.saving || busy"
          :state="valid(item) ? null : false"
          data-test-id="power-alarm-critical"
        />
        <small v-if="!valid(item)" class="text-danger" role="alert">
          {{ $t("powerAlarm.invalid", { max: item.maximum }) }}
        </small>
      </template>
      <template #cell(actions)="{ item }">
        <b-button
          variant="primary"
          :disabled="busy || item.saving || !valid(item) || !changed(item)"
          data-test-id="power-alarm-save"
          @click="save(item)"
        >
          {{ $t("global.action.save") }}
        </b-button>
      </template>
    </b-table>
  </page-section>
</template>

<script>
import PageSection from "@/components/Global/PageSection";
import BVToastMixin from "@/components/Mixins/BVToastMixin";
import {
  loadPowerAlarmSensors,
  savePowerAlarmSensor,
  validPowerLimits,
} from "./powerAlarmConfig";

export default {
  name: "PowerThresholds",
  components: { PageSection },
  mixins: [BVToastMixin],
  data() {
    return { sensors: [], busy: false, error: "" };
  },
  computed: {
    saving() {
      return this.sensors.some((sensor) => sensor.saving);
    },
    fields() {
      return [
        { key: "name", label: this.$t("powerAlarm.sensor") },
        { key: "reading", label: this.$t("powerAlarm.reading") },
        { key: "health", label: this.$t("powerAlarm.health") },
        { key: "warning", label: this.$t("powerAlarm.warning") },
        { key: "critical", label: this.$t("powerAlarm.critical") },
        { key: "actions", label: this.$t("powerAlarm.actions") },
      ];
    },
  },
  created() {
    this.refresh();
  },
  methods: {
    valid: validPowerLimits,
    changed(sensor) {
      return (
        sensor.warning !== sensor.savedWarning ||
        sensor.critical !== sensor.savedCritical
      );
    },
    async refresh() {
      this.busy = true;
      this.error = "";
      try {
        this.sensors = await loadPowerAlarmSensors();
      } catch (error) {
        this.error = this.$t("powerAlarm.loadError");
      } finally {
        this.busy = false;
      }
    },
    async save(sensor) {
      if (!this.valid(sensor) || sensor.saving || !this.changed(sensor)) return;
      sensor.saving = true;
      this.error = "";
      try {
        Object.assign(sensor, await savePowerAlarmSensor(sensor));
        this.successToast(this.$t("powerAlarm.saved"));
      } catch (error) {
        this.error = this.$t("powerAlarm.saveError");
      } finally {
        sensor.saving = false;
      }
    },
  },
  i18n: {
    messages: {
      "en-US": {
        powerAlarm: {
          title: "Power alarm thresholds",
          description:
            "Set warning and critical upper limits for each supported power sensor. Values are in watts and survive BMC restarts. Alarms do not cap power or switch off the server. Refresh reloads values and discards unsaved edits.",
          sensor: "Sensor",
          reading: "Current reading",
          health: "Health",
          warning: "Upper warning (W)",
          critical: "Upper critical (W)",
          actions: "Actions",
          empty: "No power sensors with configurable alarm thresholds found.",
          invalid: "Require 0 ≤ warning ≤ critical ≤ %{max} W; critical > 0.",
          loadError: "Could not load power alarm thresholds. Please refresh.",
          saveError:
            "Could not save or verify thresholds. Check permissions, limits and BMC storage, then refresh to check the active values.",
          saved: "Power alarm thresholds saved and verified.",
        },
      },
      "zh-CN": {
        powerAlarm: {
          title: "功率告警门限",
          description:
            "分别设置受支持功率传感器的预警和严重告警上限，单位为瓦，BMC 重启后保留。告警不会限制功率或关闭主机。刷新会丢弃未保存的修改。",
          sensor: "传感器",
          reading: "当前功率",
          health: "健康状态",
          warning: "预警上限（W）",
          critical: "严重告警上限（W）",
          actions: "操作",
          empty: "未发现支持自定义告警门限的功率传感器。",
          invalid: "需满足 0 ≤ 预警 ≤ 严重告警 ≤ %{max} W，严重告警须大于 0。",
          loadError: "无法加载功率告警门限，请刷新重试。",
          saveError:
            "无法保存或回读门限，请检查权限、数值及 BMC 存储，再刷新确认生效值。",
          saved: "功率告警门限已保存并回读确认。",
        },
      },
    },
  },
};
</script>
