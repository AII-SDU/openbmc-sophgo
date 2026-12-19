<template>
  <b-container fluid="xl">
    <h1>SNMP Trap destinations</h1>
    <p>
      Configure the active SG2042 SNMP Agent's event receivers. SNMPv3 uses
      SHA-256 authentication and AES privacy. The receiver must trust this BMC's
      engineID and have matching user keys. Trap users are separate from BMC
      login accounts.
    </p>
    <b-alert
      :show="!!message"
      :variant="failed ? 'danger' : 'success'"
      role="status"
    >
      {{ message }}
    </b-alert>
    <b-alert :show="!!state.OtherTrapConfigurationPresent" variant="warning">
      A separate CLI-managed traps.conf exists. It remains active and is not
      edited here; do not configure the same receiver twice.
    </b-alert>
    <b-button :disabled="busy" @click="reload">Refresh destinations</b-button>
    <b-table
      :items="state.Destinations"
      :fields="['Address', 'Port', 'Version', 'UserName', 'Enabled', 'actions']"
      primary-key="Id"
      responsive
      show-empty
      :busy="busy"
    >
      <template #cell(actions)="row">
        <b-button :disabled="busy" size="sm" @click="edit(row.item)"
          >Edit</b-button
        >
        <b-button
          :disabled="busy"
          size="sm"
          variant="danger"
          @click="remove(row.item)"
        >
          Delete
        </b-button>
      </template>
    </b-table>
    <h2>{{ editingId ? "Edit destination" : "Add destination" }}</h2>
    <b-form @submit.prevent="save">
      <b-form-group
        label="Receiver IPv4 / IPv6 address"
        label-for="trap-address"
      >
        <b-form-input
          id="trap-address"
          v-model.trim="draft.Address"
          :disabled="busy"
          required
          maxlength="45"
        />
      </b-form-group>
      <b-form-group label="UDP port" label-for="trap-port">
        <b-form-input
          id="trap-port"
          v-model.number="draft.Port"
          :disabled="busy"
          type="number"
          min="1"
          max="65535"
          required
        />
      </b-form-group>
      <b-form-group label="Protocol" label-for="trap-version">
        <b-form-select
          id="trap-version"
          v-model="draft.Version"
          :disabled="busy"
          :options="versions"
          @change="clearSecrets"
        />
      </b-form-group>
      <b-form-checkbox v-model="draft.Enabled" :disabled="busy"
        >Enabled</b-form-checkbox
      >
      <div v-if="draft.Version === 'v3'">
        <b-form-group
          label="Dedicated SNMPv3 receiver username"
          label-for="trap-user"
          description="Do not reuse a BMC SNMP query or CLI Trap user. Receivers sharing a username must use the same passwords."
        >
          <b-form-input
            id="trap-user"
            v-model="draft.UserName"
            :disabled="busy"
            autocomplete="off"
            maxlength="32"
            required
          />
        </b-form-group>
        <b-form-group
          label="SHA-256 authentication password"
          label-for="trap-auth"
        >
          <b-form-input
            id="trap-auth"
            v-model="draft.AuthenticationPassword"
            :disabled="busy"
            type="password"
            autocomplete="new-password"
            maxlength="64"
          />
        </b-form-group>
        <b-form-group
          label="AES privacy password (different from authentication)"
          label-for="trap-privacy"
        >
          <b-form-input
            id="trap-privacy"
            v-model="draft.PrivacyPassword"
            :disabled="busy"
            type="password"
            autocomplete="new-password"
            maxlength="64"
          />
        </b-form-group>
      </div>
      <div v-else>
        <b-alert show variant="warning">
          SNMPv2c sends the community and event contents without encryption.
          Prefer SNMPv3 authPriv. This setting does not enable v2c GET/SET
          access.
        </b-alert>
        <b-form-group
          label="Dedicated receiver community"
          label-for="trap-community"
        >
          <b-form-input
            id="trap-community"
            v-model="draft.Community"
            :disabled="busy"
            type="password"
            autocomplete="new-password"
            maxlength="64"
          />
        </b-form-group>
      </div>
      <p>
        Credentials require 12–64 characters: letters, digits or
        !@#$%&amp;*_=+:,./?-. Saved secrets are never returned. While editing,
        leave a credential blank to retain it; a new username/protocol requires
        new credentials.
      </p>
      <b-form-checkbox v-model="allowInsecure" :disabled="busy">
        I understand and accept plaintext SNMPv2c for enabled v2c destinations.
      </b-form-checkbox>
      <p>
        Saving briefly restarts snmpd. A failed application attempts to restore
        the previous configuration.
      </p>
      <b-button
        type="submit"
        variant="primary"
        :disabled="
          busy || !uri || (!editingId && state.Destinations.length >= 8)
        "
      >
        {{ editingId ? "Save destination" : "Add destination" }}
      </b-button>
      <b-button :disabled="busy" @click="reset"
        >Cancel edit / clear secrets</b-button
      >
    </b-form>
  </b-container>
</template>

<script>
import api from "@/store/api";
import {
  emptyDestination,
  updatePayload,
  removePayload,
  discoverTrapConfiguration,
  applyTrapConfiguration,
} from "./snmpTrapConfig";

export default {
  name: "SnmpTraps",
  data() {
    return {
      uri: "",
      state: { Revision: "0", Destinations: [] },
      draft: emptyDestination(),
      editingId: null,
      allowInsecure: false,
      busy: false,
      message: "",
      failed: false,
      versions: [
        { value: "v3", text: "SNMPv3 authPriv (SHA-256 / AES)" },
        { value: "v2c", text: "SNMPv2c (plaintext compatibility)" },
      ],
    };
  },
  created() {
    this.reload();
  },
  beforeDestroy() {
    this.clearSecrets();
  },
  methods: {
    async run(operation) {
      this.busy = true;
      this.message = "";
      this.failed = false;
      try {
        await operation();
      } catch (error) {
        this.failed = true;
        this.message =
          error.response?.data?.error?.message ||
          error.message ||
          "SNMP configuration failed.";
      } finally {
        this.clearSecrets();
        this.busy = false;
      }
    },
    clearSecrets() {
      this.draft.AuthenticationPassword = "";
      this.draft.PrivacyPassword = "";
      this.draft.Community = "";
    },
    reset() {
      this.draft = emptyDestination();
      this.editingId = null;
    },
    edit(item) {
      this.reset();
      this.editingId = item.Id;
      for (const key of ["Address", "Port", "Version", "Enabled", "UserName"]) {
        if (item[key] !== undefined) this.draft[key] = item[key];
      }
    },
    async reload() {
      await this.run(async () => {
        const result = await discoverTrapConfiguration(api);
        this.uri = result.uri;
        this.state = result.state;
        this.reset();
      });
    },
    async save() {
      await this.run(async () => {
        const payload = updatePayload(
          this.state,
          this.draft,
          this.editingId,
          this.allowInsecure
        );
        this.state = await applyTrapConfiguration(api, this.uri, payload);
        this.reset();
        this.message = "Trap configuration applied and verified.";
      });
    },
    async remove(item) {
      const confirmed = await this.$bvModal.msgBoxConfirm(
        "Delete Trap destination " + item.Address + ":" + item.Port + "?",
        { title: "Delete Trap destination", okVariant: "danger" }
      );
      if (!confirmed) return;
      await this.run(async () => {
        const payload = removePayload(this.state, item.Id, this.allowInsecure);
        this.state = await applyTrapConfiguration(api, this.uri, payload);
        this.reset();
        this.message = "Trap destination deleted and configuration verified.";
      });
    },
  },
};
</script>
