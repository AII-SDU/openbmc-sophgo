<template>
  <b-modal
    id="security-reauthentication"
    v-model="visible"
    title="Verify your identity"
    :no-close-on-backdrop="busy"
    :no-close-on-esc="busy"
    :hide-header-close="busy"
    :ok-disabled="busy || !password"
    :cancel-disabled="busy"
    @ok="verify"
    @hidden="cancel"
  >
    <p>
      Re-enter your current password before this security-sensitive operation.
    </p>
    <b-alert :show="!!error" variant="danger">{{ error }}</b-alert>
    <b-form @submit.prevent="verify">
      <b-form-group
        label="Current password"
        label-for="security-current-password"
      >
        <b-form-input
          id="security-current-password"
          v-model="password"
          type="password"
          autocomplete="current-password"
          maxlength="1024"
          :disabled="busy"
          autofocus
        />
      </b-form-group>
    </b-form>
  </b-modal>
</template>

<script>
import api from "@/store/api";
export default {
  name: "SecurityReauthentication",
  data() {
    return {
      visible: false,
      password: "",
      error: "",
      busy: false,
      request: null,
    };
  },
  mounted() {
    window.addEventListener("dongshan-security-reauthenticate", this.open);
  },
  beforeDestroy() {
    window.removeEventListener("dongshan-security-reauthenticate", this.open);
    this.cancel();
  },
  methods: {
    open(event) {
      this.request = event.detail;
      this.password = "";
      this.error = "";
      this.visible = true;
    },
    async verify(event) {
      if (event?.preventDefault) event.preventDefault();
      if (this.busy || !this.password) return;
      this.busy = true;
      this.error = "";
      try {
        await api.post(
          "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate",
          { Password: this.password }
        );
        const request = this.request;
        this.request = null;
        this.visible = false;
        request?.resolve();
      } catch {
        this.error =
          "Verification failed. Check your password and account status.";
      } finally {
        this.password = "";
        this.busy = false;
      }
    },
    cancel() {
      this.password = "";
      this.request?.reject(new Error("Security verification cancelled"));
      this.request = null;
    },
  },
};
</script>
