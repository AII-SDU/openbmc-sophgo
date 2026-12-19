<template>
  <b-container fluid="xl">
    <h1>Security center</h1>
    <b-alert :show="!!message" :variant="failed ? 'danger' : 'success'">
      {{ message }}
    </b-alert>
    <p>
      Password history: {{ historyCount }} previous passwords. Security changes
      require password verification, valid for five minutes in the current
      session.
    </p>
    <b-button :disabled="busy" @click="verify">Verify identity now</b-button>
    <hr />
    <h2>Custom user permissions</h2>
    <p>
      Permissions restrict the user's base role; they cannot grant additional
      privileges. Use a local account with only Redfish/Web AccountTypes. IPMI,
      SSH, KVM and raw D-Bus access are not supported by a custom mask. Your own
      account and the local root recovery account are protected.
    </p>
    <b-form-group label="Existing username" label-for="permission-username">
      <b-form-input
        id="permission-username"
        v-model="username"
        autocomplete="off"
        maxlength="32"
      />
    </b-form-group>
    <b-form-checkbox-group
      v-model="privileges"
      :options="allowedPrivileges"
      aria-label="Allowed Redfish privileges"
    />
    <b-button :disabled="busy || !validUser" @click="loadPermissions">
      Read permissions
    </b-button>
    <b-button :disabled="busy || !validUser" @click="restrictInterfaces">
      Restrict account to Redfish/Web
    </b-button>
    <b-button :disabled="busy || !validUser" @click="savePermissions">
      Save permissions
    </b-button>
    <b-button :disabled="busy || !validUser" @click="removePermissions">
      Restore base role
    </b-button>
    <hr />
    <h2>Protected configuration backup</h2>
    <p>
      Exported configuration is encrypted and authenticated. Keep the backup
      passphrase separately: it is not saved on the BMC. Account passwords,
      private keys and session tokens are excluded. Validation does not restore
      configuration or return decrypted contents.
    </p>
    <b-form-group
      label="Backup passphrase (12–128 characters)"
      label-for="backup-passphrase"
    >
      <b-form-input
        id="backup-passphrase"
        v-model="passphrase"
        type="password"
        autocomplete="new-password"
        maxlength="128"
      />
    </b-form-group>
    <b-button :disabled="busy || passphrase.length < 12" @click="exportBackup">
      Download encrypted backup
    </b-button>
    <b-form-file
      v-model="backupFile"
      accept=".json,application/json"
      aria-label="Select encrypted configuration backup"
    />
    <b-button
      :disabled="busy || !backupFile || passphrase.length < 12"
      @click="validateBackup"
    >
      Validate backup integrity
    </b-button>
    <hr />
    <h2>Management audit</h2>
    <p>
      HTTP and IPMI records include user, source IP, UTC time, operation and
      result.
    </p>
    <b-button :disabled="busy" @click="loadAudit">Refresh audit</b-button>
    <b-button :disabled="busy || !entries.length" @click="downloadAudit">
      Download displayed audit
    </b-button>
    <b-table
      :items="entries"
      :fields="['Time', 'UserName', 'ClientIP', 'Operation', 'Status']"
      :per-page="50"
      :current-page="page"
      small
      responsive
      show-empty
    />
    <b-pagination v-model="page" :total-rows="entries.length" :per-page="50" />
  </b-container>
</template>

<script>
import api from "@/store/api";
import { requestSecurityReauthentication } from "./securityReauthentication";
const root = "/redfish/v1/AccountService/Oem/DongShan/Security";
export default {
  name: "SecurityCenter",
  data() {
    return {
      policy: {},
      username: "",
      privileges: [],
      allowedPrivileges: [
        "Login",
        "ConfigureSelf",
        "ConfigureComponents",
        "ConfigureManager",
      ],
      passphrase: "",
      backupFile: null,
      entries: [],
      page: 1,
      busy: false,
      message: "",
      failed: false,
    };
  },
  computed: {
    historyCount() {
      return this.policy.PasswordHistoryCount == null
        ? "Unknown"
        : this.policy.PasswordHistoryCount;
    },
    validUser() {
      return /^[A-Za-z0-9_-]{1,32}$/.test(this.username);
    },
  },
  async created() {
    await this.run(async () => {
      this.policy = (await api.get(root)).data;
    });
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
          "Operation failed or verification cancelled.";
      } finally {
        this.busy = false;
      }
    },
    async verify() {
      await this.run(() => requestSecurityReauthentication());
    },
    async loadPermissions() {
      await this.run(async () => {
        const { data } = await api.get(root + "/Permissions/" + this.username);
        this.privileges = data.AllowedPrivileges || [];
        this.message = data.Customized
          ? "Custom permissions loaded."
          : "No custom mask: base role applies.";
      });
    },
    async restrictInterfaces() {
      await this.run(async () => {
        await api.patch(
          "/redfish/v1/AccountService/Accounts/" + this.username,
          {
            AccountTypes: ["Redfish"],
          }
        );
        this.message = "Account now has Redfish/Web-only access.";
      });
    },
    async savePermissions() {
      await this.run(async () => {
        await api.put(root + "/Permissions/" + this.username, {
          AllowedPrivileges: this.privileges,
        });
        this.message = "Custom permissions saved.";
      });
    },
    async removePermissions() {
      await this.run(async () => {
        await api.delete(root + "/Permissions/" + this.username);
        this.message = "Custom mask removed; base role applies.";
      });
    },
    download(value, name) {
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(value, null, 2)], { type: "application/json" })
      );
      const link = document.createElement("a");
      link.href = url;
      link.download = name;
      link.click();
      URL.revokeObjectURL(url);
    },
    async exportBackup() {
      await this.run(async () => {
        try {
          const { data } = await api.post(
            root + "/Actions/ExportConfiguration",
            {
              Passphrase: this.passphrase,
            }
          );
          this.download(data, "dongshan-configuration-encrypted.json");
        } finally {
          this.passphrase = "";
        }
      });
    },
    async validateBackup() {
      await this.run(async () => {
        try {
          if (this.backupFile.size > 1100000)
            throw new Error("Oversized backup");
          const backup = JSON.parse(await this.backupFile.text());
          const { data } = await api.post(
            root + "/Actions/ValidateConfiguration",
            {
              Passphrase: this.passphrase,
              Backup: backup,
            }
          );
          this.message =
            "Backup integrity verified: " + data.FileCount + " files.";
        } finally {
          this.passphrase = "";
        }
      });
    },
    async loadAudit() {
      await this.run(async () => {
        this.entries = (
          await api.get(root + "/AuditLog")
        ).data.Entries.reverse();
        this.page = 1;
      });
    },
    downloadAudit() {
      this.download(this.entries, "dongshan-management-audit.json");
    },
  },
};
</script>
