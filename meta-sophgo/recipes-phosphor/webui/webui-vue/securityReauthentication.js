// SPDX-License-Identifier: Apache-2.0
let pending;

export function requestSecurityReauthentication() {
  if (!pending) {
    pending = new Promise((resolve, reject) => {
      window.dispatchEvent(
        new CustomEvent("dongshan-security-reauthenticate", {
          detail: { resolve, reject },
        })
      );
    }).finally(() => {
      pending = undefined;
    });
  }
  return pending;
}

export function needsSecurityReauthentication(error) {
  return (
    error.response?.status === 403 &&
    error.response?.data?.error?.code ===
      "DongShan.Security.ReauthenticationRequired" &&
    !error.config?._securityRetried
  );
}
