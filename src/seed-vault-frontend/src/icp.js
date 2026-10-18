import {
  AuthClient,
  IdbStorage,
  KEY_STORAGE_DELEGATION,
  KEY_STORAGE_KEY,
} from "@icp-sdk/auth/client";
import { safeGetCanisterEnv } from "@icp-sdk/core/agent/canister-env";
import { createActor } from "./bindings/seed_vault_backend";

const LOCAL_GATEWAY_PORT = "8000";
const LOCAL_INTERNET_IDENTITY_CANISTER_ID = "rdmx6-jaaaa-aaaaa-aaadq-cai";

const canisterEnv = safeGetCanisterEnv();

export const backendCanisterId =
  canisterEnv?.["PUBLIC_CANISTER_ID:seed-vault-backend"];

function getAgentOptions(identity) {
  const agentOptions = {
    rootKey: canisterEnv?.IC_ROOT_KEY,
  };

  if (typeof window !== "undefined") {
    agentOptions.host = window.location.origin;
  }

  if (identity) {
    agentOptions.identity = identity;
  }

  return agentOptions;
}

export function createBackendActor(identity) {
  if (!backendCanisterId) {
    return null;
  }

  return createActor(backendCanisterId, {
    agentOptions: getAgentOptions(identity),
  });
}

export function getIdentityProviderUrl() {
  if (typeof window === "undefined") {
    return "https://id.ai";
  }

  const hostname = window.location.hostname;
  const isLocalHost =
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname.endsWith(".localhost");

  if (isLocalHost) {
    return `http://${LOCAL_INTERNET_IDENTITY_CANISTER_ID}.localhost:${LOCAL_GATEWAY_PORT}`;
  }

  return "https://id.ai";
}

let authClientPromise;
export function createAuthClient() {
  // A refresh locks the vault. Signing credentials stay in this tab's memory.
  authClientPromise ??= (async () => {
    try {
      const legacy = new IdbStorage();
      await legacy.remove(KEY_STORAGE_DELEGATION);
      await legacy.remove(KEY_STORAGE_KEY);
    } catch (_) {
      /* IndexedDB may be disabled; no new credentials use it. */
    }
    const values = new Map();
    return AuthClient.create({
      idleOptions: { disableIdle: true },
      storage: {
        get: async (key) => values.get(key) ?? null,
        set: async (key, value) => {
          values.set(key, value);
        },
        remove: async (key) => {
          values.delete(key);
        },
      },
    });
  })();
  return authClientPromise;
}
