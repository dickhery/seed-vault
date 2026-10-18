import { AuthClient } from '@icp-sdk/auth/client';
import { safeGetCanisterEnv } from '@icp-sdk/core/agent/canister-env';
import { createActor } from './bindings/seed_vault_backend';

const LOCAL_GATEWAY_PORT = '8000';
const LOCAL_INTERNET_IDENTITY_CANISTER_ID = 'rdmx6-jaaaa-aaaaa-aaadq-cai';

const canisterEnv = safeGetCanisterEnv();

export const backendCanisterId = canisterEnv?.['PUBLIC_CANISTER_ID:seed-vault-backend'];

function getAgentOptions(identity) {
  const agentOptions = {
    rootKey: canisterEnv?.IC_ROOT_KEY,
  };

  if (typeof window !== 'undefined') {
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
  if (typeof window === 'undefined') {
    return 'https://id.ai';
  }

  const hostname = window.location.hostname;
  const isLocalHost =
    hostname === 'localhost' || hostname === '127.0.0.1' || hostname.endsWith('.localhost');

  if (isLocalHost) {
    return `http://${LOCAL_INTERNET_IDENTITY_CANISTER_ID}.localhost:${LOCAL_GATEWAY_PORT}`;
  }

  return 'https://id.ai';
}

export async function createAuthClient() {
  return AuthClient.create({ idleOptions: { disableIdle: true } });
}
