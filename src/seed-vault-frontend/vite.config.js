import { execSync } from 'node:child_process';
import react from '@vitejs/plugin-react';
import { icpBindgen } from '@icp-sdk/bindgen/plugins/vite';
import { defineConfig } from 'vite';

const environment = process.env.ICP_ENVIRONMENT || 'local';
const CANISTER_NAMES = ['seed-vault-backend'];

function getCanisterId(name) {
  return execSync(`icp canister status ${name} -e ${environment} --id-only`, {
    encoding: 'utf-8',
  }).trim();
}

function getDevServerConfig() {
  const networkStatus = JSON.parse(
    execSync(`icp network status -e ${environment} --json`, {
      encoding: 'utf-8',
    }),
  );
  const canisterParams = CANISTER_NAMES.map(
    (name) => `PUBLIC_CANISTER_ID:${name}=${getCanisterId(name)}`,
  ).join('&');

  return {
    headers: {
      'Set-Cookie': `ic_env=${encodeURIComponent(
        `ic_root_key=${networkStatus.root_key}&${canisterParams}`,
      )}; SameSite=Lax;`,
    },
    proxy: {
      '/api': {
        target: networkStatus.api_url,
        changeOrigin: true,
      },
    },
  };
}

export default defineConfig(({ command }) => ({
  build: {
    emptyOutDir: true,
  },
  optimizeDeps: {
    esbuildOptions: {
      define: {
        global: 'globalThis',
      },
    },
  },
  plugins: [
    react(),
    icpBindgen({
      didFile: '../seed-vault-backend/seed_vault_backend.did',
      outDir: './src/bindings',
    }),
  ],
  ...(command === 'serve' ? { server: getDevServerConfig() } : {}),
}));
