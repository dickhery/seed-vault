import { useEffect, useMemo, useRef, useState } from "react";
import { Principal } from "@icp-sdk/core/principal";
import CryptoJS from "crypto-js";
import {
  DerivedPublicKey,
  EncryptedVetKey,
  TransportSecretKey,
} from "@icp-sdk/vetkeys";
import {
  keyFromVetKey,
  encryptVault,
  decryptVault,
  decryptLegacy,
  isCurrentCipher,
  purgeLegacyPlaintext,
} from "./vault-crypto";
import {
  backendCanisterId,
  createAuthClient,
  createBackendActor,
  getIdentityProviderUrl,
} from "./icp";

const LEDGER_FEE_E8S = 10_000;
const MAX_SEED_CHARS = 420;
const MAX_SEED_NAME_CHARS = 100;
const SEED_NAME_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9 _-]*[A-Za-z0-9])?$/u;
const SEED_TTL_MS = 60 * 1000;
const APP_STEPS = [
  {
    title: "Sign in with Internet Identity",
    description:
      "Use Internet Identity to open your private vault without creating a username or password.",
  },
  {
    title: "Fund your personal vault account",
    description:
      "Copy the generated account ID, send ICP to it, and the app will use that balance for secure actions.",
  },
  {
    title: "Save an encrypted secret",
    description:
      "Your password, recovery phrase, or other secret is encrypted in the browser before the ciphertext is stored on chain.",
  },
  {
    title: "Reveal only when you need it",
    description:
      "Decryption happens client-side, and the revealed value auto-clears after 60 seconds for safety.",
  },
];
const SAFETY_NOTES = [
  "Plaintext is encrypted before it is sent to the canister.",
  "Seed names are visible only after you authenticate with your own Internet Identity.",
  "Revealed secrets stay in memory only and clear after 60 seconds or when you leave the tab.",
  "Use trusted devices only. The app helps, but browser extensions and shared machines can still be risky.",
];
const PREP_CHECKLIST = [
  "Keep an offline backup for any critical wallet recovery phrase.",
  "Start with a small ICP deposit so you can test the workflow comfortably.",
  "Use a clear label so you can recognize the right secret without revealing it.",
  "Only reveal or copy secrets when you are ready to use them immediately.",
];
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function toHex(bytes = []) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function wordArrayToUint8(wordArray) {
  const words = wordArray.words;
  const sigBytes = wordArray.sigBytes;
  const bytes = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i += 1) {
    bytes[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return bytes;
}

function bytesToBase64(bytes) {
  if (!bytes) return "";
  const uint8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 1024;
  for (let i = 0; i < uint8.length; i += chunkSize) {
    const chunk = uint8.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return btoa(binary);
}

function formatIcp(e8s) {
  return (Number(e8s) / 1e8).toFixed(6);
}

function isLocalHostname(hostname = "") {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname.endsWith(".localhost")
  );
}

function truncateMiddle(value, visibleChars = 8) {
  if (!value || value.length <= visibleChars * 2 + 3) {
    return value;
  }

  return `${value.slice(0, visibleChars)}...${value.slice(-visibleChars)}`;
}

function getStatusTone(message = "") {
  const lower = message.toLowerCase();
  if (
    lower.includes("failed") ||
    lower.includes("unable") ||
    lower.includes("invalid") ||
    lower.includes("insufficient") ||
    lower.includes("error") ||
    lower.includes("timeout")
  ) {
    return "error";
  }

  if (
    lower.includes("warning") ||
    lower.includes("fallback") ||
    lower.includes("cancelled") ||
    lower.includes("logged out") ||
    lower.includes("overpayment")
  ) {
    return "warning";
  }

  if (
    lower.includes("saved") ||
    lower.includes("successful") ||
    lower.includes("decrypted") ||
    lower.includes("uploaded") ||
    lower.includes("deleted") ||
    lower.includes("payment received") ||
    lower.includes("proceeding")
  ) {
    return "success";
  }

  return "info";
}

function scrollToSection(id) {
  if (typeof document === "undefined") return;
  document
    .getElementById(id)
    ?.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function computeAccountId(canisterPrincipal, subaccountBytes) {
  const owner = Principal.fromText(canisterPrincipal);
  const ownerBytes = owner.toUint8Array();
  const sub = new Uint8Array(32);
  if (subaccountBytes) {
    const provided = new Uint8Array(subaccountBytes);
    sub.set(provided.subarray(0, Math.min(provided.length, 32)));
  }

  const domainBuffer = new TextEncoder().encode("account-id");
  const data = new Uint8Array(
    1 + domainBuffer.length + ownerBytes.length + sub.length,
  );
  data[0] = 0x0a;
  data.set(domainBuffer, 1);
  data.set(ownerBytes, 1 + domainBuffer.length);
  data.set(sub, 1 + domainBuffer.length + ownerBytes.length);

  let hashBytes;
  try {
    if (typeof crypto === "undefined" || !crypto.subtle) {
      throw new Error("WebCrypto unavailable");
    }
    const hashBuffer = await crypto.subtle.digest("SHA-224", data);
    hashBytes = new Uint8Array(hashBuffer);
  } catch (error) {
    // Fallback for environments where SHA-224 is unsupported by WebCrypto.
    const hashWordArray = CryptoJS.SHA224(CryptoJS.lib.WordArray.create(data));
    hashBytes = wordArrayToUint8(hashWordArray);
  }
  let checksum = 0xffffffff;
  for (let i = 0; i < hashBytes.length; i += 1) {
    checksum = CRC32_TABLE[(checksum ^ hashBytes[i]) & 0xff] ^ (checksum >>> 8);
  }
  checksum ^= 0xffffffff;
  const checksumBytes = new Uint8Array([
    (checksum >>> 24) & 0xff,
    (checksum >>> 16) & 0xff,
    (checksum >>> 8) & 0xff,
    checksum & 0xff,
  ]);

  const accountId = new Uint8Array(4 + hashBytes.length);
  accountId.set(checksumBytes);
  accountId.set(hashBytes, 4);

  return toHex(accountId).toUpperCase();
}

function isValidPrincipal(text) {
  try {
    Principal.fromText(text);
    return true;
  } catch (_) {
    return false;
  }
}

function validateSeedNameClient(rawName) {
  const normalized = rawName.trim();
  if (!normalized) {
    return { ok: false, error: "Seed name is required." };
  }
  if (normalized.length > MAX_SEED_NAME_CHARS) {
    return {
      ok: false,
      error: `Seed name is too long. Limit is ${MAX_SEED_NAME_CHARS} characters.`,
    };
  }
  if (!SEED_NAME_PATTERN.test(normalized)) {
    return {
      ok: false,
      error:
        "Seed name can only include letters, numbers, spaces, hyphens, and underscores, and cannot start or end with hyphens/underscores.",
    };
  }
  return { ok: true, value: normalized };
}

function validateSecretClient(rawSecret) {
  if (!rawSecret.trim()) {
    return { ok: false, error: "Secret is required." };
  }
  if (rawSecret.length > MAX_SEED_CHARS) {
    return {
      ok: false,
      error: `Secret is too long. Limit is ${MAX_SEED_CHARS} characters.`,
    };
  }
  return { ok: true, value: rawSecret };
}

function getPrincipalText(identity) {
  try {
    return identity?.getPrincipal?.().toText() || "";
  } catch (_) {
    return "";
  }
}

function VaultIcon({ type = "lock", size = 20 }) {
  const paths = {
    lock: (
      <>
        <rect x="5" y="10" width="14" height="11" rx="3" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" />
      </>
    ),
    shield: (
      <>
        <path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Z" />
        <path d="m8 12 3 3 5-6" />
      </>
    ),
    key: (
      <>
        <circle cx="8" cy="9" r="5" />
        <path d="m12 13 8 8m-3-3 3-3m-6 0 3-3" />
      </>
    ),
    arrow: (
      <>
        <path d="M4 12h16m-6-6 6 6-6 6" />
      </>
    ),
    grid: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="3" width="7" height="7" rx="1" />
        <rect x="3" y="14" width="7" height="7" rx="1" />
        <rect x="14" y="14" width="7" height="7" rx="1" />
      </>
    ),
  };
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[type] || paths.lock}
    </svg>
  );
}

function VaultIllustration() {
  return (
    <div className="vault-scene" aria-hidden="true">
      <div className="orbit orbit-one" />
      <div className="orbit orbit-two" />
      <div className="vault-machine">
        <span className="rivet rivet-tl" />
        <span className="rivet rivet-tr" />
        <span className="rivet rivet-bl" />
        <span className="rivet rivet-br" />
        <div className="vault-door">
          <div className="vault-dial">
            <div className="dial-inner">
              <VaultIcon type="shield" size={50} />
            </div>
            <span className="dial-mark mark-one" />
            <span className="dial-mark mark-two" />
            <span className="dial-mark mark-three" />
          </div>
          <span className="hinge hinge-top" />
          <span className="hinge hinge-bottom" />
          <span className="vault-engraving">SEED VAULT · PRIVATE RESERVE</span>
        </div>
      </div>
      <div className="vault-seal">
        <span className="live-dot" />
        <VaultIcon type="lock" size={14} /> CLIENT-SIDE ENCRYPTION
      </div>
      <span className="scene-coordinate">PERSONAL STORAGE / AES-256</span>
    </div>
  );
}

function App() {
  const [identity, setIdentity] = useState(null);
  const [seedNames, setSeedNames] = useState([]);
  const [decryptedSeeds, setDecryptedSeeds] = useState(() =>
    Object.create(null),
  );
  const [name, setName] = useState("");
  const [phrase, setPhrase] = useState("");
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(false);
  const [accountDetails, setAccountDetails] = useState(null);
  const [canisterCycles, setCanisterCycles] = useState(0);
  const [paymentPrompt, setPaymentPrompt] = useState(null);
  const [isAddingSeed, setIsAddingSeed] = useState(false);
  const [decryptingSeeds, setDecryptingSeeds] = useState(() =>
    Object.create(null),
  );
  const [deletingSeeds, setDeletingSeeds] = useState(() => Object.create(null));
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [copyStatus, setCopyStatus] = useState("");
  const [estimatedCost, setEstimatedCost] = useState(null);
  const [copyStatuses, setCopyStatuses] = useState(() => Object.create(null));
  const [isTransferOpen, setIsTransferOpen] = useState(false);
  const [recipient, setRecipient] = useState("");
  const [transferAmount, setTransferAmount] = useState("");
  const [hiddenSeeds, setHiddenSeeds] = useState(() => Object.create(null));
  const [estimateTimestamp, setEstimateTimestamp] = useState(null);
  const [isWaiting, setIsWaiting] = useState(false);
  const [usingFallbackPricing, setUsingFallbackPricing] = useState(false);
  const [accountId, setAccountId] = useState("");
  const [seedExpirations, setSeedExpirations] = useState(() =>
    Object.create(null),
  );
  const [nowTs, setNowTs] = useState(Date.now());
  const [hasImages, setHasImages] = useState(() => Object.create(null));
  const [decryptedImages, setDecryptedImages] = useState(() =>
    Object.create(null),
  );
  const [imageFile, setImageFile] = useState(null);
  const [enlargedImage, setEnlargedImage] = useState(null);
  const [imagePreviewName, setImagePreviewName] = useState("");
  const [addingImageFor, setAddingImageFor] = useState(null);
  const [pendingImageFile, setPendingImageFile] = useState(null);
  const waitingRef = useRef(false);
  const authClientRef = useRef(null);
  const [isSafari, setIsSafari] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const seedClearTimeouts = useRef(Object.create(null));
  const sessionGeneration = useRef(0);
  const sensitiveGeneration = useRef(0);
  const imageUrls = useRef(new Set());
  const [search, setSearch] = useState("");
  const [showDraft, setShowDraft] = useState(false);
  const [legacyWarning, setLegacyWarning] = useState(false);
  const [legacyItems, setLegacyItems] = useState(() => Object.create(null));

  async function estimateCost(operation, count) {
    if (!backendActor) {
      throw new Error(
        "Backend is not initialized yet. Please re-authenticate.",
      );
    }
    const payloadCount = BigInt(count);
    if (backendActor.estimate_cost_v2) {
      return backendActor.estimate_cost_v2({ operation, count: payloadCount });
    }
    return backendActor.estimate_cost(operation, payloadCount);
  }

  const decryptingAny = useMemo(
    () => Object.values(decryptingSeeds).some(Boolean),
    [decryptingSeeds],
  );
  const showProcessingNotice = loading && (isAddingSeed || decryptingAny);

  const principalText = useMemo(() => getPrincipalText(identity), [identity]);

  const isSecureContext = useMemo(() => {
    if (typeof window === "undefined") return true;
    if (window.isSecureContext) return true;
    const { protocol, hostname } = window.location;
    return protocol === "https:" || isLocalHostname(hostname);
  }, []);
  const isLocalEnvironment = useMemo(() => {
    if (typeof window === "undefined") return false;
    return isLocalHostname(window.location.hostname);
  }, []);
  const statusTone = useMemo(() => getStatusTone(status), [status]);
  const identityProviderUrl = useMemo(() => getIdentityProviderUrl(), []);
  const pricingNote = isLocalEnvironment
    ? "Local development uses a conservative estimate because the replica cannot query the mainnet XRC canister."
    : usingFallbackPricing
      ? "Showing a fallback estimate until live pricing returns."
      : "Estimate updates from current pricing data.";
  const overviewCards = useMemo(
    () => [
      {
        label: "Vault balance",
        value: accountDetails
          ? `${formatIcp(accountDetails.balance)} ICP`
          : identity
            ? "Loading..."
            : "Sign in to view",
        note: "Funds are used for encryption, decryption, and ledger fees.",
      },
      {
        label: "Reveal estimate",
        value: estimatedCost
          ? `~${estimatedCost} ICP`
          : isLocalEnvironment
            ? "Local estimate loading"
            : "Live rate loading",
        note: pricingNote,
      },
      {
        label: "Auto-clear timer",
        value: "60 seconds",
        note: "Revealed secrets hide and clear automatically after the timer expires.",
      },
      {
        label: "Stored items",
        value: identity ? `${seedNames.length}` : "Private until login",
        note: identity
          ? "Labels are visible only after you authenticate."
          : "Your vault list appears after sign-in.",
      },
    ],
    [
      accountDetails,
      estimatedCost,
      identity,
      isLocalEnvironment,
      pricingNote,
      seedNames.length,
    ],
  );

  function pricingEstimateSuffix(fallback) {
    if (!fallback) {
      return "";
    }

    return isLocalEnvironment
      ? " (Using the local development pricing estimate.)"
      : " (Using fallback exchange rate estimate.)";
  }

  useEffect(() => {
    if (typeof navigator !== "undefined") {
      const ua = navigator.userAgent || "";
      setIsSafari(/safari/i.test(ua) && !/chrome|crios|android/i.test(ua));
    }

    createAuthClient()
      .then(async (client) => {
        authClientRef.current = client;
        setAuthReady(true);
        if (await client.isAuthenticated()) {
          setIdentity(client.getIdentity());
        }
      })
      .catch(() => {
        setStatus(
          "Unable to initialize authentication. Please reload and try again.",
        );
      });
  }, []);

  const backendActor = useMemo(() => {
    return createBackendActor(identity);
  }, [identity]);

  useEffect(() => {
    if (!backendCanisterId) {
      setStatus(
        "Backend canister environment is missing. Run `icp deploy` first, or start the Vite dev server after deploying `seed-vault-backend`.",
      );
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const { protocol, hostname, pathname, search, hash } = window.location;
    if (protocol !== "https:" && !isLocalHostname(hostname)) {
      window.location.href = `https://${hostname}${pathname}${search}${hash}`;
    }
  }, []);

  useEffect(() => {
    if (identity && backendActor) {
      loadAccount();
      loadSeeds();
    }
  }, [identity, backendActor]);

  useEffect(() => {
    try {
      purgeLegacyPlaintext(window.sessionStorage);
    } catch (_) {
      /* Storage may be disabled. */
    }
    clearSensitive();
    return () => clearSensitive();
  }, [principalText]);

  useEffect(() => {
    const onVisibility = () => {
      if (document.hidden) clearSensitive();
    };
    const onPageHide = () => clearSensitive();
    const onEscape = (event) => {
      if (event.key === "Escape") clearSensitive();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("keydown", onEscape);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("keydown", onEscape);
    };
  }, []);

  function clearSensitive() {
    sensitiveGeneration.current += 1;
    Object.values(seedClearTimeouts.current).forEach(clearTimeout);
    seedClearTimeouts.current = Object.create(null);
    imageUrls.current.forEach((url) => URL.revokeObjectURL(url));
    imageUrls.current.clear();
    setDecryptedSeeds(Object.create(null));
    setDecryptedImages(Object.create(null));
    setSeedExpirations(Object.create(null));
    setHiddenSeeds(Object.create(null));
    setEnlargedImage(null);
    setPhrase("");
    setImageFile(null);
    setPendingImageFile(null);
    setImagePreviewName("");
    setShowDraft(false);
    setCopyStatuses(Object.create(null));
    waitingRef.current = false;
    setIsWaiting(false);
    setPaymentPrompt(null);
  }

  useEffect(() => {
    if (!accountDetails) {
      setAccountId("");
      return undefined;
    }

    let cancelled = false;
    (async () => {
      try {
        const id = await computeAccountId(
          accountDetails.canister,
          accountDetails.subaccount,
        );
        if (!cancelled) {
          setAccountId(id);
        }
      } catch (_) {
        if (!cancelled) {
          setAccountId("");
          setStatus((prev) => prev || "Unable to compute account ID.");
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [accountDetails]);

  useEffect(() => {
    if (!identity) return undefined;

    let timeoutId;
    const resetTimeout = () => {
      clearTimeout(timeoutId);
      timeoutId = setTimeout(() => {
        logout();
        setStatus(
          "Logged out after 10 minutes of inactivity for your security.",
        );
      }, 600000);
    };

    resetTimeout();
    window.addEventListener("mousemove", resetTimeout);
    window.addEventListener("keydown", resetTimeout);
    window.addEventListener("touchstart", resetTimeout);

    return () => {
      clearTimeout(timeoutId);
      window.removeEventListener("mousemove", resetTimeout);
      window.removeEventListener("keydown", resetTimeout);
      window.removeEventListener("touchstart", resetTimeout);
    };
  }, [identity]);

  useEffect(() => {
    if (!identity || !principalText) return undefined;

    const interval = setInterval(() => {
      const now = Date.now();
      setNowTs(now);
      Object.entries(seedExpirations).forEach(([seedName, expiresAt]) => {
        if (expiresAt <= now) clearDecryptedSeed(seedName);
      });
    }, 1000);

    return () => clearInterval(interval);
  }, [identity, principalText, seedExpirations]);

  useEffect(() => {
    if (!identity) return undefined;
    const check = setInterval(async () => {
      if (
        authClientRef.current &&
        !(await authClientRef.current.isAuthenticated())
      ) {
        await logout();
        setStatus("Session expired. Sign in again to open your vault.");
      }
    }, 10_000);
    return () => clearInterval(check);
  }, [identity]);

  async function login() {
    if (!isSecureContext) {
      setStatus(
        "Login requires HTTPS or localhost to enable WebAuthn. Please reopen the app over HTTPS.",
      );
      return;
    }
    if (!backendCanisterId) {
      setStatus(
        "Run `icp deploy` before signing in so the frontend can discover the backend canister.",
      );
      return;
    }

    const client = authClientRef.current || (await createAuthClient());
    authClientRef.current = client;

    const loginOptions = {
      identityProvider: identityProviderUrl,
      allowPinAuthentication: false,
      onSuccess: async () => {
        const loggedInIdentity = client.getIdentity();
        setIdentity(loggedInIdentity);
        setStatus("");
      },
      onError: (err) => setStatus(`Login failed. ${err?.message || err}`),
      windowOpenerFeatures: isSafari
        ? ""
        : "left=100,top=100,width=500,height=700",
      maxTimeToLive: BigInt(15) * BigInt(60) * BigInt(1_000_000_000), // 160 seconds in ns
    };

    await client.login(loginOptions);
  }

  async function logout() {
    sessionGeneration.current += 1;
    waitingRef.current = false;
    setPaymentPrompt(null);
    clearSensitive();
    setIdentity(null);
    try {
      await authClientRef.current?.logout();
    } catch (_) {
      setStatus("Vault locked. Reload before signing in again.");
    }
    setIdentity(null);
    setLegacyItems(Object.create(null));
    setLegacyWarning(false);
    setSearch("");
    setSeedNames([]);
    setDecryptedSeeds(Object.create(null));
    setDecryptedImages(Object.create(null));
    setSeedExpirations(Object.create(null));
    setHasImages(Object.create(null));
    setAddingImageFor(null);
    setPendingImageFile(null);
    setAccountDetails(null);
    setEstimatedCost(null);
    setEstimateTimestamp(null);
    setCopyStatus("");
    setCopyStatuses(Object.create(null));
    setIsTransferOpen(false);
    setRecipient("");
    setTransferAmount("");
  }

  async function loadAccount() {
    const session = sessionGeneration.current;
    setIsRefreshing(true);
    let hadError = false;
    try {
      try {
        const details = await backendActor.get_account_details();
        if (session !== sessionGeneration.current) return;
        setAccountDetails(details);
      } catch (error) {
        hadError = true;
      }

      try {
        const cycles = await backendActor.canister_cycles();
        setCanisterCycles(Number(cycles));
      } catch (error) {
        hadError = true;
      }

      try {
        const deriveEstimate = await estimateCost("derive", 1);
        const pricingSnapshot = backendActor.pricing_status
          ? await backendActor.pricing_status()
          : null;
        if (session !== sessionGeneration.current) return;
        const fallback = deriveEstimate.fallback_used;
        const costE8s = Number(deriveEstimate.icp_e8s) + LEDGER_FEE_E8S;
        setEstimatedCost(formatIcp(costE8s));

        const refreshedAtNs = pricingSnapshot?.last_refresh_nanoseconds;
        let refreshedAt;
        if (typeof refreshedAtNs === "bigint") {
          refreshedAt = Number(refreshedAtNs / 1_000_000n);
        } else if (typeof refreshedAtNs === "number") {
          refreshedAt = Math.floor(refreshedAtNs / 1_000_000);
        } else if (refreshedAtNs !== undefined && refreshedAtNs !== null) {
          refreshedAt = Number(refreshedAtNs) / 1_000_000;
        } else {
          refreshedAt = Date.now();
        }
        setEstimateTimestamp(refreshedAt);
        const usedFallback = Boolean(
          fallback || pricingSnapshot?.fallback_used,
        );
        setUsingFallbackPricing(usedFallback);
        if (usedFallback && !isLocalEnvironment) {
          setStatus(
            "Using fallback pricing. Costs may shift once live rates are available—refresh before paying.",
          );
        }
      } catch (error) {
        hadError = true;
      }

      if (hadError) {
        setStatus(
          (prev) => prev || "Some data may be stale. Please refresh to retry.",
        );
      }
    } catch (error) {
      setStatus("Unable to fetch account details. Please try again.");
    } finally {
      setIsRefreshing(false);
    }
  }

  async function waitForBalance(required, message) {
    const session = sessionGeneration.current;
    setIsWaiting(true);
    waitingRef.current = true;
    setPaymentPrompt({
      required,
      message,
    });

    setStatus("Awaiting payment...");

    let checks = 0;
    while (checks < 12 && waitingRef.current) {
      const details = await backendActor.get_account_details();
      if (
        !waitingRef.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      setAccountDetails(details);
      if (Number(details.balance) >= required) {
        if (Number(details.balance) > required * 1.5) {
          setStatus(
            "Overpayment detected. Excess will remain in your subaccount.",
          );
        }
        setPaymentPrompt(null);
        setStatus("Payment received. Proceeding...");
        setIsWaiting(false);
        waitingRef.current = false;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 5000));
      checks += 1;
    }
    setPaymentPrompt(null);
    setIsWaiting(false);
    const timeoutMessage = waitingRef.current
      ? "Payment timeout."
      : "Payment cancelled by user.";
    waitingRef.current = false;
    setStatus(timeoutMessage);
    throw new Error(timeoutMessage);
  }

  async function deriveSymmetricKey(seedName) {
    const transportSecretKey = TransportSecretKey.random();
    const [encryptedKeyBytes, publicKeyBytes] = await Promise.all([
      backendActor.encrypted_symmetric_key_for_seed(
        seedName,
        transportSecretKey.publicKeyBytes(),
      ),
      backendActor.public_key(),
    ]);
    const vetKey = EncryptedVetKey.deserialize(
      new Uint8Array(encryptedKeyBytes),
    ).decryptAndVerify(
      transportSecretKey,
      DerivedPublicKey.deserialize(new Uint8Array(publicKeyBytes)),
      new TextEncoder().encode(seedName),
    );
    return keyFromVetKey(vetKey);
  }

  async function loadSeeds() {
    const session = sessionGeneration.current;
    setLoading(true);
    try {
      const names = await backendActor.get_seed_names();
      if (session !== sessionGeneration.current) return;
      const normalized = names.map((entry) => entry.name || entry);
      const imageMap = names.reduce((acc, entry) => {
        const key = entry.name || entry;
        acc[key] = Boolean(entry.has_image);
        return acc;
      }, Object.create(null));
      setHasImages(imageMap);
      setLegacyItems(
        Object.assign(
          Object.create(null),
          ...names.map((entry) => ({
            [entry.name]: Number(entry.encryption_version) !== 2,
          })),
        ),
      );
      setSeedNames(normalized);
      setDecryptedSeeds((current) => {
        const retained = Object.create(null);
        normalized.forEach((seedName) => {
          if (current[seedName]) {
            retained[seedName] = current[seedName];
          }
        });
        return retained;
      });
      setHiddenSeeds((current) => {
        const retained = Object.create(null);
        normalized.forEach((seedName) => {
          if (seedName in current) {
            retained[seedName] = current[seedName];
          }
        });
        return retained;
      });
      setDecryptedImages((current) => {
        const retained = Object.create(null);
        normalized.forEach((seedName) => {
          if (current[seedName]) {
            retained[seedName] = current[seedName];
          }
        });
        return retained;
      });
    } catch (error) {
      setStatus("Failed to load seeds. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  function persistDecryptedSeed(seedName, phraseText) {
    if (!principalText || document.hidden) return;
    const expiresAt = Date.now() + SEED_TTL_MS;

    setDecryptedSeeds((prev) => ({
      __proto__: null,
      ...prev,
      [seedName]: phraseText,
    }));
    setHiddenSeeds((prev) => ({ __proto__: null, ...prev, [seedName]: true }));
    setSeedExpirations((prev) => ({
      __proto__: null,
      ...prev,
      [seedName]: expiresAt,
    }));
    setEnlargedImage(null);
    if (seedClearTimeouts.current[seedName]) {
      clearTimeout(seedClearTimeouts.current[seedName]);
    }
    seedClearTimeouts.current[seedName] = setTimeout(
      () => clearDecryptedSeed(seedName),
      SEED_TTL_MS,
    );
  }

  function clearDecryptedSeed(seedName) {
    setEnlargedImage(null);
    if (seedClearTimeouts.current[seedName]) {
      clearTimeout(seedClearTimeouts.current[seedName]);
      delete seedClearTimeouts.current[seedName];
    }
    setDecryptedSeeds((prev) => {
      const next = { __proto__: null, ...prev };
      delete next[seedName];
      return next;
    });
    setDecryptedImages((prev) => {
      const next = { __proto__: null, ...prev };
      if (next[seedName]) {
        try {
          URL.revokeObjectURL(next[seedName]);
        } catch (_) {
          // Ignore revoke failures (e.g., URL already revoked)
        }
        delete next[seedName];
      }
      return next;
    });
    setSeedExpirations((prev) => {
      const next = { __proto__: null, ...prev };
      delete next[seedName];
      return next;
    });
    setHiddenSeeds((prev) => {
      const next = { __proto__: null, ...prev };
      delete next[seedName];
      return next;
    });
    setCopyStatuses((prev) => {
      const next = { __proto__: null, ...prev };
      delete next[seedName];
      return next;
    });
  }

  async function decryptAllForSeed(seedName) {
    const generation = sensitiveGeneration.current;
    const session = sessionGeneration.current;
    const validation = validateSeedNameClient(seedName);
    if (!validation.ok) {
      setStatus(validation.error);
      return;
    }
    const normalizedName = validation.value;
    if (!principalText) {
      setStatus("Identity is not ready yet. Please re-authenticate.");
      return;
    }
    setDecryptingSeeds((prev) => ({
      __proto__: null,
      ...prev,
      [seedName]: true,
    }));
    setStatus(`Preparing to decrypt "${normalizedName}"...`);
    try {
      const hasImage = hasImages[normalizedName];
      const decryptOps = hasImage ? 2 : 1;
      const [decryptEstimate, deriveEstimate] = await Promise.all([
        estimateCost("decrypt", decryptOps),
        estimateCost("derive", 1),
      ]);
      const fallback =
        decryptEstimate.fallback_used || deriveEstimate.fallback_used;
      const required =
        Number(decryptEstimate.icp_e8s + deriveEstimate.icp_e8s) +
        LEDGER_FEE_E8S;
      const imageMention = hasImage ? " and attached image" : "";
      const confirmed = window.confirm(
        `Decrypting "${normalizedName}"${imageMention} will cost ~${formatIcp(required)} ICP (including ledger fee and buffer).${pricingEstimateSuffix(
          fallback,
        )} Continue?\n\nWarning: Decrypt only on trusted devices. Revealed data clears from memory after 60 seconds.`,
      );
      if (!confirmed) {
        setDecryptingSeeds((prev) => ({
          __proto__: null,
          ...prev,
          [seedName]: false,
        }));
        setStatus("");
        return;
      }

      setLoading(true);
      setStatus(
        `Attempting payment for decryption of "${normalizedName}"${imageMention}...`,
      );
      await waitForBalance(
        required,
        `Please transfer at least ${formatIcp(required)} ICP for decryption${hasImage ? " (seed and image)" : ""} and key derivation.`,
      );
      setStatus(`Decrypting "${seedName}"${imageMention}...`);
      if (
        generation !== sensitiveGeneration.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      const transportSecretKey = TransportSecretKey.random();
      const result = await backendActor.get_ciphers_and_key(
        normalizedName,
        transportSecretKey.publicKeyBytes(),
      );
      if ("err" in result) {
        throw new Error(result.err);
      }
      const [
        seedCipher,
        seedIv,
        imageCipherOpt,
        imageIvOpt,
        encryptedKeyBytes,
      ] = result.ok;

      const encryptedVetKey = EncryptedVetKey.deserialize(
        new Uint8Array(encryptedKeyBytes),
      );
      const derivedPublicKeyBytes = await backendActor.public_key();
      const derivedPublicKey = DerivedPublicKey.deserialize(
        new Uint8Array(derivedPublicKeyBytes),
      );
      const input = new TextEncoder().encode(normalizedName);
      let vetKey;
      try {
        vetKey = encryptedVetKey.decryptAndVerify(
          transportSecretKey,
          derivedPublicKey,
          input,
        );
      } catch (error) {
        throw new Error(`vetKD decryption failed: ${error.message}`);
      }

      const key = await keyFromVetKey(vetKey);
      const cipher = new Uint8Array(seedCipher);
      const iv = new Uint8Array(seedIv);
      const imageCipher = imageCipherOpt
        ? new Uint8Array(imageCipherOpt)
        : null;
      const imageIv = imageIvOpt ? new Uint8Array(imageIvOpt) : null;
      const legacy = !isCurrentCipher(cipher);
      let secretBytes;
      let imageBytes;
      try {
        secretBytes = legacy
          ? await decryptLegacy(cipher, iv)
          : await decryptVault(cipher, iv, key, principalText, normalizedName);
        if (imageCipher?.length && imageIv?.length) {
          imageBytes = !isCurrentCipher(imageCipher)
            ? await decryptLegacy(imageCipher, imageIv)
            : await decryptVault(
                imageCipher,
                imageIv,
                key,
                principalText,
                normalizedName,
                "image",
              );
        }
        if (legacy || (imageCipher && !isCurrentCipher(imageCipher))) {
          const replacement = await encryptVault(
            secretBytes,
            key,
            principalText,
            normalizedName,
          );
          const replacementImage = imageBytes
            ? await encryptVault(
                imageBytes,
                key,
                principalText,
                normalizedName,
                "image",
              )
            : null;
          const migrated = await backendActor.upgrade_seed_cipher(
            normalizedName,
            cipher,
            replacement.cipher,
            replacement.iv,
            replacementImage?.cipher ?? null,
            replacementImage?.iv ?? null,
          );
          if ("err" in migrated)
            throw new Error(
              `Legacy recovery requires re-encryption: ${migrated.err}`,
            );
          setLegacyWarning(true);
          setLegacyItems((prev) => ({
            __proto__: null,
            ...prev,
            [normalizedName]: false,
          }));
        }
        if (
          generation !== sensitiveGeneration.current ||
          session !== sessionGeneration.current ||
          document.hidden
        )
          return;
        persistDecryptedSeed(
          normalizedName,
          new TextDecoder().decode(secretBytes),
        );
        if (imageBytes) {
          const url = URL.createObjectURL(
            new Blob([imageBytes], { type: "image/png" }),
          );
          imageUrls.current.add(url);
          setDecryptedImages((prev) => ({
            __proto__: null,
            ...prev,
            [normalizedName]: url,
          }));
        }
      } finally {
        secretBytes?.fill(0);
        imageBytes?.fill(0);
      }
      await loadAccount();

      setStatus(
        `"${normalizedName}" decrypted successfully${imageMention}. Auto-clearing in ${Math.floor(
          SEED_TTL_MS / 1000,
        )} seconds.`,
      );
    } catch (error) {
      const message =
        error?.message ||
        `Failed to decrypt "${normalizedName}". Please try again.`;
      setStatus(message);
    } finally {
      setDecryptingSeeds((prev) => ({
        __proto__: null,
        ...prev,
        [seedName]: false,
      }));
      setLoading(false);
    }
  }

  async function addImageToSeed(seedName) {
    const generation = sensitiveGeneration.current;
    const session = sessionGeneration.current;
    if (!pendingImageFile) {
      setStatus("Select an image before uploading.");
      return;
    }

    const nameValidation = validateSeedNameClient(seedName);
    if (!nameValidation.ok) {
      setStatus(nameValidation.error);
      return;
    }
    const normalizedName = nameValidation.value;

    const [encryptEstimate, deriveEstimate] = await Promise.all([
      estimateCost("encrypt", 1),
      estimateCost("derive", 1),
    ]);
    const fallback =
      encryptEstimate.fallback_used || deriveEstimate.fallback_used;
    const required =
      Number(encryptEstimate.icp_e8s + deriveEstimate.icp_e8s) +
      2 * LEDGER_FEE_E8S;
    const confirmed = window.confirm(
      `Encrypting an image for "${normalizedName}" will cost ~${formatIcp(required)} ICP (including ledger fee).${pricingEstimateSuffix(
        fallback,
      )} Continue?`,
    );
    if (!confirmed) return;

    setStatus("Preparing image upload...");
    setLoading(true);
    try {
      await waitForBalance(
        required,
        `Please transfer at least ${formatIcp(required)} ICP to proceed.`,
      );
      if (
        generation !== sensitiveGeneration.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      const key = await deriveSymmetricKey(normalizedName);
      const { cipher, iv } = await encryptVault(
        pendingImageFile,
        key,
        principalText,
        normalizedName,
        "image",
      );
      if (
        generation !== sensitiveGeneration.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      const result = await backendActor.add_image(normalizedName, cipher, iv);
      if ("err" in result) {
        throw new Error(result.err);
      }
      setHasImages((prev) => ({
        __proto__: null,
        ...prev,
        [normalizedName]: true,
      }));
      setPendingImageFile(null);
      setAddingImageFor(null);
      setStatus("Image uploaded and encrypted.");
      await loadAccount();
    } catch (error) {
      const message = error?.message || "Failed to upload image.";
      if (message.toLowerCase().includes("rate limit")) {
        setStatus(`${message} Please wait a minute and try again.`);
      } else {
        setStatus(message);
      }
    } finally {
      setLoading(false);
    }
  }

  async function deleteSeed(seedName) {
    const validation = validateSeedNameClient(seedName);
    if (!validation.ok) {
      setStatus(validation.error);
      return;
    }
    const normalizedName = validation.value;
    const confirmed = window.confirm(
      `Are you sure you want to delete "${normalizedName}"? This action cannot be undone.`,
    );
    if (!confirmed) return;

    const typed = window.prompt(
      "Type DELETE to confirm permanent deletion of this seed.",
    );
    if (!typed || typed.toUpperCase() !== "DELETE") {
      setStatus("Deletion cancelled. Confirmation phrase not entered.");
      return;
    }

    setDeletingSeeds((prev) => ({
      __proto__: null,
      ...prev,
      [seedName]: true,
    }));
    setLoading(true);
    setStatus(`Deleting "${normalizedName}"...`);
    try {
      const result = await backendActor.delete_seed(normalizedName);
      if ("err" in result) {
        throw new Error(result.err);
      }
      clearDecryptedSeed(normalizedName);
      await loadSeeds();
      setDecryptedSeeds((prev) => {
        const updated = { __proto__: null, ...prev };
        delete updated[normalizedName];
        return updated;
      });
      setSeedExpirations((prev) => {
        const updated = { __proto__: null, ...prev };
        delete updated[normalizedName];
        return updated;
      });
      setDecryptedImages((prev) => {
        const updated = { __proto__: null, ...prev };
        if (updated[normalizedName]) {
          try {
            URL.revokeObjectURL(updated[normalizedName]);
          } catch (_) {}
          delete updated[normalizedName];
        }
        return updated;
      });
      setHiddenSeeds((prev) => {
        const updated = { __proto__: null, ...prev };
        delete updated[normalizedName];
        return updated;
      });

      await loadAccount();
      setStatus(`"${normalizedName}" deleted.`);
    } catch (error) {
      setStatus(`Failed to delete "${normalizedName}". Please try again.`);
    } finally {
      setDeletingSeeds((prev) => ({
        __proto__: null,
        ...prev,
        [seedName]: false,
      }));
      setLoading(false);
    }
  }

  async function handleAddSeed(event) {
    const generation = sensitiveGeneration.current;
    const session = sessionGeneration.current;
    event.preventDefault();
    const validation = validateSeedNameClient(name);
    if (!validation.ok) {
      setStatus(validation.error);
      return;
    }
    const trimmedName = validation.value;
    const secretValidation = validateSecretClient(phrase);
    if (!secretValidation.ok) {
      setStatus(secretValidation.error);
      return;
    }
    const secretText = secretValidation.value;
    setIsAddingSeed(true);
    setStatus("Preparing to save secret...");
    try {
      const securityConfirmed = window.confirm(
        "Warning: Enter and decrypt secrets only on trusted devices. Proceed to encrypt?",
      );
      if (!securityConfirmed) {
        setIsAddingSeed(false);
        setStatus("");
        return;
      }

      const [encryptEstimate, deriveEstimate] = await Promise.all([
        estimateCost("encrypt", imageFile ? 2 : 1),
        estimateCost("derive", 1),
      ]);
      const fallback =
        encryptEstimate.fallback_used || deriveEstimate.fallback_used;
      const required =
        Number(encryptEstimate.icp_e8s + deriveEstimate.icp_e8s) +
        2 * LEDGER_FEE_E8S;
      const confirmed = window.confirm(
        `Saving "${trimmedName}" will cost ~${formatIcp(required)} ICP (including ledger fee and buffer).${pricingEstimateSuffix(
          fallback,
        )} Continue?`,
      );
      if (!confirmed) {
        setIsAddingSeed(false);
        setStatus("");
        return;
      }

      setStatus("Attempting payment for encryption...");
      setLoading(true);
      await waitForBalance(
        required,
        `Please transfer at least ${formatIcp(required)} ICP for encryption and key derivation.`,
      );
      setStatus(`Encrypting and saving "${trimmedName}"...`);
      if (
        generation !== sensitiveGeneration.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      const key = await deriveSymmetricKey(trimmedName);
      const { cipher, iv } = await encryptVault(
        secretText,
        key,
        principalText,
        trimmedName,
      );
      // bindgen expects optional blobs as `null` or a raw Uint8Array. The old
      // dfx shape (`[]` / `[value]`) causes the backend to treat "no image" as
      // "empty image provided", which rejects the save.
      let imageCipherOpt = null;
      let imageIvOpt = null;
      if (imageFile) {
        const { cipher: imgCipher, iv: imgIv } = await encryptVault(
          imageFile,
          key,
          principalText,
          trimmedName,
          "image",
        );
        imageCipherOpt = imgCipher;
        imageIvOpt = imgIv;
      }
      if (
        generation !== sensitiveGeneration.current ||
        session !== sessionGeneration.current ||
        document.hidden
      )
        throw new Error("Vault operation cancelled.");
      const result = await backendActor.add_seed(
        trimmedName,
        cipher,
        iv,
        imageCipherOpt,
        imageIvOpt,
      );
      if ("err" in result) {
        setStatus(result.err);
        return;
      }
      setName("");
      setPhrase("");
      setImageFile(null);
      setImagePreviewName("");
      await loadSeeds();
      await loadAccount();
      setStatus("Secret saved");
    } catch (error) {
      const message =
        error?.message || "Failed to save secret. Please try again.";
      if (message.toLowerCase().includes("rate limit")) {
        setStatus(`${message} Please wait a minute and try again.`);
      } else {
        setStatus(message);
      }
    } finally {
      setIsAddingSeed(false);
      setLoading(false);
    }
  }

  async function handleTransfer(event) {
    event.preventDefault();
    if (!recipient || !transferAmount) return;

    if (!/^\d+(?:\.\d{1,8})?$/.test(transferAmount)) {
      setStatus("Enter a positive ICP amount with at most 8 decimal places.");
      return;
    }
    const [whole, fraction = ""] = transferAmount.split(".");
    const amountE8s =
      BigInt(whole) * 100_000_000n + BigInt(fraction.padEnd(8, "0"));
    if (amountE8s <= 0n) {
      setStatus("Amount must be greater than zero.");
      return;
    }
    const isPid = isValidPrincipal(recipient);

    if (!isPid) {
      setStatus("Invalid recipient: must be a Principal ID");
      return;
    }

    const totalE8s = amountE8s + BigInt(LEDGER_FEE_E8S);

    if (accountDetails && BigInt(accountDetails.balance) < totalE8s) {
      setStatus(
        `Insufficient balance: need at least ${formatIcp(totalE8s)} ICP (including fees)`,
      );
      return;
    }

    const confirmed = window.confirm(
      `Transfer ${transferAmount} ICP to ${recipient}? Ledger fee: ${formatIcp(LEDGER_FEE_E8S)} ICP. Total deduction: ${formatIcp(totalE8s)} ICP.`,
    );
    if (!confirmed) return;

    setLoading(true);
    setStatus("Transferring...");
    try {
      const result = await backendActor.transfer_icp(recipient, amountE8s);
      if ("err" in result) {
        throw new Error(result.err);
      }
      setStatus(`Transfer successful. Block: ${result.ok}`);
      try {
        await navigator.clipboard.writeText(String(result.ok));
        setStatus(`Transfer successful. Block: ${result.ok} (copied)`);
      } catch (_) {
        // Clipboard access can fail in some browsers; ignore.
      }
      await loadAccount();
      setIsTransferOpen(false);
      setRecipient("");
      setTransferAmount("");
    } catch (error) {
      setStatus("Transfer failed. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className={`app-shell ${identity ? "is-authenticated" : ""}`}>
      <a className="skip-link" href="#vault-content">
        Skip to content
      </a>
      <header className="app-header">
        <a className="brand" href="#" aria-label="Seed Vault home">
          <span className="brand-mark">
            <VaultIcon type="shield" size={26} />
          </span>
          <span>
            SEED<span className="brand-light">VAULT</span>
            <small>YOUR PRIVATE RESERVE</small>
          </span>
        </a>
        <nav aria-label="Main navigation">
          <a
            className="nav-active"
            href={identity ? "#your-vault" : "#vault-content"}
          >
            <VaultIcon type="grid" size={16} /> My vault
          </a>
          <a href="#protection">Protection</a>
          <a
            href="https://github.com/dickhery/seed-vault"
            target="_blank"
            rel="noopener noreferrer"
          >
            Source code <span aria-hidden="true">↗</span>
          </a>
        </nav>
        <div className="header-right">
          <span className="network-label">
            <span className="live-dot" /> Internet Computer
          </span>
          {identity && (
            <button type="button" className="ghost-button" onClick={logout}>
              <VaultIcon size={15} /> Lock vault
            </button>
          )}
        </div>
      </header>

      <section className="hero-panel" id="vault-content">
        <div className="hero-copy">
          <div className="eyebrow-row">
            <span className="eyebrow-pill">
              <span className="live-dot" />
              {identity
                ? "AUTHENTICATED SESSION"
                : "A PRIVATE PLACE FOR WHAT MATTERS"}
            </span>
          </div>
          <h1>
            {identity ? (
              <>
                Your private
                <br />
                <em>reserve.</em>
              </>
            ) : (
              <>
                Your keys.
                <br />
                Your <em>peace of mind.</em>
              </>
            )}
          </h1>
          <p className="hero-lead">
            {identity
              ? "Your vault is open. Your secrets stay encrypted until you choose to reveal them."
              : "A personal vault for recovery phrases, passwords, and the secrets you can’t afford to lose."}
          </p>
          <p className="hero-description">
            Encrypted on your device. Protected with Internet Identity.
            <br className="desktop-break" /> Stored on the Internet Computer.
          </p>
          <div className="hero-actions">
            {identity ? (
              <>
                <button
                  type="button"
                  onClick={() => scrollToSection("your-vault")}
                >
                  <VaultIcon /> Your encrypted vault{" "}
                  <VaultIcon type="arrow" size={18} />
                </button>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => scrollToSection("save-secret")}
                >
                  + Add a secret
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={login}
                  disabled={!isSecureContext || !authReady}
                >
                  <VaultIcon size={18} />
                  {authReady ? "Open your vault" : "Preparing sign-in…"}
                  <VaultIcon type="arrow" size={18} />
                </button>
                <a className="inline-link" href="#protection">
                  Explore the protection <span aria-hidden="true">↓</span>
                </a>
              </>
            )}
          </div>
          <p className="sign-in-note">
            {identity ? (
              <span className="mono">{truncateMiddle(principalText, 12)}</span>
            ) : (
              "Sign in with Internet Identity. No vault password to remember."
            )}
          </p>
        </div>
        <VaultIllustration />
      </section>

      <section className="protection-strip" aria-label="Vault protection">
        <div>
          <VaultIcon type="shield" size={25} />
          <span>
            <strong>AES-256-GCM</strong>
            <small>Authenticated encryption</small>
          </span>
        </div>
        <div>
          <VaultIcon type="key" size={25} />
          <span>
            <strong>Your identity. Your access.</strong>
            <small>Keys delivered privately with vetKeys</small>
          </span>
        </div>
        <div>
          <VaultIcon size={25} />
          <span>
            <strong>Revealed only for a moment</strong>
            <small>60-second clear · lock on tab leave</small>
          </span>
        </div>
      </section>
      {identity && (
        <section className="hero-stats" aria-label="Vault overview">
          {overviewCards.map((card) => (
            <article key={card.label} className="stat-card">
              <p className="stat-label">{card.label}</p>
              <p className="stat-value">{card.value}</p>
              <p className="stat-note">{card.note}</p>
            </article>
          ))}
        </section>
      )}
      {identity && Object.values(legacyItems).some(Boolean) && (
        <section className="status-banner status-warning" role="alert">
          <strong>Older encryption needs your attention</strong>
          <p>
            Reveal each item marked “Encryption upgrade needed” to re-encrypt it
            with your identity-bound key. Rotate the original passwords or
            recovery phrases: the older version used a predictable key.
          </p>
        </section>
      )}
      {legacyWarning && (
        <section className="status-banner status-warning" role="alert">
          <strong>Legacy encryption recovered</strong>
          <p>
            This item used an older, vulnerable encryption format. It has been
            re-encrypted with your identity-bound key. Rotate the original
            password or move funds to a new recovery phrase; re-encryption
            cannot undo past exposure.
          </p>
        </section>
      )}

      {status && (
        <section className={`status-banner status-${statusTone}`} role="status">
          <p className="status-title">
            {statusTone === "error"
              ? "Something needs attention"
              : statusTone === "success"
                ? "Action completed"
                : statusTone === "warning"
                  ? "Heads up"
                  : "Current status"}
          </p>
          <p>{status}</p>
        </section>
      )}

      {showProcessingNotice && (
        <section className="processing-notice" role="status">
          Processing can take up to 45 seconds because the app waits for secure
          key derivation and blockchain confirmations. Keep this tab open until
          the status updates.
        </section>
      )}

      <section className="info-grid" id="protection">
        <article className="card info-card">
          <p className="section-kicker">01 / THE PROCESS</p>
          <h2>A little care. A lot of protection.</h2>
          <ol className="step-list">
            {APP_STEPS.map((step, index) => (
              <li key={step.title} className="step-item">
                <span className="step-index">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <div>
                  <h3>{step.title}</h3>
                  <p>{step.description}</p>
                </div>
              </li>
            ))}
          </ol>
        </article>
        <article className="card info-card">
          <p className="section-kicker">02 / THE PROTECTION</p>
          <h2>Private by construction.</h2>
          <ul className="bullet-list">
            {SAFETY_NOTES.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </article>
        <article className="card info-card">
          <p className="section-kicker">03 / YOUR PART</p>
          <h2>Good security starts with you.</h2>
          <ul className="bullet-list">
            {PREP_CHECKLIST.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </article>
      </section>

      {identity ? (
        <div className="dashboard-grid">
          <section className="card funding-panel" id="fund-vault">
            <div className="section-heading">
              <div>
                <p className="section-kicker">Step 1</p>
                <h2>Fund your vault</h2>
                <p className="section-description">
                  Send ICP to your personal deposit account below. Seed Vault
                  uses that balance for encryption, decryption, and ledger fees.
                </p>
              </div>
              <button
                type="button"
                onClick={loadAccount}
                disabled={isRefreshing || loading}
                className={`${isRefreshing ? "button-loading" : ""}`}
              >
                Refresh vault
                {isRefreshing && <span className="loading-spinner" />}
              </button>
            </div>

            <div className="mini-stat-grid">
              <article className="mini-stat">
                <span>Vault balance</span>
                <strong>
                  {accountDetails
                    ? `${formatIcp(accountDetails.balance)} ICP`
                    : "Loading..."}
                </strong>
              </article>
              <article className="mini-stat">
                <span>Canister cycles</span>
                <strong>{canisterCycles.toLocaleString()}</strong>
              </article>
            </div>

            <div className="instruction-list">
              <p>1. Copy the deposit account ID.</p>
              <p>2. Send ICP from your wallet or exchange account.</p>
              <p>
                3. Return here and refresh if the balance does not update
                automatically.
              </p>
            </div>

            <div className="account-box">
              <div>
                <p className="field-label">Deposit account ID</p>
                <p className="mono-block">
                  {accountId || "Computing your account ID..."}
                </p>
              </div>
              <button
                type="button"
                className={`copy-button ${copyStatus === "Copied!" ? "copied" : ""}`}
                onClick={async () => {
                  if (!isSecureContext) {
                    setStatus(
                      "Copy is only available over HTTPS or localhost.",
                    );
                    return;
                  }
                  if (!accountId) {
                    setStatus(
                      "Account ID is still computing. Please try again.",
                    );
                    return;
                  }

                  try {
                    await navigator.clipboard.writeText(accountId);
                    setCopyStatus("Copied!");
                    setTimeout(() => setCopyStatus(""), 2000);
                  } catch (_) {
                    setStatus(
                      "Unable to copy the account ID right now. Please try again.",
                    );
                  }
                }}
              >
                {copyStatus || "Copy account ID"}
              </button>
            </div>

            <details className="info-details">
              <summary>Pricing and balance notes</summary>
              <div className="details-stack">
                <p className="muted">
                  A 0.0001 ICP ledger fee is reserved for each charge.
                </p>
                <p className="muted">
                  Estimated secure action cost:{" "}
                  {estimatedCost ? `~${estimatedCost} ICP` : "loading..."}
                </p>
                <p className="muted">
                  Last pricing refresh:{" "}
                  {estimateTimestamp
                    ? new Date(estimateTimestamp).toLocaleString()
                    : "not yet updated"}
                </p>
                <p className="muted">
                  Costs adjust with the CMC conversion rate, so it is normal for
                  the estimate to change over time.
                </p>
                {usingFallbackPricing && (
                  <p
                    className={isLocalEnvironment ? "status" : "status warning"}
                  >
                    {isLocalEnvironment
                      ? "Local development uses a conservative estimate because the local replica cannot query mainnet pricing."
                      : "Live exchange data is temporarily unavailable. Refresh before paying if you want the newest estimate."}
                  </p>
                )}
              </div>
            </details>

            {!isTransferOpen && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  setIsTransferOpen(true);
                  loadAccount();
                }}
                disabled={loading}
              >
                Withdraw unused ICP
              </button>
            )}

            {paymentPrompt && (
              <div className="callout payment-callout">
                <p>
                  {paymentPrompt.message || (
                    <>
                      Please transfer at least{" "}
                      <strong>{formatIcp(paymentPrompt.required)} ICP</strong>{" "}
                      to the deposit account above.
                    </>
                  )}
                </p>
                <p className="muted">Waiting for funds to arrive...</p>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => {
                    setIsWaiting(false);
                    waitingRef.current = false;
                    setPaymentPrompt(null);
                    setStatus("Payment cancelled by user.");
                  }}
                  disabled={!isWaiting}
                >
                  Cancel waiting
                </button>
              </div>
            )}

            {isTransferOpen && (
              <div className="callout">
                <h3>Transfer ICP out of the vault</h3>
                <form onSubmit={handleTransfer} className="vault-form">
                  <label>
                    Recipient principal ID
                    <input
                      required
                      value={recipient}
                      onChange={(e) => setRecipient(e.target.value.trim())}
                      placeholder="aaaaa-aa"
                    />
                  </label>
                  <label>
                    Amount (ICP)
                    <input
                      required
                      type="number"
                      step="0.00000001"
                      min="0.00000001"
                      value={transferAmount}
                      onChange={(e) => setTransferAmount(e.target.value)}
                      placeholder="0.10000000"
                    />
                  </label>
                  <div className="action-row">
                    <button
                      type="submit"
                      disabled={loading || !recipient || !transferAmount}
                    >
                      Send ICP
                    </button>
                    <button
                      type="button"
                      className="ghost-button"
                      onClick={() => {
                        setIsTransferOpen(false);
                        setRecipient("");
                        setTransferAmount("");
                        setStatus("");
                      }}
                      disabled={loading}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              </div>
            )}
          </section>

          <section className="card composer-panel" id="save-secret">
            <div className="section-heading">
              <div>
                <p className="section-kicker">Step 2</p>
                <h2>Save a new secret</h2>
                <p className="section-description">
                  Add a clear label and the secret you want to protect.
                  Passwords, passphrases, and recovery phrases can each be up to
                  {` ${MAX_SEED_CHARS} `}
                  characters, and you can attach one image up to 1 MB.
                </p>
              </div>
            </div>

            <form onSubmit={handleAddSeed} className="vault-form">
              <label>
                Vault label
                <input
                  required
                  maxLength={MAX_SEED_NAME_CHARS}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Personal Ledger recovery"
                />
                <p className="helper-copy">
                  {name.length}/{MAX_SEED_NAME_CHARS} characters
                </p>
                {name.length > MAX_SEED_NAME_CHARS && (
                  <p className="status error">
                    Name exceeds {MAX_SEED_NAME_CHARS} characters.
                  </p>
                )}
              </label>
              <label>
                Secret, password, or recovery phrase
                <textarea
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  className={showDraft ? "" : "masked-draft"}
                  required
                  maxLength={MAX_SEED_CHARS}
                  value={phrase}
                  onChange={(e) => setPhrase(e.target.value)}
                  placeholder="Enter a password, seed phrase, passphrase, or another sensitive secret"
                />
                <button
                  className="ghost-button draft-toggle"
                  type="button"
                  onClick={() => setShowDraft(!showDraft)}
                >
                  {showDraft ? "Mask entry" : "Show entry"}
                </button>
                <p className="helper-copy">
                  {phrase.length}/{MAX_SEED_CHARS} characters
                </p>
                <p className="status warning">
                  Secrets are stored exactly as entered, so double-check
                  capitalization, spaces, and symbols before saving.
                </p>
              </label>
              <label>
                Optional image attachment (max 1 MB)
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) {
                      setImageFile(null);
                      setImagePreviewName("");
                      return;
                    }
                    if (
                      !["image/png", "image/jpeg", "image/webp"].includes(
                        file.type,
                      )
                    ) {
                      setStatus("Choose a PNG, JPEG, or WebP image.");
                      return;
                    }
                    if (file.size > 1_048_540) {
                      setStatus("Image too large. Max size is 1MB.");
                      setImageFile(null);
                      setImagePreviewName("");
                      return;
                    }
                    const reader = new FileReader();
                    reader.onload = () => {
                      if (reader.result) {
                        setImageFile(new Uint8Array(reader.result));
                        setImagePreviewName(file.name);
                      }
                    };
                    reader.readAsArrayBuffer(file);
                  }}
                />
                {imagePreviewName && (
                  <p className="helper-copy">
                    Selected image: {imagePreviewName}
                  </p>
                )}
              </label>
              <button
                type="submit"
                disabled={
                  !name ||
                  !phrase ||
                  name.length > MAX_SEED_NAME_CHARS ||
                  isAddingSeed ||
                  loading
                }
                className={isAddingSeed ? "button-loading" : ""}
              >
                Encrypt and save
                {isAddingSeed && <span className="loading-spinner" />}
              </button>
            </form>
          </section>

          <section className="card vault-panel" id="your-vault">
            <div className="section-heading">
              <div>
                <p className="section-kicker">Step 3</p>
                <h2>Your encrypted vault</h2>
                <p className="section-description">
                  Secrets are encrypted. Labels are visible to the service; use
                  labels without sensitive information.
                </p>
              </div>
              <span className="meta-chip">
                {seedNames.length} item{seedNames.length === 1 ? "" : "s"}
              </span>
            </div>

            <label className="vault-search">
              <span className="field-label">Find a secret</span>
              <input
                type="search"
                placeholder="Search your labels…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            {loading ? (
              <p className="muted">Loading your vault...</p>
            ) : seedNames.length === 0 ? (
              <div className="empty-state">
                <h3>Your vault is empty</h3>
                <p>Save your first encrypted secret to see it here.</p>
                <button
                  type="button"
                  onClick={() => scrollToSection("save-secret")}
                >
                  Save your first secret
                </button>
              </div>
            ) : (
              <ul className="seed-list">
                {seedNames
                  .filter((seedName) =>
                    seedName.toLowerCase().includes(search.toLowerCase()),
                  )
                  .map((seedName) => (
                    <li key={seedName} className="vault-item">
                      <div className="seed-row">
                        <div className="seed-body">
                          <div className="seed-header">
                            <div>
                              <p className="seed-name">
                                <VaultIcon size={18} />
                                {seedName}
                              </p>
                              <div className="meta-row compact">
                                <span className="meta-chip">
                                  {decryptedSeeds[seedName]
                                    ? "In memory · auto-clears"
                                    : "Encrypted at rest"}
                                </span>
                                {hasImages[seedName] && (
                                  <span className="meta-chip">
                                    Image attached
                                  </span>
                                )}
                                {legacyItems[seedName] && (
                                  <span className="meta-chip accent">
                                    Encryption upgrade needed
                                  </span>
                                )}
                                {decryptedSeeds[seedName] &&
                                  seedExpirations[seedName] > nowTs && (
                                    <span className="meta-chip accent">
                                      Currently revealed
                                    </span>
                                  )}
                              </div>
                            </div>
                            <div className="seed-actions">
                              {!decryptedSeeds[seedName] && (
                                <button
                                  type="button"
                                  onClick={() => decryptAllForSeed(seedName)}
                                  disabled={
                                    decryptingSeeds[seedName] ||
                                    loading ||
                                    deletingSeeds[seedName]
                                  }
                                  className={
                                    decryptingSeeds[seedName]
                                      ? "button-loading"
                                      : ""
                                  }
                                >
                                  {hasImages[seedName]
                                    ? "Reveal secret & image"
                                    : "Reveal secret"}
                                  {decryptingSeeds[seedName] && (
                                    <span className="loading-spinner" />
                                  )}
                                </button>
                              )}
                              {!hasImages[seedName] && (
                                <button
                                  type="button"
                                  className="secondary-button"
                                  onClick={() => setAddingImageFor(seedName)}
                                  disabled={loading}
                                >
                                  Add image
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => deleteSeed(seedName)}
                                disabled={
                                  decryptingSeeds[seedName] ||
                                  deletingSeeds[seedName] ||
                                  loading
                                }
                                className={`delete-button ${deletingSeeds[seedName] ? "button-loading" : ""}`}
                              >
                                Delete
                                {deletingSeeds[seedName] && (
                                  <span className="loading-spinner" />
                                )}
                              </button>
                            </div>
                          </div>

                          {decryptedSeeds[seedName] &&
                          seedExpirations[seedName] > nowTs ? (
                            <div className="revealed-panel">
                              <p className="seed-phrase">
                                {hiddenSeeds[seedName]
                                  ? "••••••••••••••••••••••••••"
                                  : decryptedSeeds[seedName]}
                              </p>
                              <p className="helper-copy">
                                Auto-clear in{" "}
                                {Math.max(
                                  0,
                                  Math.floor(
                                    (seedExpirations[seedName] - nowTs) / 1000,
                                  ),
                                )}
                                s
                              </p>
                              <div className="phrase-controls">
                                <button
                                  type="button"
                                  className="secondary-button"
                                  onClick={() => clearDecryptedSeed(seedName)}
                                >
                                  Lock item
                                </button>
                                <button
                                  type="button"
                                  className="hide-button"
                                  onClick={() =>
                                    setHiddenSeeds((prev) => ({
                                      __proto__: null,
                                      ...prev,
                                      [seedName]: !prev[seedName],
                                    }))
                                  }
                                >
                                  {hiddenSeeds[seedName]
                                    ? "Reveal text"
                                    : "Hide text"}
                                </button>
                                <button
                                  type="button"
                                  className={`copy-button ${copyStatuses[seedName] === "Copied!" ? "copied" : ""}`}
                                  onClick={async () => {
                                    if (hiddenSeeds[seedName]) {
                                      setStatus(
                                        "Reveal the secret before copying.",
                                      );
                                      return;
                                    }

                                    if (!isSecureContext) {
                                      setStatus(
                                        "Copy is only available over HTTPS or localhost.",
                                      );
                                      return;
                                    }

                                    const confirmed = window.confirm(
                                      "Warning: Copying exposes the revealed secret to your clipboard and other apps or extensions may read it. Only continue on a trusted device.",
                                    );
                                    if (!confirmed) {
                                      setStatus("Copy cancelled.");
                                      return;
                                    }

                                    try {
                                      await navigator.clipboard.writeText(
                                        decryptedSeeds[seedName],
                                      );
                                      setCopyStatuses((prev) => ({
                                        __proto__: null,
                                        ...prev,
                                        [seedName]: "Copied!",
                                      }));
                                      setTimeout(
                                        () =>
                                          setCopyStatuses((prev) => ({
                                            __proto__: null,
                                            ...prev,
                                            [seedName]: "",
                                          })),
                                        2000,
                                      );
                                      setTimeout(() => {
                                        navigator.clipboard
                                          .writeText("")
                                          .catch(() => {});
                                      }, 5000);
                                    } catch (_) {
                                      setStatus(
                                        "Failed to copy. Please try again.",
                                      );
                                    }
                                  }}
                                >
                                  {copyStatuses[seedName] || "Copy secret"}
                                </button>
                              </div>
                            </div>
                          ) : (
                            <p className="vault-note">
                              This item is safely encrypted and hidden. Reveal
                              it only when you need to use it.
                            </p>
                          )}

                          {decryptedImages[seedName] &&
                            !hiddenSeeds[seedName] && (
                              <div className="image-preview">
                                <p className="helper-copy">
                                  Decrypted image preview
                                </p>
                                <img
                                  src={decryptedImages[seedName]}
                                  alt={`Seed ${seedName} attachment`}
                                  onClick={() =>
                                    setEnlargedImage(decryptedImages[seedName])
                                  }
                                />
                              </div>
                            )}
                        </div>
                      </div>

                      {addingImageFor === seedName && (
                        <div className="callout callout-inline">
                          <p className="muted">
                            Attach an image to "{seedName}" (max 1 MB)
                          </p>
                          <input
                            type="file"
                            accept="image/png,image/jpeg,image/webp"
                            onChange={(e) => {
                              const file = e.target.files?.[0];
                              if (!file) {
                                setPendingImageFile(null);
                                return;
                              }
                              if (
                                ![
                                  "image/png",
                                  "image/jpeg",
                                  "image/webp",
                                ].includes(file.type)
                              ) {
                                setStatus("Choose a PNG, JPEG, or WebP image.");
                                return;
                              }
                              if (file.size > 1_048_540) {
                                setStatus("Image too large. Max size is 1MB.");
                                setPendingImageFile(null);
                                return;
                              }
                              const reader = new FileReader();
                              reader.onload = () => {
                                if (reader.result) {
                                  setPendingImageFile(
                                    new Uint8Array(reader.result),
                                  );
                                }
                              };
                              reader.readAsArrayBuffer(file);
                            }}
                          />
                          <div className="action-row">
                            <button
                              type="button"
                              onClick={() => addImageToSeed(seedName)}
                              disabled={loading}
                            >
                              Save image
                            </button>
                            <button
                              type="button"
                              className="ghost-button"
                              onClick={() => {
                                setAddingImageFor(null);
                                setPendingImageFile(null);
                              }}
                              disabled={loading}
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      )}
                    </li>
                  ))}
              </ul>
            )}
          </section>
        </div>
      ) : (
        <section className="welcome-panel">
          <div>
            <p className="section-kicker">A RESERVE, NOT YOUR ONLY BACKUP</p>
            <h2>
              Keep an offline copy.
              <br />
              Keep your peace of mind.
            </h2>
          </div>
          <p>
            Use a trusted device, keep an offline backup, and start with a small
            deposit. Seed Vault protects stored secrets; it cannot protect a
            compromised browser or recover a lost Internet Identity.
          </p>
        </section>
      )}
      <footer className="app-footer">
        <span className="brand-footer">
          <VaultIcon type="shield" size={18} /> SEED VAULT
        </span>
        <span>Built on the Internet Computer · Open source</span>
        <a
          href="https://github.com/dickhery/seed-vault/blob/main/SECURITY.md"
          target="_blank"
          rel="noopener noreferrer"
        >
          Security & limitations ↗
        </a>
      </footer>
      {enlargedImage && (
        <div
          className="modal"
          role="dialog"
          aria-modal="true"
          aria-label="Decrypted image"
          onClick={() => setEnlargedImage(null)}
        >
          <button
            type="button"
            className="modal-close"
            autoFocus
            onClick={() => setEnlargedImage(null)}
          >
            Close preview
          </button>
          <img src={enlargedImage} alt="Enlarged view" />
        </div>
      )}
    </main>
  );
}

export default App;
