import Array "mo:base/Array";
import Blob "mo:base/Blob";
import Char "mo:base/Char";
import Error "mo:base/Error";
import ExperimentalCycles "mo:base/ExperimentalCycles";
import Nat "mo:base/Nat";
import Int "mo:base/Int";
import Nat8 "mo:base/Nat8";
import Nat64 "mo:base/Nat64";
import Principal "mo:base/Principal";
import Result "mo:base/Result";
import Text "mo:base/Text";
import Time "mo:base/Time";
import Trie "mo:base/Trie";

persistent actor Self {
  // Type definitions for vetKD interactions
  type VetKdKeyId = { curve : { #bls12_381_g2 }; name : Text };
  type VetKdPublicKeyArgs = { canister_id : ?Principal; context : Blob; key_id : VetKdKeyId };
  type VetKdDeriveKeyArgs = { input : Blob; context : Blob; key_id : VetKdKeyId; transport_public_key : Blob };
  type EncryptedKeyReply = { encrypted_key : Blob };
  type PublicKeyReply = { public_key : Blob };

  // ICP ledger (ICRC-1) types
  type Account = { owner : Principal; subaccount : ?Blob };
  type TransferError = {
    #InsufficientFunds : { balance : Nat };
    #BadBurn : { min_burn_amount : Nat };
    #TooOld;
    #CreatedInFuture : { ledger_time : Nat64 };
    #Duplicate : { duplicate_of : Nat };
    #TemporarilyUnavailable;
    #BadFee : { expected_fee : Nat };
    #GenericError : { error_code : Nat; message : Text };
  };
  type TransferArg = {
    from_subaccount : ?Blob;
    to : Account;
    amount : Nat;
    fee : ?Nat;
    memo : ?Blob;
    created_at_time : ?Nat64;
  };
  type TransferResult = { #Ok : Nat; #Err : TransferError };

  type Ledger = actor {
    icrc1_balance_of : Account -> async Nat;
    icrc1_transfer : TransferArg -> async TransferResult;
  };

  // XRC exchange rate types. Motoko reserves `class` as a keyword; the trailing
  // underscore keeps the Motoko identifier valid while Candid still serializes
  // the field name as `class` (the standard keyword-escape mapping in Motoko).
  type XrcAsset = { symbol : Text; class_ : { #Cryptocurrency; #FiatCurrency } };
  type XrcGetExchangeRateRequest = { base_asset : XrcAsset; quote_asset : XrcAsset; timestamp : ?Nat64 };
  type XrcGetExchangeRateResult = { #Ok : { rate : Nat64 }; #Err : Text };
  type Xrc = actor {
    // XRC is an update call that requires cycles; declaring it as such ensures cycles
    // are attached and the request is accepted.
    get_exchange_rate : shared (XrcGetExchangeRateRequest) -> async XrcGetExchangeRateResult;
  };

  // Call the management canister directly for vetKD.
  type VetKdApi = actor {
    vetkd_public_key : VetKdPublicKeyArgs -> async PublicKeyReply;
    vetkd_derive_key : VetKdDeriveKeyArgs -> async EncryptedKeyReply;
  };

  type NotifyArg = { block_index : Nat64 };
  type CyclesMintingCanister = actor {
    notify_mint_cycles : NotifyArg -> async ();
  };

  // Cycles ledger (ICRC-1/2/3) minimal surface used for withdrawals.
  type CyclesLedgerAccount = { owner : Principal; subaccount : ?[Nat8] };
  type CyclesWithdrawArgs = {
    amount : Nat;
    from_subaccount : ?[Nat8];
    to : Principal;
    created_at_time : ?Nat64;
  };
  type CyclesWithdrawError = {
    #GenericError : { message : Text; error_code : Nat };
    #TemporarilyUnavailable;
    #Duplicate : { duplicate_of : Nat };
    #BadFee : { expected_fee : Nat };
    #InvalidReceiver : { receiver : Principal };
    #CreatedInFuture : { ledger_time : Nat64 };
    #TooOld;
    #InsufficientFunds : { balance : Nat };
    #FailedToWithdraw : { rejection_code : {#NoError; #CanisterError; #SysTransient; #DestinationInvalid; #Unknown; #SysFatal; #CanisterReject}; rejection_reason : Text; fee_block : ?Nat };
  };
  type CyclesWithdrawResult = { #Ok : Nat; #Err : CyclesWithdrawError };
  type CyclesLedger = actor {
    icrc1_balance_of : CyclesLedgerAccount -> async Nat;
    withdraw : CyclesWithdrawArgs -> async CyclesWithdrawResult;
  };

  // Legacy stable bindings below are retained verbatim for upgrade compatibility.
  // New pricing and conversion paths use transient cycleService instead.
  let IC : VetKdApi = actor "aaaaa-aa";
  // Ledger actor reference recreated per call to avoid stable-type compatibility issues across upgrades.
  private func ledger() : Ledger = actor ("ryjl3-tyaaa-aaaaa-aaaba-cai") : Ledger;
  let XRC : Xrc = actor "uf6dk-hyaaa-aaaaq-qaaaq-cai";
  let CYCLES_LEDGER : CyclesLedger = actor "um5iw-rqaaa-aaaaq-qaaba-cai";

  // Keep domain separator as a blob and convert to bytes when building the vetKD context.
  let DOMAIN_SEPARATOR : Blob = Text.encodeUtf8("seed-vault-app");

  let ICP_TRANSFER_FEE : Nat = 10_000;
  let CYCLES_PER_XDR : Nat = 1_000_000_000_000;
  let ICP_PER_XDR_FALLBACK : Nat = 50_000_000; // 0.5 ICP in e8s fallback
  let MAX_OPERATION_COST_E8S : Nat = 100_000_000; // Safety cap: 1 ICP
  let MAX_RATE_DEVIATION_PERCENT : Nat = 10; // Reject fresh rates that drift too far from cached values
  // 420 UTF-8 characters can expand to ~1680 bytes in the worst case; AES-GCM adds
  // a 16-byte tag, so we reject ciphertexts above 2 KB to enforce the character limit
  // even if the frontend is bypassed.
  let MAX_SEED_CIPHER_BYTES : Nat = 2_048;
  let MAX_IMAGE_BYTES : Nat = 1_048_576; // 1 MB limit for encrypted image payloads
  let MAX_SEED_NAME_CHARS : Nat = 100;
  let MAX_SEEDS_PER_USER : Nat = 50;
  let ENCRYPT_CYCLE_COST : Nat = 0;
  let DECRYPT_CYCLE_COST : Nat = 0;
  let PRICING_REFRESH_INTERVAL_NS : Int = 300_000_000_000; // 5 minutes
  let FALLBACK_RETRY_INTERVAL_NS : Int = 60_000_000_000; // 1 minute between fallback retries
  // The XRC requires at least 1B cycles to be attached to each request. Send a
  // larger allowance so we avoid intermittent `NotEnoughCycles` rejections on
  // busier subnets and during cache misses, which otherwise force the UI to fall
  // back to stale pricing and show zero/near-zero costs.
  let XRC_CALL_CYCLES : Nat = 50_000_000_000;
  // Match the cycles attached in vetkd_derive_key so pricing reflects the
  // actual derivation cost instead of an inflated estimate.
  let DERIVE_CYCLE_COST : Nat = 26_153_846_153;
  // Withdraw fee on cycles ledger (100M cycles).
  let CYCLES_WITHDRAW_FEE : Nat = 100_000_000;
  // Add a small buffer so we can pay the fee to convert collected ICP into cycles.
  let ICP_TO_CYCLES_BUFFER_E8S : Nat = ICP_TRANSFER_FEE;
  let CMC_PRINCIPAL : Principal = Principal.fromText("rkp4c-7iaaa-aaaaa-aaaca-cai");
  let MINT_MEMO : Blob = Blob.fromArray([77, 73, 78, 84, 0, 0, 0, 0]); // "MINT\00\00\00\00"
  let CMC : CyclesMintingCanister = actor (Principal.toText(CMC_PRINCIPAL));

  type NotifyTopUpError = {
    #Refunded : { reason : Text; block_index : ?Nat64 };
    #Processing; #TransactionTooOld : Nat64; #InvalidTransaction : Text;
    #Other : { error_code : Nat64; error_message : Text };
  };
  transient let cycleService : actor {
    get_icp_xdr_conversion_rate : shared query () -> async {
      data : { timestamp_seconds : Nat64; xdr_permyriad_per_icp : Nat64 };
      hash_tree : Blob; certificate : Blob;
    };
    notify_top_up : { block_index : Nat64; canister_id : Principal } -> async { #Ok : Nat; #Err : NotifyTopUpError };
  } = actor "rkp4c-7iaaa-aaaaa-aaaca-cai";
  transient var pricingInFlight = false;
  transient var conversionInFlight = false;
  transient var pendingCallers : Trie.Trie<Principal, Bool> = Trie.empty();
  var pendingTopUpBlock : ?Nat64 = null;
  var lastConversionAttempt : Int = 0;

  private func requireAuthenticated(caller : Principal) : async* () {
    if (Principal.isAnonymous(caller)) throw Error.reject("Sign in with Internet Identity first.");
  };

  private func acquire(caller : Principal) : async* () {
    await* requireAuthenticated(caller);
    if (Trie.find(pendingCallers, callerKey(caller), Principal.equal) != null) {
      throw Error.reject("Another vault operation is in progress. Please wait.");
    };
    let (updated, _) = Trie.put(pendingCallers, callerKey(caller), Principal.equal, true);
    pendingCallers := updated;
  };

  private func release(caller : Principal) {
    let (updated, _) = Trie.remove(pendingCallers, callerKey(caller), Principal.equal);
    pendingCallers := updated;
  };

  private func validateTransport(key : Blob) : async* () {
    if (key.size() != 48) throw Error.reject("Invalid transport public key length.");
    if (ExperimentalCycles.balance() < 1_000_000_000_000 + DERIVE_CYCLE_COST) {
      throw Error.reject("Vault cycle reserve is low. Please retry after a top-up.");
    };
  };

  private func validEnvelope(cipher : Blob, iv : Blob, maximum : Nat) : Bool {
    let bytes = Blob.toArray(cipher);
    iv.size() == 12 and bytes.size() >= 20 and bytes.size() <= maximum and
      bytes[0] == 83 and bytes[1] == 86 and bytes[2] == 50 and bytes[3] == 0
  };

  type Seed = {
    name : Text;
    seed_cipher : Blob;
    seed_iv : Blob;
    image_cipher : ?Blob;
    image_iv : ?Blob;
  };

  // Legacy storage (name, seed_cipher, seed_iv) preserved for upgrade compatibility.
  var seedsByOwner : [(Principal, [(Text, Blob, Blob)])] = [];
  // Current storage mapping owner -> list of seeds (including optional images).
  var seedsByOwnerV2 : [(Principal, [Seed])] = [];
  // Remember the last successful XRC XDR/ICP rate so pricing stays fresh even if a later call fails.
  var last_xdr_per_icp_rate : Nat = 0;
  // Track when pricing was last refreshed so the frontend can present a meaningful timestamp and we can
  // throttle exchange-rate lookups to avoid unnecessary XRC calls.
  var last_xdr_refresh_ns : Int = 0;
  // Whether the most recent pricing refresh had to rely on the fallback rate instead of a live XRC response.
  var last_pricing_fallback_used : Bool = false;
  // Track per-user operation counts for rate limiting.
  var userOps : Trie.Trie<Principal, (Nat, Int)> = Trie.empty();
  // Track aggregate operations across all callers to mitigate Sybil-style rate limit bypasses.
  var globalOps : Nat = 0;
  var globalResetNs : Int = 0;
  // Persist per-user audit events (timestamp, description) for a short access history.
  var auditLogs : Trie.Trie<Principal, [(Int, Text)]> = Trie.empty();

  // Loosen rate limits and shorten the reset window to reduce spurious rejections
  // during heavier usage (for example, when users add images and decrypt multiple
  // seeds in quick succession).
  let RATE_LIMIT : Nat = 400; // operations per reset interval (300% increase)
  let GLOBAL_RATE_LIMIT : Nat = 4_000; // overall operations per reset interval (300% increase)
  let RESET_INTERVAL : Int = 300_000_000_000; // 5 minutes in nanoseconds

  // Upgrade migration: convert legacy tuple-based seeds into the richer Seed record format.
  private func ensureSeedsMigrated() {
    if (seedsByOwnerV2.size() == 0 and seedsByOwner.size() > 0) {
      let migrated = Array.tabulate<(Principal, [Seed])>(
        seedsByOwner.size(),
        func(i : Nat) : (Principal, [Seed]) {
          let (owner, legacySeeds) = seedsByOwner[i];
          let converted = Array.tabulate<Seed>(
            legacySeeds.size(),
            func(j : Nat) : Seed {
              let (n, c, iv) = legacySeeds[j];
              {
                name = n;
                seed_cipher = c;
                seed_iv = iv;
                image_cipher = null;
                image_iv = null;
              }
            },
          );
          (owner, converted)
        },
      );
      seedsByOwnerV2 := migrated;
      // Clear legacy data to avoid double-charging storage and keep future upgrades simpler.
      seedsByOwner := [];
    };
  };

  private func findOwnerIndex(owner : Principal) : ?Nat {
    ensureSeedsMigrated();
    var i : Nat = 0;
    while (i < seedsByOwnerV2.size()) {
      let (p, _) = seedsByOwnerV2[i];
      if (Principal.equal(p, owner)) {
        return ?i;
      };
      i += 1;
    };
    null;
  };

  private func sameName(a : Text, b : Text) : Bool {
    Text.equal(normalizeName(a), normalizeName(b))
  };

  private func hasSeedName(seeds : [Seed], name : Text) : Bool {
    var i : Nat = 0;
    while (i < seeds.size()) {
      let s = seeds[i];
      if (sameName(s.name, name)) {
        return true;
      };
      i += 1;
    };
    false;
  };

  private func normalizeName(name : Text) : Text {
    Text.trim(name, #predicate(Char.isWhitespace))
  };

  private func isValidSeedName(name : Text) : Bool {
    let trimmed = normalizeName(name);
    if (Text.size(trimmed) == 0) {
      return false;
    };

    let chars = Text.toArray(trimmed);
    let first = chars[0];
    let last = chars[chars.size() - 1];
    if (Char.equal(first, '-') or Char.equal(first, '_') or Char.equal(last, '-') or Char.equal(last, '_')) {
      return false;
    };
    var i : Nat = 0;
    while (i < chars.size()) {
      let c = chars[i];
      if (
        not (Char.isAlphabetic(c) or Char.isDigit(c) or Char.equal(c, ' ') or Char.equal(c, '-') or Char.equal(c, '_'))
      ) {
        return false;
      };
      i += 1;
    };
    true;
  };

  private func keyId() : VetKdKeyId {
    // Use the production key on mainnet; switch to "test_key_1" if you want cheaper testing.
    { curve = #bls12_381_g2; name = "key_1" };
  };

  private func callerKey(principal : Principal) : Trie.Key<Principal> {
    { key = principal; hash = Principal.hash(principal) }
  };

  private func subtractFloor(a : Nat, b : Nat) : Nat {
    Int.abs(Int.max(0, (a : Int) - b))
  };

  private func audit(event : Text, caller : Principal) {
    let ts = Time.now();

    let key = callerKey(caller);
    let existing = switch (Trie.find(auditLogs, key, Principal.equal)) {
      case (?entries) {
        let start = if (entries.size() > 100) { subtractFloor(entries.size(), 100) } else { 0 };
        Array.tabulate<(Int, Text)>(subtractFloor(entries.size(), start), func(i : Nat) : (Int, Text) { entries[start + i] })
      };
      case null { [] };
    };
    let start = if (existing.size() >= 100) { subtractFloor(existing.size(), 99) } else { 0 };
    let recent = Array.tabulate<(Int, Text)>(subtractFloor(existing.size(), start), func(i : Nat) : (Int, Text) { existing[start + i] });
    let updatedEntries = Array.append<(Int, Text)>(recent, [(ts, event)]);
    let (newTrie, _) = Trie.put(auditLogs, key, Principal.equal, updatedEntries);
    auditLogs := newTrie;
  };

  private func checkRateLimit(caller : Principal) : Result.Result<(), Text> {
    if (Principal.isAnonymous(caller)) return #err("Authentication required");
    let now = Time.now();
    let key = callerKey(caller);

    if (now - globalResetNs >= RESET_INTERVAL) {
      globalOps := 0;
      globalResetNs := now;
    };
    if (globalOps >= 1_000) {
      let retryNs = RESET_INTERVAL - (now - globalResetNs);
      let retryMs = if (retryNs > 0) { retryNs / 1_000_000 } else { 0 };
      return #err(
        "Global rate limit reached. Please retry in ~" # Int.toText(retryMs) # " ms to protect other users.",
      );
    };
    globalOps += 1;

    switch (Trie.find(userOps, key, Principal.equal)) {
      case (? (count, lastReset)) {
        if (now - lastReset >= RESET_INTERVAL) {
          let (updatedTrie, _) = Trie.put(userOps, key, Principal.equal, (1, now));
          userOps := updatedTrie;
          #ok(())
        } else if (count >= 60) {
          let retryNs = RESET_INTERVAL - (now - lastReset);
          let retryMs = if (retryNs > 0) { retryNs / 1_000_000 } else { 0 };
          #err("Rate limit exceeded. Try again in ~" # Int.toText(retryMs) # " ms.")
        } else {
          let (updatedTrie, _) = Trie.put(userOps, key, Principal.equal, (count + 1, lastReset));
          userOps := updatedTrie;
          #ok(())
        }
      };
      case null {
        let (updatedTrie, _) = Trie.put(userOps, key, Principal.equal, (1, now));
        userOps := updatedTrie;
        #ok(())
      };
    }
  };

  private func subaccount(principal : Principal) : Blob {
    let raw = Blob.toArray(Principal.toBlob(principal));
    let padded = Array.tabulate<Nat8>(32, func(i : Nat) : Nat8 {
      if (i < raw.size()) {
        raw[i]
      } else {
        0
      }
    });
    Blob.fromArray(padded);
  };

  // CMC expects a length-prefixed subaccount derived from the caller principal.
  private func cmcSubaccount(principal : Principal) : Blob {
    let raw = Blob.toArray(Principal.toBlob(principal));
    let padded = Array.tabulate<Nat8>(32, func(i : Nat) : Nat8 {
      if (i == 0) {
        Nat8.fromNat(raw.size())
      } else if (i <= raw.size()) {
        raw[i - 1]
      } else {
        0
      }
    });
    Blob.fromArray(padded)
  };

  private func refreshXdrRate(_force : Bool) : async { rate : Nat; fallback_used : Bool } {
    let now = Time.now();
    let cached = if (last_xdr_per_icp_rate > 0) { last_xdr_per_icp_rate } else { 1_000_000_000 };
    if (pricingInFlight or (last_xdr_refresh_ns > 0 and now - last_xdr_refresh_ns < 900_000_000_000)) {
      return { rate = cached; fallback_used = last_pricing_fallback_used or last_xdr_per_icp_rate == 0 };
    };
    pricingInFlight := true;
    last_xdr_refresh_ns := now;
    try {
        // Inter-canister query calls execute through consensus, so the CMC's
      // response is authoritative here without browser-side certificate parsing.
      let response = await cycleService.get_icp_xdr_conversion_rate();
      let rate = Nat64.toNat(response.data.xdr_permyriad_per_icp) * 100_000;
      if (rate == 0 or Nat64.toNat(response.data.timestamp_seconds) * 1_000_000_000 + 86_400_000_000_000 < Int.abs(now)) {
        last_pricing_fallback_used := true;
        return { rate = cached; fallback_used = true };
      };
      last_xdr_per_icp_rate := rate;
      last_pricing_fallback_used := false;
      { rate; fallback_used = false }
    } catch (_) {
      last_pricing_fallback_used := true;
      { rate = cached; fallback_used = true }
    } finally { pricingInFlight := false };
  };

  private func cyclesToIcp(cycles : Nat) : async { icp_e8s : Nat; fallback_used : Bool } {
    if (cycles == 0) {
      return { icp_e8s = 0; fallback_used = false };
    };

    let { rate; fallback_used } = await refreshXdrRate(false);
    let numerator : Nat = cycles * 100_000;
    let baseCost = ((numerator + rate) / rate);
    // Add a 10% buffer to account for execution and rounding without meaningfully
    // overcharging the caller.
    let buffered = (baseCost * 110 + 99) / 100;
    { icp_e8s = buffered + ICP_TO_CYCLES_BUFFER_E8S; fallback_used };
  };

  private func operationCycles(operation : Text, count : Nat) : Nat {
    if (Text.equal(operation, "encrypt")) {
      1_000_000_000 * count
    } else if (Text.equal(operation, "decrypt")) {
      DECRYPT_CYCLE_COST * count
    } else if (Text.equal(operation, "derive")) {
      DERIVE_CYCLE_COST * count
    } else {
      0
    };
  };

  private func assertCostWithinLimit(icp_e8s : Nat) : Result.Result<(), Text> {
    if (icp_e8s > MAX_OPERATION_COST_E8S) {
      #err("Estimated cost exceeds safety cap. Please retry later or contact support.")
    } else {
      #ok(())
    }
  };

  // Batch collected fees directly into execution cycles with CMC notify_top_up.
  private func convertToCycles(_amount : Nat) : async Result.Result<(), Text> {
    let now = Time.now();
    if (conversionInFlight or now - lastConversionAttempt < 3_600_000_000_000) return #ok(());
    conversionInFlight := true;
    lastConversionAttempt := now;
    try {
        let selfPrincipal = Principal.fromActor(Self);
      let block = switch (pendingTopUpBlock) {
        case (?existing) { existing };
        case null {
          let balance = await ledger().icrc1_balance_of({ owner = selfPrincipal; subaccount = null });
          // Batch conversions at >= 0.01 ICP instead of paying CMC and ledger
          // fees after every derivation. Keep a refund reserve in the account.
          if (balance < 2_000_000 + ICP_TRANSFER_FEE) return #ok(());
          let amount = Nat.min(balance - 1_000_000 - ICP_TRANSFER_FEE, 100_000_000);
          let transfer = await ledger().icrc1_transfer({
            from_subaccount = null;
            to = { owner = CMC_PRINCIPAL; subaccount = ?cmcSubaccount(selfPrincipal) };
            amount; fee = ?ICP_TRANSFER_FEE;
            memo = ?Blob.fromArray([84, 80, 85, 80, 0, 0, 0, 0]);
            created_at_time = ?Nat64.fromNat(Int.abs(Time.now()));
          });
          switch (transfer) {
            case (#Err(err)) { return #err("Cycle conversion transfer failed: " # debug_show(err)) };
            case (#Ok(index)) {
              let index64 = Nat64.fromNat(index);
              pendingTopUpBlock := ?index64;
              index64
            };
          }
        };
      };
      // Persist the block before notifying. If notification fails, retry this
      // same payment on the next batch rather than transferring ICP twice.
      switch (await cycleService.notify_top_up({ block_index = block; canister_id = selfPrincipal })) {
        case (#Ok(_)) { pendingTopUpBlock := null; #ok(()) };
        case (#Err(#Refunded(_))) { pendingTopUpBlock := null; #err("Cycle payment refunded by CMC") };
        case (#Err(err)) { #err("Cycle conversion pending: " # debug_show(err)) };
      }
    } catch (_) { #err("Cycle conversion pending; the next batch will retry") }
    finally { conversionInFlight := false };
  };

  private func chargeUser(caller : Principal, amount : Nat) : async Result.Result<Nat, Text> {
    let callerSub = subaccount(caller);
    let account : Account = { owner = Principal.fromActor(Self); subaccount = ?callerSub };

    let balance = try {
      await ledger().icrc1_balance_of(account)
    } catch (e) {
      return #err("Ledger unavailable: " # Error.message(e));
    };
    if (balance < amount + ICP_TRANSFER_FEE) {
      return #err("Insufficient balance. Please transfer more ICP to proceed.");
    };

    let transferResult = try {
      await ledger().icrc1_transfer({
        from_subaccount = ?callerSub;
        to = { owner = Principal.fromActor(Self); subaccount = null };
        amount = amount;
        fee = ?ICP_TRANSFER_FEE;
        memo = null;
        created_at_time = ?Nat64.fromNat(Int.abs(Time.now()));
      })
    } catch (e) {
      return #err("Ledger transfer failed: " # Error.message(e));
    };

    switch (transferResult) {
      case (#Ok(block)) { #ok(block) };
      case (#Err(#InsufficientFunds(_))) { #err("Ledger reports insufficient funds") };
      case (#Err(#BadFee({ expected_fee }))) {
        #err("Incorrect fee. Expected " # Nat.toText(expected_fee))
      };
      case (#Err(#GenericError({ message }))) { #err("Ledger error: " # message) };
      case (#Err(err)) { #err("Ledger rejected transfer: " # debug_show(err)) };
    };
  };

  // Attempt to refund previously charged ICP back to the caller's subaccount.
  private func refundUser(caller : Principal, amount : Nat, context : Text) : async () {
    if (amount <= ICP_TRANSFER_FEE) {
      return;
    };

    let refundable = subtractFloor(amount, ICP_TRANSFER_FEE);
    let toAccount : Account = { owner = Principal.fromActor(Self); subaccount = ?subaccount(caller) };

    try {
        let result = await ledger().icrc1_transfer({
        from_subaccount = null;
        to = toAccount;
        amount = refundable;
        fee = ?ICP_TRANSFER_FEE;
        memo = null;
        created_at_time = ?Nat64.fromNat(Int.abs(Time.now()));
      });

      switch (result) {
        case (#Ok(_)) { audit("Refunded user after failure: " # context, caller) };
        case (#Err(err)) {
          audit("Refund attempt failed: " # debug_show(err) # " | context=" # context, caller);
        };
      };
    } catch (e) {
      audit("Refund error: " # Error.message(e) # " | context=" # context, caller);
    };
  };

  private func validateRequestedName(name : Text) : Result.Result<Text, Text> {
    let normalized = normalizeName(name);
    if (Text.size(normalized) == 0) {
      return #err("Name cannot be empty");
    };
    if (Text.size(normalized) > MAX_SEED_NAME_CHARS) {
      return #err("Name too long. Maximum 100 characters.");
    };
    if (not isValidSeedName(normalized)) {
      return #err("Invalid characters in name. Allowed: letters, digits, spaces, hyphens, underscores.");
    };
    #ok(normalized)
  };

  private func context(principal : Principal) : Blob {
    let principalBytes : [Nat8] = Blob.toArray(Principal.toBlob(principal));
    let dom : [Nat8] = Blob.toArray(DOMAIN_SEPARATOR);
    let size = Nat8.fromNat(dom.size());
    let sizeArr : [Nat8] = [size];
    let withDomain : [Nat8] = Array.append(sizeArr, dom);
    let flattened : [Nat8] = Array.append(withDomain, principalBytes);
    Blob.fromArray(flattened);
  };

  public shared ({ caller }) func public_key() : async Blob {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { throw Error.reject(msg) }; case (#ok(())) {} };
    let { public_key } = await IC.vetkd_public_key({
      canister_id = null;
      context = context(caller);
      key_id = keyId();
    });
    public_key;
  };

  public shared ({ caller }) func get_account_details() : async {
    owner : Text;
    canister : Text;
    subaccount : Blob;
    balance : Nat;
  } {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { throw Error.reject(msg) }; case (#ok(())) {} };
    let callerSub = subaccount(caller);
    let account : Account = { owner = Principal.fromActor(Self); subaccount = ?callerSub };
    let balance = try {
      await ledger().icrc1_balance_of(account)
    } catch (_) {
      0
    };
    {
      owner = Principal.toText(caller);
      canister = Principal.toText(Principal.fromActor(Self));
      subaccount = callerSub;
      balance;
    };
  };

  public shared ({ caller }) func transfer_icp(to_text : Text, amount : Nat) : async Result.Result<Nat, Text> {
    await* acquire(caller);
    try {
      switch (checkRateLimit(caller)) { case (#err(msg)) { return #err(msg) }; case (#ok(())) {} };
      if (amount == 0) {
        return #err("Amount must be greater than zero");
      };

      let callerSub = subaccount(caller);
      let userAccount : Account = { owner = Principal.fromActor(Self); subaccount = ?callerSub };
      let balance = try {
        await ledger().icrc1_balance_of(userAccount)
      } catch (e) {
        return #err("Ledger unavailable: " # Error.message(e));
      };

      let principalRecipient : ?Principal = try {
        ?Principal.fromText(to_text)
      } catch (_) { null };

      switch (principalRecipient) {
        case null { return #err("Invalid recipient: must be a principal ID") };
        case (?toPrincipal) {
          let required = amount + ICP_TRANSFER_FEE;
          if (balance < required) {
            return #err("Insufficient balance to cover amount and fees");
          };

          let transferResult = try {
            await ledger().icrc1_transfer({
              from_subaccount = ?callerSub;
              to = { owner = toPrincipal; subaccount = null };
              amount = amount;
              fee = ?ICP_TRANSFER_FEE;
              memo = null;
              created_at_time = ?Nat64.fromNat(Int.abs(Time.now()));
            })
          } catch (e) {
            return #err("Ledger transfer failed: " # Error.message(e));
          };

          switch (transferResult) {
            case (#Ok(block)) { #ok(block) };
            case (#Err(#InsufficientFunds(_))) { #err("Ledger reports insufficient funds") };
            case (#Err(#BadFee({ expected_fee }))) {
              #err("Incorrect fee. Expected " # Nat.toText(expected_fee))
            };
            case (#Err(#GenericError({ message }))) { #err("Ledger error: " # message) };
            case (#Err(err)) { #err("Ledger rejected transfer: " # debug_show(err)) };
          };
        };
      };
    } finally { release(caller) };
  };

  private func estimateCostInternal(operation : Text, count : Nat, _caller : Principal) : async {
    cycles : Nat;
    icp_e8s : Nat;
    fallback_used : Bool;
  } {
    await* requireAuthenticated(_caller);
    if (count == 0 or count > 50 or (operation != "encrypt" and operation != "decrypt" and operation != "derive")) {
      throw Error.reject("Invalid operation estimate");
    };
    let cycles = operationCycles(operation, count);
    let { icp_e8s; fallback_used } = await cyclesToIcp(cycles);
    var capped = icp_e8s;
    var fallback = fallback_used;
    if (icp_e8s > MAX_OPERATION_COST_E8S) {
      capped := MAX_OPERATION_COST_E8S;
      fallback := true;
    };
    { cycles; icp_e8s = capped; fallback_used = fallback };
  };

  public shared ({ caller }) func estimate_cost(operation : Text, count : Nat) : async {
    cycles : Nat;
    icp_e8s : Nat;
    fallback_used : Bool;
  } {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { throw Error.reject(msg) }; case (#ok(())) {} };
    await estimateCostInternal(operation, count, caller);
  };

  // Backward-compatible estimator that accepts a record so argument ordering mismatches
  // in older generated bindings cannot trigger a decode trap. The frontend uses this
  // endpoint to avoid the "unexpected IDL type when parsing Text" rejection seen in
  // the legacy tuple signature.
  public shared ({ caller }) func estimate_cost_v2(args : { operation : Text; count : Nat }) : async {
    cycles : Nat;
    icp_e8s : Nat;
    fallback_used : Bool;
  } {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { throw Error.reject(msg) }; case (#ok(())) {} };
    await estimateCostInternal(args.operation, args.count, caller);
  };

  public shared ({ caller }) func refresh_pricing() : async {
    last_rate : Nat;
    last_refresh_nanoseconds : Int;
    fallback_used : Bool;
  } {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { throw Error.reject(msg) }; case (#ok(())) {} };
    let { rate; fallback_used } = await refreshXdrRate(false);
    {
      last_rate = rate;
      last_refresh_nanoseconds = last_xdr_refresh_ns;
      fallback_used = fallback_used;
    }
  };

  public query ({ caller }) func seed_count() : async Nat {
    if (Principal.isAnonymous(caller)) return 0;
    switch (findOwnerIndex(caller)) {
      case (?idx) { let (_, seeds) = seedsByOwnerV2[idx]; seeds.size() };
      case null { 0 };
    };
  };

  public query ({ caller }) func get_seed_names() : async [{ name : Text; has_image : Bool; encryption_version : Nat }] {
    if (Principal.isAnonymous(caller)) return [];
    switch (findOwnerIndex(caller)) {
      case (?idx) {
        let (_, seeds) = seedsByOwnerV2[idx];
        Array.map<Seed, { name : Text; has_image : Bool; encryption_version : Nat }>(
          seeds,
          func(s : Seed) : { name : Text; has_image : Bool; encryption_version : Nat } {
            { name = s.name; has_image = switch (s.image_cipher) { case (?_) true; case null false }; encryption_version = if (validEnvelope(s.seed_cipher, s.seed_iv, MAX_SEED_CIPHER_BYTES)) { 2 } else { 1 } };
          },
        );
      };
      case null { [] };
    };
  };

  public shared ({ caller }) func encrypted_symmetric_key_for_seed(name : Text, transport_public_key : Blob) : async Blob {
    await* acquire(caller);
    try {
      await* validateTransport(transport_public_key);
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { throw Error.reject(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { throw Error.reject(msg) };
        case (#ok(())) {};
      };

      let { icp_e8s } = await estimateCostInternal("derive", 1, caller);
      switch (assertCostWithinLimit(icp_e8s)) {
        case (#err(msg)) { throw Error.reject(msg) };
        case (#ok(())) {};
      };
      var charged = false;

      switch (await chargeUser(caller, icp_e8s)) {
        case (#err(msg)) { throw Error.reject(msg) };
        case (#ok(_)) { charged := true };
      };

      try {
          let input : Blob = Text.encodeUtf8(normalizedName);
        let { encrypted_key } = await (with cycles = 26_153_846_153) IC.vetkd_derive_key({
          input;
          context = context(caller);
          key_id = keyId();
          transport_public_key;
        });

        let amountToConvert = if (icp_e8s > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(icp_e8s, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
        ignore await convertToCycles(amountToConvert);
        audit("Derived encrypted symmetric key for seed", caller);
        encrypted_key;
      } catch (e) {
        if (charged) {
          await refundUser(caller, icp_e8s, "derive key: " # Error.message(e));
        };
        throw Error.reject("Failed to derive encrypted key");
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func add_seed(
    name : Text,
    cipher : Blob,
    iv : Blob,
    image_cipher : ?Blob,
    image_iv : ?Blob,
  ) : async Result.Result<(), Text> {
    await* acquire(caller);
    try {
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      if (not validEnvelope(cipher, iv, MAX_SEED_CIPHER_BYTES)) return #err("Expected version 2 AES-GCM ciphertext and a 12-byte IV");
      let cipherArr = Blob.toArray(cipher);
      if (cipherArr.size() == 0) {
        return #err("Ciphertext cannot be empty");
      };
      if (cipherArr.size() > MAX_SEED_CIPHER_BYTES) {
        return #err("Secret is too long. Limit is 420 characters.");
      };
      switch (image_cipher, image_iv) {
        case (?imgCipher, ?imgIv) {
          if (not validEnvelope(imgCipher, imgIv, MAX_IMAGE_BYTES)) return #err("Invalid image encryption envelope");
          let imgArr = Blob.toArray(imgCipher);
          if (imgArr.size() == 0) {
            return #err("Image ciphertext cannot be empty");
          };
          if (imgArr.size() > MAX_IMAGE_BYTES) {
            return #err("Encrypted image is too large. Limit is 1 MB.");
          };
          if (Blob.toArray(imgIv).size() == 0) {
            return #err("Image IV cannot be empty");
          };
        };
        case (null, null) {};
        case _ { return #err("Image ciphertext and IV must be supplied together") };
      };

      switch (findOwnerIndex(caller)) {
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          if (seeds.size() >= MAX_SEEDS_PER_USER) {
            return #err("Maximum number of seeds reached. Delete one before adding another.");
          };
          if (hasSeedName(seeds, normalizedName)) {
            return #err("Name already exists for this user");
          };
        };
        case null {};
      };

      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };

      var encryptOps : Nat = 1;
      switch (image_cipher) {
        case (?_) { encryptOps += 1 };
        case null {};
      };

      let { icp_e8s } = await estimateCostInternal("encrypt", encryptOps, caller);
      switch (assertCostWithinLimit(icp_e8s)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      var charged = false;
      let amountToConvert = if (icp_e8s > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(icp_e8s, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };

      if (icp_e8s > 0) {
        switch (await chargeUser(caller, icp_e8s)) {
          case (#err(msg)) { return #err(msg) };
          case (#ok(_)) { charged := true };
        };
      };

      try {
          let newSeed : Seed = {
          name = normalizedName;
          seed_cipher = cipher;
          seed_iv = iv;
          image_cipher = image_cipher;
          image_iv = image_iv;
        };

        switch (findOwnerIndex(caller)) {
          case (?idx) {
            let (_, seeds) = seedsByOwnerV2[idx];
            let updatedSeeds = Array.append<Seed>(seeds, [newSeed]);
            let updatedOwners = Array.tabulate<(Principal, [Seed])>(
              seedsByOwnerV2.size(),
              func(j : Nat) : (Principal, [Seed]) {
                if (j == idx) {
                  (caller, updatedSeeds)
                } else {
                  seedsByOwnerV2[j]
                }
              },
            );
            seedsByOwnerV2 := updatedOwners;
          };
          case null {
            seedsByOwnerV2 := Array.append<(Principal, [Seed])>(seedsByOwnerV2, [(caller, [newSeed])]);
          };
        };

        if (icp_e8s > 0) {
          ignore await convertToCycles(amountToConvert);
        };
        audit("Added seed " # normalizedName, caller);
        #ok(());
      } catch (e) {
        if (charged) {
          await refundUser(caller, icp_e8s, "add seed: " # Error.message(e));
        };
        #err("Failed to save seed. Please try again.");
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func delete_seed(name : Text) : async Result.Result<(), Text> {
    await* acquire(caller);
    try {
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (owner, seeds) = seedsByOwnerV2[idx];
          let filtered = Array.filter<Seed>(seeds, func(s : Seed) : Bool { not sameName(s.name, normalizedName) });
          if (filtered.size() == seeds.size()) {
            return #err("Seed not found: " # normalizedName);
          };

          let updatedOwners = Array.tabulate<(Principal, [Seed])>(
            seedsByOwnerV2.size(),
            func(j : Nat) : (Principal, [Seed]) {
              if (j == idx) {
                (owner, filtered)
              } else {
                seedsByOwnerV2[j]
              }
            },
          );
          seedsByOwnerV2 := updatedOwners;
          audit("Deleted seed " # normalizedName, caller);
          #ok(());
        };
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func add_image(
    name : Text,
    image_cipher : Blob,
    image_iv : Blob,
  ) : async Result.Result<(), Text> {
    await* acquire(caller);
    try {
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };

      if (not validEnvelope(image_cipher, image_iv, MAX_IMAGE_BYTES)) return #err("Invalid image encryption envelope");
      let imgArr = Blob.toArray(image_cipher);
      if (imgArr.size() == 0) {
        return #err("Image ciphertext cannot be empty");
      };
      if (imgArr.size() > MAX_IMAGE_BYTES) {
        return #err("Encrypted image is too large. Limit is 1 MB.");
      };
      if (Blob.toArray(image_iv).size() == 0) {
        return #err("Image IV cannot be empty");
      };

      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };

      switch (findOwnerIndex(caller)) {
        case null { return #err("Item not found") };
        case (?idx) { if (not hasSeedName(seedsByOwnerV2[idx].1, normalizedName)) return #err("Item not found") };
      };
      let { icp_e8s } = await estimateCostInternal("encrypt", 1, caller);
      switch (assertCostWithinLimit(icp_e8s)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };

      var charged = false;
      let amountToConvert = if (icp_e8s > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(icp_e8s, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };

      if (icp_e8s > 0) {
        switch (await chargeUser(caller, icp_e8s)) {
          case (#err(msg)) { return #err(msg) };
          case (#ok(_)) { charged := true };
        };
      };

      try {
          switch (findOwnerIndex(caller)) {
          case null { return #err("No seeds found for this user") };
          case (?idx) {
            let (owner, seeds) = seedsByOwnerV2[idx];
            let updated = Array.tabulateVar<Seed>(seeds.size(), func(i : Nat) : Seed { seeds[i] });
            var found = false;

            var i : Nat = 0;
            while (i < updated.size()) {
              if (sameName(updated[i].name, normalizedName)) {
                updated[i] := {
                  name = updated[i].name;
                  seed_cipher = updated[i].seed_cipher;
                  seed_iv = updated[i].seed_iv;
                  image_cipher = ?image_cipher;
                  image_iv = ?image_iv;
                };
                found := true;
                i := updated.size();
              } else {
                i += 1;
              };
            };

            if (not found) {
              return #err("Seed not found: " # normalizedName);
            };

            let immutableUpdated = Array.freeze<Seed>(updated);

            let updatedOwners = Array.tabulate<(Principal, [Seed])>(
              seedsByOwnerV2.size(),
              func(j : Nat) : (Principal, [Seed]) {
                if (j == idx) {
                  (owner, immutableUpdated)
                } else {
                  seedsByOwnerV2[j]
                }
              },
            );
            seedsByOwnerV2 := updatedOwners;
          };
        };

        if (icp_e8s > 0) {
          ignore await convertToCycles(amountToConvert);
        };
        audit("Added image to seed " # normalizedName, caller);
        #ok(());
      } catch (e) {
        if (charged) {
          await refundUser(caller, icp_e8s, "add image: " # Error.message(e));
        };
        #err("Failed to save image. Please try again.");
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func get_seed_cipher(name : Text) : async Result.Result<(Blob, Blob), Text> {
    await* acquire(caller);
    try {
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          var found : ?(Blob, Blob) = null;
          label search for (s in Array.vals(seeds)) {
            if (sameName(s.name, normalizedName)) {
              found := ?(s.seed_cipher, s.seed_iv);
              break search;
            };
          };
          switch (found) {
            case null { #err("Seed not found: " # normalizedName) };
            case (?pair) {
              let { icp_e8s } = await estimateCostInternal("decrypt", 1, caller);
              switch (assertCostWithinLimit(icp_e8s)) {
                case (#err(msg)) { return #err(msg) };
                case (#ok(())) {};
              };
              var charged = false;
              if (icp_e8s > 0) {
                switch (await chargeUser(caller, icp_e8s)) {
                  case (#err(msg)) { return #err(msg) };
                  case (#ok(_)) { charged := true };
                };
              };

              try {
                  if (icp_e8s > 0) {
                  let amountToConvert = if (icp_e8s > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(icp_e8s, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
                  ignore await convertToCycles(amountToConvert);
                };
                audit("Retrieved cipher only for seed " # normalizedName, caller);
                #ok(pair);
              } catch (e) {
                if (charged) {
                  await refundUser(caller, icp_e8s, "decrypt seed: " # Error.message(e));
                };
                #err("Failed to retrieve seed");
              };
            };
          };
        };
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func get_seed_cipher_and_key(
    name : Text,
    transport_public_key : Blob,
  ) : async Result.Result<(Blob, Blob, Blob), Text> {
    await* acquire(caller);
    try {
      await* validateTransport(transport_public_key);
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          var found : ?(Blob, Blob) = null;
          label search for (s in Array.vals(seeds)) {
            if (sameName(s.name, normalizedName)) {
              found := ?(s.seed_cipher, s.seed_iv);
              break search;
            };
          };

          switch (found) {
            case null { #err("Seed not found: " # normalizedName) };
            case (?pair) {
              let decryptCost = await estimateCostInternal("decrypt", 1, caller);
              let deriveCost = await estimateCostInternal("derive", 1, caller);
              let total = decryptCost.icp_e8s + deriveCost.icp_e8s;
              switch (assertCostWithinLimit(total)) {
                case (#err(msg)) { return #err(msg) };
                case (#ok(())) {};
              };
              var charged = false;

              if (total > 0) {
                switch (await chargeUser(caller, total)) {
                  case (#err(msg)) { return #err(msg) };
                  case (#ok(_)) { charged := true };
                };
              };

              try {
                  let input : Blob = Text.encodeUtf8(normalizedName);
                let { encrypted_key } = await (with cycles = 26_153_846_153) IC.vetkd_derive_key({
                  input;
                  context = context(caller);
                  key_id = keyId();
                  transport_public_key;
                });

                if (total > 0) {
                  let amountToConvert = if (total > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(total, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
                  ignore await convertToCycles(amountToConvert);
                };

                let (cipher, iv) = pair;
                audit("Retrieved cipher and vetKD key for seed " # normalizedName, caller);
                #ok((cipher, iv, encrypted_key));
              } catch (e) {
                if (charged) {
                  await refundUser(caller, total, "decrypt and derive: " # Error.message(e));
                };
                #err("Failed to retrieve seed");
              };
            };
          };
        };
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func get_image_cipher(name : Text) : async Result.Result<(Blob, Blob), Text> {
    await* acquire(caller);
    try {
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          var found : ?Seed = null;
          label search for (s in Array.vals(seeds)) {
            if (sameName(s.name, normalizedName)) {
              found := ?s;
              break search;
            };
          };

          switch (found) {
            case null { #err("Seed not found: " # normalizedName) };
            case (?seed) {
              switch (seed.image_cipher, seed.image_iv) {
                case (?cipher, ?ivVal) {
                  let { icp_e8s } = await estimateCostInternal("decrypt", 1, caller);
                  switch (assertCostWithinLimit(icp_e8s)) {
                    case (#err(msg)) { return #err(msg) };
                    case (#ok(())) {};
                  };

                  var charged = false;
                  if (icp_e8s > 0) {
                    switch (await chargeUser(caller, icp_e8s)) {
                      case (#err(msg)) { return #err(msg) };
                      case (#ok(_)) { charged := true };
                    };
                  };

                  if (icp_e8s > 0) {
                    let amountToConvert = if (icp_e8s > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(icp_e8s, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
                    ignore await convertToCycles(amountToConvert);
                  };

                  audit("Retrieved encrypted image for seed " # normalizedName, caller);
                  #ok((cipher, ivVal));
                };
                case _ { #err("No image found for this seed") };
              };
            };
          };
        };
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func get_image_cipher_and_key(
    name : Text,
    transport_public_key : Blob,
  ) : async Result.Result<(Blob, Blob, Blob), Text> {
    await* acquire(caller);
    try {
      await* validateTransport(transport_public_key);
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };
      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };
      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          var found : ?Seed = null;
          label search for (s in Array.vals(seeds)) {
            if (sameName(s.name, normalizedName)) {
              found := ?s;
              break search;
            };
          };

          switch (found) {
            case null { #err("Seed not found: " # normalizedName) };
            case (?seed) {
              switch (seed.image_cipher, seed.image_iv) {
                case (?cipher, ?ivVal) {
                  let decryptCost = await estimateCostInternal("decrypt", 1, caller);
                  let deriveCost = await estimateCostInternal("derive", 1, caller);
                  let total = decryptCost.icp_e8s + deriveCost.icp_e8s;
                  switch (assertCostWithinLimit(total)) { case (#err(msg)) { return #err(msg) }; case (#ok(())) {} };

                  var charged = false;
                  if (total > 0) {
                    switch (await chargeUser(caller, total)) {
                      case (#err(msg)) { return #err(msg) };
                      case (#ok(_)) { charged := true };
                    };
                  };

                  try {
                      let input : Blob = Text.encodeUtf8(normalizedName);
                    let { encrypted_key } = await (with cycles = 26_153_846_153) IC.vetkd_derive_key({
                      input;
                      context = context(caller);
                      key_id = keyId();
                      transport_public_key;
                    });

                    if (total > 0) {
                      let amountToConvert = if (total > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(total, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
                      ignore await convertToCycles(amountToConvert);
                    };

                    audit("Retrieved image cipher and vetKD key for seed " # normalizedName, caller);
                    #ok((cipher, ivVal, encrypted_key));
                  } catch (e) {
                    if (charged) {
                      await refundUser(caller, total, "decrypt and derive image: " # Error.message(e));
                    };
                    #err("Failed to retrieve image");
                  };
                };
                case _ { #err("No image found for this seed") };
              };
            };
          };
        };
      };
    } finally { release(caller) };
  };

  // Retrieve the seed cipher, optional image cipher, and vetKD-derived key together so the
  // frontend can decrypt all attachments in a single paid call.
  public shared ({ caller }) func get_ciphers_and_key(
    name : Text,
    transport_public_key : Blob,
  ) : async Result.Result<(Blob, Blob, ?Blob, ?Blob, Blob), Text> {
    await* acquire(caller);
    try {
      await* validateTransport(transport_public_key);
      ensureSeedsMigrated();
      let normalizedName = switch (validateRequestedName(name)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(n)) { n };
      };

      switch (checkRateLimit(caller)) {
        case (#err(msg)) { return #err(msg) };
        case (#ok(())) {};
      };

      switch (findOwnerIndex(caller)) {
        case null { #err("No seeds found for this user") };
        case (?idx) {
          let (_, seeds) = seedsByOwnerV2[idx];
          var found : ?Seed = null;
          label search for (s in Array.vals(seeds)) {
            if (sameName(s.name, normalizedName)) {
              found := ?s;
              break search;
            };
          };

          switch (found) {
            case null { #err("Seed not found: " # normalizedName) };
            case (?seed) {
              var decryptOps : Nat = 1;
              switch (seed.image_cipher) {
                case (?_) { decryptOps += 1 };
                case null {};
              };

              let decryptCost = await estimateCostInternal("decrypt", decryptOps, caller);
              let deriveCost = await estimateCostInternal("derive", 1, caller);
              let total = decryptCost.icp_e8s + deriveCost.icp_e8s;
              switch (assertCostWithinLimit(total)) {
                case (#err(msg)) { return #err(msg) };
                case (#ok(())) {};
              };

              var charged = false;
              if (total > 0) {
                switch (await chargeUser(caller, total)) {
                  case (#err(msg)) { return #err(msg) };
                  case (#ok(_)) { charged := true };
                };
              };

              try {
                  let input : Blob = Text.encodeUtf8(normalizedName);
                let { encrypted_key } = await (with cycles = DERIVE_CYCLE_COST) IC.vetkd_derive_key({
                  input;
                  context = context(caller);
                  key_id = keyId();
                  transport_public_key;
                });

                if (total > 0) {
                  let amountToConvert = if (total > ICP_TO_CYCLES_BUFFER_E8S) { subtractFloor(total, ICP_TO_CYCLES_BUFFER_E8S) } else { 0 };
                  ignore await convertToCycles(amountToConvert);
                };

                audit("Retrieved ciphers and vetKD key for seed " # normalizedName, caller);
                #ok((seed.seed_cipher, seed.seed_iv, seed.image_cipher, seed.image_iv, encrypted_key));
              } catch (e) {
                if (charged) {
                  await refundUser(caller, total, "decrypt seed and attachments: " # Error.message(e));
                };
                #err("Failed to retrieve data");
              };
            };
          };
        };
      };
    } finally { release(caller) };
  };

  public shared ({ caller }) func upgrade_seed_cipher(
    name : Text, previous_cipher : Blob, cipher : Blob, iv : Blob,
    image_cipher : ?Blob, image_iv : ?Blob,
  ) : async Result.Result<(), Text> {
    await* acquire(caller);
    try {
        switch (checkRateLimit(caller)) { case (#err(msg)) { return #err(msg) }; case (#ok(())) {} };
      if (not validEnvelope(cipher, iv, MAX_SEED_CIPHER_BYTES)) return #err("Invalid encryption envelope");
      switch (image_cipher, image_iv) {
        case (?c, ?v) { if (not validEnvelope(c, v, MAX_IMAGE_BYTES)) return #err("Invalid image envelope") };
        case (null, null) {};
        case _ { return #err("Incomplete image envelope") };
      };
      let idx = switch (findOwnerIndex(caller)) { case null { return #err("Item not found") }; case (?i) { i } };
      let (_, seeds) = seedsByOwnerV2[idx];
      var found = false;
      let updated = Array.map<Seed, Seed>(seeds, func(seed : Seed) : Seed {
        if (sameName(seed.name, name) and seed.seed_cipher == previous_cipher) {
          found := true;
          { name = seed.name; seed_cipher = cipher; seed_iv = iv; image_cipher; image_iv }
        } else { seed }
      });
      if (not found) return #err("Item changed; reveal it again before retrying");
      seedsByOwnerV2 := Array.tabulate<(Principal, [Seed])>(seedsByOwnerV2.size(), func(i : Nat) : (Principal, [Seed]) {
        if (i == idx) { (caller, updated) } else { seedsByOwnerV2[i] }
      });
      audit("Upgraded legacy encryption; rotate the original secret", caller);
      #ok(())
    } finally { release(caller) };
  };

  // Ingress optimization only. Every protected method also checks authentication.
  system func inspect({ caller : Principal }) : Bool { not Principal.isAnonymous(caller) };

  public query func canister_cycles() : async Nat {
    ExperimentalCycles.balance()
  };

  public query func pricing_status() : async {
    last_rate : Nat;
    last_refresh_nanoseconds : Int;
    fallback_used : Bool;
  } {
    {
      last_rate = last_xdr_per_icp_rate;
      last_refresh_nanoseconds = last_xdr_refresh_ns;
      fallback_used = last_pricing_fallback_used;
    }
  };

  // Provide callers with a short rolling audit history of their own actions.
  public query ({ caller }) func get_audit_log() : async [(Int, Text)] {
    if (Principal.isAnonymous(caller)) return [];
    switch (Trie.find(auditLogs, callerKey(caller), Principal.equal)) {
      case (?entries) {
        let start = if (entries.size() > 100) { subtractFloor(entries.size(), 100) } else { 0 };
        Array.tabulate<(Int, Text)>(subtractFloor(entries.size(), start), func(i : Nat) : (Int, Text) { entries[start + i] })
      };
      case null { [] };
    }
  };

  // Allow authenticated users to trigger conversion of accumulated ICP in the default account into cycles
  // without blocking user-facing calls.
  public shared ({ caller }) func convert_collected_icp() : async Result.Result<(), Text> {
    await* requireAuthenticated(caller);
    switch (checkRateLimit(caller)) { case (#err(msg)) { return #err(msg) }; case (#ok(())) {} };
    await convertToCycles(0);
  };

};
