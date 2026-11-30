import { Command } from "commander";
import {
  loadConstitution,
  verifyConstitutionSignature,
  inspectConstitutionPolicyHash,
  listV1UnboundControls,
  computeFileContentHash,
  loadPublicKey,
} from "@sanna-ai/core";

export async function runVerifyConstitution(
  file: string,
  options: { publicKey: string },
): Promise<void> {
  let constitution;
  try {
    constitution = loadConstitution(file);
  } catch (e) {
    console.error(`Error: ${e}`);
    process.exitCode = 1;
    return;
  }

  if (!constitution.policy_hash) {
    console.error("FAILED: Constitution is not signed (no policy_hash).");
    process.exitCode = 1;
    return;
  }

  // Verify content hash
  const contentHash = computeFileContentHash(file);
  console.log(`Content hash: ${contentHash.slice(0, 16)}...`);

  // Verify Ed25519 signature
  let publicKey;
  try {
    publicKey = loadPublicKey(options.publicKey);
  } catch (e) {
    console.error(`Error: Failed to load --public-key: ${(e as Error).message}`);
    process.exitCode = 1;
    return;
  }
  const sig = constitution.provenance.signature;
  if (!sig || !sig.value) {
    console.error("FAILED: Constitution has no Ed25519 signature.");
    process.exitCode = 1;
    return;
  }

  const valid = verifyConstitutionSignature(constitution, publicKey);
  const v1Unbound = sig.scheme === "constitution_sig_v1" ? listV1UnboundControls(constitution) : [];
  if (!valid && v1Unbound.length > 0) {
    console.error(
      `Signature: FAILED — constitution_sig_v1 does not cover authored ${v1Unbound.join(", ")}; ` +
        `these rules are unsigned. Re-sign with signing version 2.`,
    );
    process.exitCode = 1;
    return;
  }
  const hashInfo = inspectConstitutionPolicyHash(constitution, publicKey);
  if (!valid && hashInfo.signature_verified) {
    console.error(
      `Hash:      FAILED — policy_hash ${constitution.policy_hash.slice(0, 16)}... does not match the ` +
        `constitution content (expected ${hashInfo.core_policy_hash.slice(0, 16)}...).`,
    );
    process.exitCode = 1;
    return;
  }
  if (!valid) {
    console.error("Signature: FAILED — signature does not match public key.");
    process.exitCode = 1;
    return;
  }

  if (hashInfo.status === "legacy_ts_signable") {
    console.log(
      `Hash:      LEGACY (${constitution.policy_hash.slice(0, 16)}...) — historical TypeScript ` +
        `signable-form hash; not the cross-SDK protocol policy hash ` +
        `(${hashInfo.core_policy_hash.slice(0, 16)}...). Re-sign to migrate.`,
    );
  } else {
    console.log(`Hash:      VALID (${constitution.policy_hash.slice(0, 16)}...)`);
  }
  console.log(`Signature: VALID (key_id=${sig.key_id}, scheme=${sig.scheme})`);
  console.log(`Agent:     ${constitution.identity.agent_name}`);
  console.log(`Status:    VERIFIED`);
}

export const verifyConstitutionCommand = new Command("verify-constitution")
  .description("Verify a constitution's integrity and signature")
  .argument("<file>", "Path to constitution YAML file")
  .requiredOption("--public-key <path>", "Path to Ed25519 public key")
  .action(async (file, opts) => {
    await runVerifyConstitution(file, opts);
  });
