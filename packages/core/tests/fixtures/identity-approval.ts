/**
 * Genuine synthetic Python-SDK fixture (copied verbatim from the QA public
 * fixture set): a v2 author-signed constitution carrying a provider-signed
 * identity claim and an embedded exact-revision approval record whose
 * `content_hash` covers the signed document — distinct from the narrow
 * policy_hash. All signatures are real Ed25519 signatures by the keys below
 * (approver.pub is kept with the set; the approval signing material is not
 * asserted here).
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const DIR = resolve(__dirname, "python-identity-approval");

export const PYTHON_APPROVED_PATH = resolve(DIR, "python-approved-identity.yaml");
export const PYTHON_APPROVED_YAML = readFileSync(PYTHON_APPROVED_PATH, "utf-8");
export const AUTHOR_PUB_PATH = resolve(DIR, "author.pub");
export const PROVIDER_PUB_PATH = resolve(DIR, "identity-provider.pub");
export const APPROVER_PUB_PATH = resolve(DIR, "approver.pub");
