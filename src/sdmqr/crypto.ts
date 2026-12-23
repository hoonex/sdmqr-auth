/**
 * Ed25519 Digital Signature Layer for SDMQR Qshing Authentication.
 *
 * Uses RFC 8032 Ed25519 (@noble/ed25519):
 *  - Compact 64-byte (512-bit) deterministic signatures — 4x smaller than RSA-2048!
 *  - Compact 32-byte public keys with 1-byte KeyID fingerprint for instant signer identification.
 *  - Includes deterministic demo keypairs (Official Issuer + Attacker) so PC & Phone share the same
 *    official public key immediately out of the box, plus 1-click fresh random key generation!
 */

import * as ed from '@noble/ed25519';
import type { KeyPairInfo } from './types';

const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length % 2 !== 0) {
    throw new Error('유효하지 않은 16진수(Hex) 문자열입니다.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error('16진수(Hex) 파싱 실패');
    out[i] = v;
  }
  return out;
}

/** Deterministic 32-byte demo seeds so PC & smartphone share the exact same default Official Public Key */
const DEFAULT_OFFICIAL_PRIV_HEX =
  '5d4d51520102030405060708090a0b0c0d0e0f101112131415161718191a1b1c';
const DEFAULT_ATTACKER_PRIV_HEX =
  'deadbeefcafebabe99887766554433221100ffeeddccbbaa9988776655443322';

export async function deriveKeyPairFromPrivateHex(
  privateKeyHex: string,
  label: string
): Promise<KeyPairInfo> {
  const priv = hexToBytes(privateKeyHex);
  if (priv.length !== 32) {
    throw new Error('Ed25519 개인키는 정확히 32바이트(64 Hex 문자)여야 합니다.');
  }
  const pub = await ed.getPublicKeyAsync(priv);
  return {
    label,
    keyId: pub[0],
    privateKeyHex: bytesToHex(priv),
    publicKeyHex: bytesToHex(pub),
  };
}

export async function generateRandomKeyPair(label = '사용자 발급 키'): Promise<KeyPairInfo> {
  const priv = ed.utils.randomPrivateKey();
  return deriveKeyPairFromPrivateHex(bytesToHex(priv), label);
}

export async function getDefaultOfficialKeyPair(): Promise<KeyPairInfo> {
  return deriveKeyPairFromPrivateHex(DEFAULT_OFFICIAL_PRIV_HEX, '공식 기관 키 (Official)');
}

export async function getDefaultAttackerKeyPair(): Promise<KeyPairInfo> {
  return deriveKeyPairFromPrivateHex(DEFAULT_ATTACKER_PRIV_HEX, '공격자 키 (Untrusted)');
}

/** Normalizes URL payload deterministically before signing/verifying */
export function canonicalizeUrlPayload(url: string): Uint8Array {
  return encoder.encode(`SDMQR-V1|${url.trim()}`);
}

/** Signs a URL with an Ed25519 private key -> returns 64-byte (512-bit) signature */
export async function signUrlEd25519(
  url: string,
  privateKeyHex: string
): Promise<{ signature: Uint8Array; publicKey: Uint8Array; keyId: number }> {
  const priv = hexToBytes(privateKeyHex);
  const pub = await ed.getPublicKeyAsync(priv);
  const msg = canonicalizeUrlPayload(url);
  const signature = await ed.signAsync(msg, priv);
  return { signature, publicKey: pub, keyId: pub[0] };
}

/** Verifies a 64-byte Ed25519 signature against a URL and trusted 32-byte public key */
export async function verifyUrlEd25519(
  url: string,
  signature: Uint8Array,
  publicKeyHex: string
): Promise<boolean> {
  try {
    if (signature.length !== 64) return false;
    const pub = hexToBytes(publicKeyHex);
    if (pub.length !== 32) return false;
    const msg = canonicalizeUrlPayload(url);
    return await ed.verifyAsync(signature, msg, pub);
  } catch {
    return false;
  }
}
