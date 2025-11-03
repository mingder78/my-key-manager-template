// src/key-management/jwk-validator.ts
import type { KeyType, JsonWebKey } from './types';

export interface JWKValidationOptions {
    requireKid?: boolean;
    allowedCurves?: string[];
    allowedLengths?: number[];
}

const DEFAULT_EC_CURVES = ['P-256', 'P-384', 'P-521'];
const DEFAULT_AES_LENGTHS = [128, 192, 256];

// Map curve → recommended alg
const CURVE_TO_ALG: Record<string, string> = {
    'P-256': 'ES256',
    'P-384': 'ES384',
    'P-521': 'ES521',
};

export class JWKValidationError extends Error {
    constructor(message: string) {
        super(`[JWK Validation] ${message}`);
        this.name = 'JWKValidationError';
    }
}

export function validateJWK(
    jwk: JsonWebKey,
    type: KeyType,
    isPrivate: boolean,
    options: JWKValidationOptions = {}
): void {
    if (!jwk || typeof jwk !== 'object') {
        throw new JWKValidationError('JWK must be a valid object');
    }

    if (!jwk.kty) throw new JWKValidationError('Missing "kty" (Key Type)');

    // --- ECDSA ---
    if (type === 'ecdsa') {
        if (jwk.kty !== 'EC') {
            throw new JWKValidationError('ECDSA keys must have kty: "EC"');
        }

        if (!jwk.crv) throw new JWKValidationError('Missing "crv" (curve) for EC key');
        const allowedCurves = options.allowedCurves ?? DEFAULT_EC_CURVES;
        if (!allowedCurves.includes(jwk.crv)) {
            throw new JWKValidationError(`Unsupported curve: ${jwk.crv}. Allowed: ${allowedCurves.join(', ')}`);
        }

        // Infer `alg` if missing
        if (!jwk.alg) {
            jwk.alg = CURVE_TO_ALG[jwk.crv];
            if (!jwk.alg) {
                throw new JWKValidationError(`Cannot infer "alg" for curve: ${jwk.crv}`);
            }
        } else if (jwk.alg !== CURVE_TO_ALG[jwk.crv]) {
            console.warn(`[JWK] alg "${jwk.alg}" does not match curve "${jwk.crv}". Expected: ${CURVE_TO_ALG[jwk.crv]}`);
        }

        if (isPrivate) {
            if (!jwk.d) throw new JWKValidationError('Private EC key missing "d"');
            if (!jwk.x || !jwk.y) throw new JWKValidationError('Private EC key must include public x/y');
        } else {
            if (!jwk.x || !jwk.y) throw new JWKValidationError('Public EC key missing "x" or "y"');
            if (jwk.d) throw new JWKValidationError('Public EC key must not include private "d"');
        }

        // Validate base64url
        const fields = isPrivate ? ['x', 'y', 'd'] : ['x', 'y'];
        fields.forEach(f => {
            const val = jwk[f as keyof JsonWebKey];
            if (typeof val === 'string' && !isValidBase64Url(val)) {
                throw new JWKValidationError(`Field "${f}" is not valid base64url`);
            }
        });
    }

    // --- AES ---
    else if (type === 'aes') {
        if (jwk.kty !== 'oct') {
            throw new JWKValidationError('AES keys must have kty: "oct"');
        }

        if (!jwk.k) throw new JWKValidationError('AES key missing "k"');

        const keyLength = base64UrlToBytes(jwk.k).byteLength * 8;
        const allowedLengths = options.allowedLengths ?? DEFAULT_AES_LENGTHS;
        if (!allowedLengths.includes(keyLength)) {
            throw new JWKValidationError(`Invalid AES key length: ${keyLength} bits. Allowed: ${allowedLengths.join(', ')}`);
        }

        if (!isPrivate && jwk.k) {
            throw new JWKValidationError('Public AES key should not contain "k"');
        }
    }

    if (options.requireKid && !jwk.kid) {
        throw new JWKValidationError('Missing "kid"');
    }
}

// --- Helpers ---
function isValidBase64Url(str: string): boolean {
    // Must contain only base64url chars
    if (!/^[A-Za-z0-9_-]+$/.test(str)) return false;

    // Length must be valid for decoding (0 mod 4 after padding)
    const paddingNeeded = (4 - (str.length % 4)) % 4;
    const padded = str + '='.repeat(paddingNeeded);

    try {
        atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
        return true;
    } catch {
        return false;
    }
}

function base64UrlToBytes(b64: string): Uint8Array {
    try {
        const binary = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    } catch {
        throw new JWKValidationError('Invalid base64url encoding');
    }
}