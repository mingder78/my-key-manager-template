// example.ts
import { KeyManager } from './key-management/KeyManager';
import { InMemoryStorage } from './key-management/storage/InMemoryStorage';

/**
 * @example
 * Basic usage:
 * ```ts
 * const ecdsaKeyId = await km.generateKeyPair('ecdsa');
 * ```
 *
 * @example
 * Signature:
 * ```ts
 * const message = 'Hello, secure world!';
 * const signature = await km.sign(ecdsaKeyId, message);
 * ```
 */

export async function demo() {
  console.log('Starting KeyManager Demo...\n');

  // Use in-memory storage (you can swap with LocalStorageAdapter later)
  const storage = new InMemoryStorage();
  const km = new KeyManager(storage);

  // -----------------------------------------------------------------
  // 1. Generate ECDSA key pair
  // -----------------------------------------------------------------
  console.log('1. Generating ECDSA key pair...');
  const ecdsaKeyId = await km.generateKeyPair('ecdsa');
  console.log(`   → ECDSA Key ID: ${ecdsaKeyId}`);

  // -----------------------------------------------------------------
  // 2. Sign a message
  // -----------------------------------------------------------------
  const message = 'Hello, secure world!';
  console.log(`\n2. Signing message: "${message}"`);
  const signature = await km.sign(ecdsaKeyId, message);
  console.log(`   → Signature (hex): ${signature}`);

  // -----------------------------------------------------------------
  // 3. Verify the signature
  // -----------------------------------------------------------------
  const isValid = await km.verify(ecdsaKeyId, message, signature);
  console.log(`   → Verification: ${isValid ? 'PASS' : 'FAIL'}`);

  // -----------------------------------------------------------------
  // 4. Generate AES key
  // -----------------------------------------------------------------
  console.log('\n3. Generating AES-256 key...');
  const aesKeyId = await km.generateKeyPair('aes');
  console.log(`   → AES Key ID: ${aesKeyId}`);

  // -----------------------------------------------------------------
  // 5. Encrypt & decrypt
  // -----------------------------------------------------------------
  const secret = 'My secret data';
  console.log(`\n4. Encrypting: "${secret}"`);
  const encrypted = await km.encrypt(aesKeyId, secret);
  console.log(`   → Encrypted (hex): ${encrypted.substring(0, 64)}...`);

  const decrypted = await km.decrypt(aesKeyId, encrypted);
  console.log(`   → Decrypted: "${decrypted}"`);
  console.log(`   → Match: ${decrypted === secret ? 'YES' : 'NO'}`);

  // -----------------------------------------------------------------
  // 6. List all keys (public only)
  // -----------------------------------------------------------------
  console.log('\n5. Listing all stored keys (public info):');
  const keys = await km.listKeys();
  for (const key of keys) {
    console.log(`   - ID: ${key.id}, Type: ${key.type}, Created: ${new Date(key.createdAt).toISOString()}`);
  }

  // -----------------------------------------------------------------
  // 7. Export public key (JWK)
  // -----------------------------------------------------------------
  console.log('\n6. Exporting ECDSA public key (JWK):');
  const publicJwk = await km.exportPublicKey(ecdsaKeyId);
  console.log('   → Public JWK:', JSON.stringify(publicJwk, null, 2));

  // -----------------------------------------------------------------
  // 8. (Optional) Delete a key
  // -----------------------------------------------------------------
  console.log(`\n7. Deleting AES key: ${aesKeyId}`);
  await km.deleteKey(aesKeyId);
  console.log('   → AES key removed.');

  console.log('\nDemo complete!');
}

// Run demo
demo().catch(err => {
  console.error('Demo failed:', err);
  process.exit(1);
});
