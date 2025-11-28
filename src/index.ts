/**
 * typage-ssh - Extends typage to support SSH RSA and Ed25519 keys
 * 
 * This package provides two main functions:
 * - encrypt(plainText, publicKeys): Encrypts to multiple recipients (age, SSH RSA, SSH Ed25519)
 * - decrypt(encryptedText, privateKey): Decrypts with any supported private key
 */

import * as age from 'age-encryption';
import { SSHEd25519Identity, SSHEd25519Recipient } from './ssh-ed25519.js';
import { SSHRSAIdentity, SSHRSARecipient } from './ssh-rsa.js';
import { detectKeyType, KeyType } from './key-detector.js';

/**
 * Supported key types
 */
export { KeyType } from './key-detector.js';

/**
 * Custom error for typage-ssh operations
 */
export class TypageSSHError extends Error {
  constructor(message: string, public cause?: Error) {
    super(message);
    this.name = 'TypageSSHError';
  }
}

/**
 * Encrypt plaintext to multiple recipients
 * 
 * @param plainText - The text to encrypt
 * @param publicKeys - Array of public key strings (age, SSH RSA, or SSH Ed25519)
 * @returns Base64-encoded encrypted data
 */
export async function encrypt(plainText: string, publicKeys: string[]): Promise<string> {
  try {
    const encrypter = new age.Encrypter();
    
    // Add recipients based on key type
    for (const keyString of publicKeys) {
      const keyType = detectKeyType(keyString);
      
      switch (keyType) {
        case KeyType.AGE_X25519:
          // Native age recipient - add directly
          encrypter.addRecipient(keyString);
          break;
          
        case KeyType.SSH_ED25519:
          // Convert SSH Ed25519 to X25519 recipient
          const ed25519Recipient = await SSHEd25519Recipient.fromSSHPublicKey(keyString);
          encrypter.addRecipient(ed25519Recipient);
          break;
          
        case KeyType.SSH_RSA:
          // Use RSA key wrapping approach
          const rsaRecipient = await SSHRSARecipient.fromSSHPublicKey(keyString);
          encrypter.addRecipient(rsaRecipient);
          break;
          
        default:
          throw new TypageSSHError(`Unsupported public key type: ${keyString.substring(0, 50)}...`);
      }
    }
    
    // Encrypt and return base64
    const encryptedData = await encrypter.encrypt(plainText);
    return btoa(String.fromCharCode(...encryptedData));
    
  } catch (error) {
    throw new TypageSSHError(
      `Encryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
      error instanceof Error ? error : undefined
    );
  }
}

/**
 * Decrypt encrypted text with a private key
 * 
 * @param encryptedText - Base64-encoded encrypted data  
 * @param privateKey - Private key string (age, SSH RSA, or SSH Ed25519)
 * @returns Decrypted plaintext
 */
export async function decrypt(encryptedText: string, privateKey: string): Promise<string> {
  try {
    // Convert from base64
    const encryptedData = new Uint8Array(
      atob(encryptedText).split('').map(c => c.charCodeAt(0))
    );
    
    const decrypter = new age.Decrypter();
    const keyType = detectKeyType(privateKey);
    
    // Add identity based on key type
    switch (keyType) {
      case KeyType.AGE_X25519:
        // Native age identity - add directly
        decrypter.addIdentity(privateKey);
        break;
        
      case KeyType.SSH_ED25519:
        // Convert SSH Ed25519 to X25519 identity
        const ed25519Identity = await SSHEd25519Identity.fromSSHKey(privateKey);
        decrypter.addIdentity(ed25519Identity);
        break;
        
      case KeyType.SSH_RSA:
        // Use RSA key wrapping approach
        const rsaIdentity = await SSHRSAIdentity.fromSSHKey(privateKey);
        decrypter.addIdentity(rsaIdentity);
        break;
        
      default:
        throw new TypageSSHError(`Unsupported private key type: ${privateKey.substring(0, 50)}...`);
    }
    
    // Decrypt and return plaintext
    return await decrypter.decrypt(encryptedData, 'text') as string;
    
  } catch (error) {
    throw new TypageSSHError(
      `Decryption failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
      error instanceof Error ? error : undefined
    );
  }
}

// Re-export key detection utility
export { detectKeyType };

// Re-export custom identity/recipient classes for advanced usage
export {
  SSHEd25519Identity,
  SSHEd25519Recipient,
  SSHRSAIdentity, 
  SSHRSARecipient
};
