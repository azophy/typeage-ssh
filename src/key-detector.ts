/**
 * Key type detection utilities
 */

import sshpk from 'sshpk';

export enum KeyType {
  AGE_X25519 = 'age-x25519',
  SSH_RSA = 'ssh-rsa',
  SSH_ED25519 = 'ssh-ed25519',
  UNKNOWN = 'unknown'
}

/**
 * Detect the type of a key string
 * 
 * @param keyString - The key string to analyze
 * @returns The detected key type
 */
export function detectKeyType(keyString: string): KeyType {
  const trimmedKey = keyString.trim();
  
  // Age keys
  if (trimmedKey.startsWith('age1')) {
    return KeyType.AGE_X25519;
  }
  
  if (trimmedKey.startsWith('AGE-SECRET-KEY-1')) {
    return KeyType.AGE_X25519;
  }
  
  // SSH public keys
  if (trimmedKey.startsWith('ssh-rsa ')) {
    return KeyType.SSH_RSA;
  }
  
  if (trimmedKey.startsWith('ssh-ed25519 ')) {
    return KeyType.SSH_ED25519;
  }
  
  // SSH private keys (OpenSSH format) or PEM format
  if (trimmedKey.includes('BEGIN OPENSSH PRIVATE KEY') ||
      trimmedKey.includes('BEGIN RSA PRIVATE KEY') ||
      trimmedKey.includes('BEGIN PRIVATE KEY')) {
    // Use sshpk to parse and determine the actual key type
    try {
      const parsed = sshpk.parsePrivateKey(trimmedKey, 'auto');

      switch (parsed.type) {
        case 'rsa':
          return KeyType.SSH_RSA;
        case 'ed25519':
          return KeyType.SSH_ED25519;
        default:
          return KeyType.UNKNOWN;
      }
    } catch {
      // If parsing fails, try to detect from PEM headers
      if (trimmedKey.includes('BEGIN RSA PRIVATE KEY')) {
        return KeyType.SSH_RSA;
      }
      return KeyType.UNKNOWN;
    }
  }
  
  return KeyType.UNKNOWN;
}

/**
 * Validate if a key string appears to be valid
 * 
 * @param keyString - The key string to validate
 * @returns True if the key appears valid
 */
export function isValidKey(keyString: string): boolean {
  const keyType = detectKeyType(keyString);
  return keyType !== KeyType.UNKNOWN;
}

/**
 * Get a human-readable description of the key type
 * 
 * @param keyType - The key type enum value
 * @returns Human-readable description
 */
export function getKeyTypeDescription(keyType: KeyType): string {
  switch (keyType) {
    case KeyType.AGE_X25519:
      return 'Age X25519 key';
    case KeyType.SSH_RSA:
      return 'SSH RSA key';
    case KeyType.SSH_ED25519:
      return 'SSH Ed25519 key';
    case KeyType.UNKNOWN:
      return 'Unknown key type';
    default:
      return 'Unrecognized key type';
  }
}
