/**
 * Key type detection utilities
 */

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
  
  // SSH private keys (OpenSSH format)
  if (trimmedKey.includes('BEGIN OPENSSH PRIVATE KEY')) {
    // Need to parse the key to determine the algorithm
    try {
      // Look for algorithm indicators in the key
      if (trimmedKey.includes('ssh-rsa') || trimmedKey.includes('rsa-sha2')) {
        return KeyType.SSH_RSA;
      }
      if (trimmedKey.includes('ssh-ed25519')) {
        return KeyType.SSH_ED25519;
      }
      
      // If we can't determine from content, we'll need to parse it
      // This is a fallback - in practice sshpk will parse it
      return KeyType.UNKNOWN;
    } catch {
      return KeyType.UNKNOWN;
    }
  }
  
  // PEM format keys
  if (trimmedKey.includes('BEGIN RSA PRIVATE KEY') || 
      trimmedKey.includes('BEGIN PRIVATE KEY')) {
    return KeyType.SSH_RSA;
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
