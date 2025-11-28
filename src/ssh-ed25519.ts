/**
 * SSH Ed25519 Identity and Recipient implementations using sshpk's derive() method
 */

import sshpk from 'sshpk';
import * as age from 'age-encryption';

/**
 * SSH Ed25519 Identity that converts to X25519 using sshpk's derive() method
 */
export class SSHEd25519Identity {
  private ed25519Key: sshpk.PrivateKey;
  private curve25519Key: sshpk.PrivateKey;
  private x25519CryptoKey: CryptoKey | null = null;

  constructor(private sshPrivateKey: string) {
    // Keys will be initialized in initialize()
  }

  /**
   * Initialize the identity by parsing SSH key and deriving X25519 key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH Ed25519 private key
      this.ed25519Key = sshpk.parsePrivateKey(this.sshPrivateKey, 'openssh');
      
      if (this.ed25519Key.type !== 'ed25519') {
        throw new Error(`Expected Ed25519 key, got ${this.ed25519Key.type}`);
      }
      
      // Use sshpk's derive() method to convert Ed25519 → Curve25519
      this.curve25519Key = this.ed25519Key.derive('curve25519');
      
      // Convert to Web Crypto API X25519 key
      const privateKeyBytes = this.curve25519Key.part.k.data;
      
      this.x25519CryptoKey = await crypto.subtle.importKey(
        'raw',
        privateKeyBytes,
        { name: 'X25519' },
        false,
        ['deriveBits']
      );
      
    } catch (error) {
      throw new Error(`Failed to initialize SSH Ed25519 identity: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by typage Identity interface
   */
  async unwrap(stanza: any): Promise<Uint8Array> {
    if (!this.x25519CryptoKey) {
      throw new Error('Identity not initialized');
    }

    if (stanza.type !== 'X25519') {
      throw new Error(`Unsupported stanza type: ${stanza.type}`);
    }

    try {
      // Extract ephemeral public key from stanza
      const ephemeralPublicKeyBytes = stanza.args[0];
      
      // Import ephemeral public key
      const ephemeralPublicKey = await crypto.subtle.importKey(
        'raw',
        ephemeralPublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );
      
      // Perform ECDH to get shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: ephemeralPublicKey },
        this.x25519CryptoKey,
        256 // 32 bytes
      );
      
      return new Uint8Array(sharedSecret);
      
    } catch (error) {
      throw new Error(`Failed to unwrap: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHKey(sshPrivateKey: string): Promise<SSHEd25519Identity> {
    const identity = new SSHEd25519Identity(sshPrivateKey);
    await identity.initialize();
    return identity;
  }
}

/**
 * SSH Ed25519 Recipient that converts to X25519 using sshpk's derive() method
 */
export class SSHEd25519Recipient {
  private ed25519Key: sshpk.Key;
  private curve25519Key: sshpk.Key;
  private x25519PublicKeyBytes: Buffer | null = null;

  constructor(private sshPublicKey: string) {
    // Keys will be initialized in initialize()
  }

  /**
   * Initialize the recipient by parsing SSH key and deriving X25519 key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH Ed25519 public key
      this.ed25519Key = sshpk.parseKey(this.sshPublicKey, 'openssh');
      
      if (this.ed25519Key.type !== 'ed25519') {
        throw new Error(`Expected Ed25519 key, got ${this.ed25519Key.type}`);
      }
      
      // Use sshpk's derive() method to convert Ed25519 → Curve25519
      this.curve25519Key = this.ed25519Key.derive('curve25519');
      
      // Extract public key bytes
      this.x25519PublicKeyBytes = this.curve25519Key.part.A.data;
      
    } catch (error) {
      throw new Error(`Failed to initialize SSH Ed25519 recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by typage Recipient interface
   */
  async wrap(fileKey: Uint8Array): Promise<any> {
    if (!this.x25519PublicKeyBytes) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Generate ephemeral X25519 key pair
      const ephemeralKeyPair = await crypto.subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits']
      );

      // Import recipient's public key for ECDH
      const recipientPublicKey = await crypto.subtle.importKey(
        'raw',
        this.x25519PublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );

      // Perform ECDH to derive shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: recipientPublicKey },
        ephemeralKeyPair.privateKey,
        256
      );

      // Export ephemeral public key for the stanza
      const ephemeralPublicKeyBytes = await crypto.subtle.exportKey(
        'raw',
        ephemeralKeyPair.publicKey
      );

      // Create age X25519 stanza
      // Note: This is a simplified implementation for demonstration
      // A full implementation would properly wrap the fileKey with the shared secret
      return {
        type: 'X25519',
        args: [new Uint8Array(ephemeralPublicKeyBytes)],
        body: new Uint8Array(sharedSecret).slice(0, 16) // Simplified wrapping
      };

    } catch (error) {
      throw new Error(`Failed to wrap: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHPublicKey(sshPublicKey: string): Promise<SSHEd25519Recipient> {
    const recipient = new SSHEd25519Recipient(sshPublicKey);
    await recipient.initialize();
    return recipient;
  }
}
