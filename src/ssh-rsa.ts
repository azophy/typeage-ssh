/**
 * SSH RSA Identity and Recipient implementations using key wrapping strategy
 */

import sshpk from 'sshpk';
import * as age from 'age-encryption';

/**
 * SSH RSA Identity using key wrapping approach
 */
export class SSHRSAIdentity {
  private rsaKey: sshpk.PrivateKey;
  private rsaCryptoKey: CryptoKey | null = null;

  constructor(private sshPrivateKey: string) {
    // Keys will be initialized in initialize()
  }

  /**
   * Initialize the identity by parsing SSH RSA key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH RSA private key
      this.rsaKey = sshpk.parsePrivateKey(this.sshPrivateKey, 'openssh');
      
      if (this.rsaKey.type !== 'rsa') {
        throw new Error(`Expected RSA key, got ${this.rsaKey.type}`);
      }
      
      // Convert to Web Crypto API format
      const jwk = this.rsaKey.toBuffer('jwk');
      const jwkObject = JSON.parse(jwk.toString());
      
      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['decrypt']
      );
      
    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA identity: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by typage Identity interface
   */
  async unwrap(stanza: any): Promise<Uint8Array> {
    if (!this.rsaCryptoKey) {
      throw new Error('Identity not initialized');
    }

    // Check if this is our custom RSA stanza
    if (stanza.type !== 'ssh-rsa') {
      throw new Error(`Unsupported stanza type for RSA identity: ${stanza.type}`);
    }

    try {
      // Decrypt the wrapped X25519 private key using RSA
      const wrappedX25519Key = stanza.body;
      const x25519KeyBytes = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        wrappedX25519Key
      );

      // Import the unwrapped X25519 private key
      const x25519PrivateKey = await crypto.subtle.importKey(
        'raw',
        x25519KeyBytes,
        { name: 'X25519' },
        false,
        ['deriveBits']
      );

      // Perform X25519 key agreement with the ephemeral public key
      const ephemeralPublicKeyBytes = stanza.args[0];
      const ephemeralPublicKey = await crypto.subtle.importKey(
        'raw',
        ephemeralPublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );

      // Derive shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: ephemeralPublicKey },
        x25519PrivateKey,
        256
      );

      return new Uint8Array(sharedSecret);

    } catch (error) {
      throw new Error(`Failed to unwrap with RSA key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHKey(sshPrivateKey: string): Promise<SSHRSAIdentity> {
    const identity = new SSHRSAIdentity(sshPrivateKey);
    await identity.initialize();
    return identity;
  }
}

/**
 * SSH RSA Recipient using key wrapping approach
 */
export class SSHRSARecipient {
  private rsaKey: sshpk.Key;
  private rsaCryptoKey: CryptoKey | null = null;

  constructor(private sshPublicKey: string) {
    // Key will be initialized in initialize()
  }

  /**
   * Initialize the recipient by parsing SSH RSA key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH RSA public key
      this.rsaKey = sshpk.parseKey(this.sshPublicKey, 'openssh');
      
      if (this.rsaKey.type !== 'rsa') {
        throw new Error(`Expected RSA key, got ${this.rsaKey.type}`);
      }
      
      // Convert to Web Crypto API format
      const jwk = this.rsaKey.toBuffer('jwk');
      const jwkObject = JSON.parse(jwk.toString());
      
      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt']
      );
      
    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by typage Recipient interface
   */
  async wrap(fileKey: Uint8Array): Promise<any> {
    if (!this.rsaCryptoKey) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Generate a fresh X25519 key pair for this encryption
      const x25519KeyPair = await crypto.subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits']
      );

      // Export X25519 private key to encrypt it with RSA
      const x25519PrivateKeyBytes = await crypto.subtle.exportKey(
        'raw',
        x25519KeyPair.privateKey
      );

      // Encrypt X25519 private key with RSA public key
      const wrappedX25519Key = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        x25519PrivateKeyBytes
      );

      // Export X25519 public key for the stanza
      const x25519PublicKeyBytes = await crypto.subtle.exportKey(
        'raw',
        x25519KeyPair.publicKey
      );

      // Create custom age stanza for RSA-wrapped X25519
      return {
        type: 'ssh-rsa',
        args: [new Uint8Array(x25519PublicKeyBytes)], // X25519 ephemeral public key
        body: new Uint8Array(wrappedX25519Key)        // RSA-encrypted X25519 private key
      };

    } catch (error) {
      throw new Error(`Failed to wrap with RSA key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method from SSH public key string
   */
  static async fromSSHPublicKey(sshPublicKey: string): Promise<SSHRSARecipient> {
    const recipient = new SSHRSARecipient(sshPublicKey);
    await recipient.initialize();
    return recipient;
  }
}
