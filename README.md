# typage-ssh

Extends [typage](https://github.com/FiloSottile/typage) to support SSH RSA and Ed25519 keys alongside native age keys.

## Features

✅ **Multi-key encryption** - Encrypt to SSH RSA, SSH Ed25519, and Age X25519 keys simultaneously  
✅ **Universal decryption** - Decrypt with any supported private key  
✅ **SSH Ed25519 → X25519** - Uses sshpk's `derive()` method for perfect conversion  
✅ **SSH RSA support** - Key wrapping strategy for RSA compatibility  
✅ **Base64 output** - Clean string-based API  
✅ **TypeScript** - Full type safety and IntelliSense support  
✅ **Zero dependencies** - Only requires age-encryption and sshpk  

## Installation

```bash
npm install typage-ssh
```

## Quick Start

```javascript
import { encrypt, decrypt } from 'typage-ssh';

// Mix different key types
const publicKeys = [
  'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p', // Age key
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsjMxxbMNsYAIkU+a3yENkZ50fpbXDRIa5jVS36giXF user@example.com', // Ed25519
  'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC... user@example.com' // RSA
];

// Encrypt to all recipients
const encrypted = await encrypt('Hello, world!', publicKeys);

// Decrypt with any private key
const decrypted = await decrypt(encrypted, privateKey);
console.log(decrypted); // "Hello, world!"
```

## API

### encrypt(plainText, publicKeys)

Encrypts plaintext to multiple recipients.

- **plainText**: `string` - The text to encrypt
- **publicKeys**: `string[]` - Array of public key strings (age, SSH RSA, or SSH Ed25519)
- **Returns**: `Promise<string>` - Base64-encoded encrypted data

### decrypt(encryptedText, privateKey)

Decrypts encrypted text with a private key.

- **encryptedText**: `string` - Base64-encoded encrypted data
- **privateKey**: `string` - Private key string (age, SSH RSA, or SSH Ed25519)
- **Returns**: `Promise<string>` - Decrypted plaintext

## Supported Key Formats

### Age Keys
```javascript
// Age recipient (public key)
'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'

// Age identity (private key)  
'AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJ...'
```

### SSH Ed25519 Keys
```javascript
// SSH Ed25519 public key
'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsjMxxbMNsYAIkU+a3yENkZ50fpbXDRIa5jVS36giXF user@example.com'

// SSH Ed25519 private key (OpenSSH format)
`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
...
-----END OPENSSH PRIVATE KEY-----`
```

### SSH RSA Keys  
```javascript
// SSH RSA public key
'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDjXXPEjlM5YLMLkZaMfn9B... user@example.com'

// SSH RSA private key (OpenSSH format)
`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAFwAAAAdzc2gtcn
...
-----END OPENSSH PRIVATE KEY-----`
```

## Implementation Details

### SSH Ed25519 → X25519 Conversion
Uses [sshpk](https://www.npmjs.com/package/sshpk)'s built-in `derive()` method:

```javascript
// Ed25519 signing key → Curve25519 ECDH key  
const curve25519Key = ed25519Key.derive('curve25519');
```

This provides mathematically correct conversion using the same private key material.

### SSH RSA Key Wrapping
Since RSA cannot be directly converted to X25519, we use key wrapping:

1. Generate fresh X25519 key pair for each encryption
2. Use X25519 key for age encryption  
3. Encrypt X25519 private key with RSA public key
4. Store wrapped X25519 key in custom age stanza

## Examples

### Basic Usage
```javascript
import { encrypt, decrypt } from 'typage-ssh';

const message = 'Secret message';
const publicKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsjMxxbMNsYAIkU+a3yENkZ50fpbXDRIa5jVS36giXF user@example.com';

const encrypted = await encrypt(message, [publicKey]);
const decrypted = await decrypt(encrypted, privateKey);
```

### Multi-Recipient Encryption
```javascript
import { encrypt, decrypt } from 'typage-ssh';

const recipients = [
  'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p',
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsjMxxbMNsYAIkU+a3yENkZ50fpbXDRIa5jVS36giXF alice@example.com',
  'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDjXXPEjlM5YLMLkZaMfn9B... bob@example.com'
];

// Encrypt once to all recipients
const encrypted = await encrypt('Top secret data', recipients);

// Any recipient can decrypt
const decrypted1 = await decrypt(encrypted, agePrivateKey);
const decrypted2 = await decrypt(encrypted, ed25519PrivateKey);  
const decrypted3 = await decrypt(encrypted, rsaPrivateKey);
```

### Key Detection
```javascript
import { detectKeyType, KeyType } from 'typage-ssh';

const keyType = detectKeyType('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...');
console.log(keyType); // KeyType.SSH_ED25519

switch (keyType) {
  case KeyType.AGE_X25519:
    console.log('Age X25519 key');
    break;
  case KeyType.SSH_ED25519:
    console.log('SSH Ed25519 key');
    break;
  case KeyType.SSH_RSA:
    console.log('SSH RSA key');
    break;
  default:
    console.log('Unknown key type');
}
```

### Error Handling
```javascript
import { encrypt, decrypt, TypageSSHError } from 'typage-ssh';

try {
  const encrypted = await encrypt('message', ['invalid-key']);
} catch (error) {
  if (error instanceof TypageSSHError) {
    console.error('typage-ssh error:', error.message);
    console.error('Caused by:', error.cause);
  } else {
    console.error('Unknown error:', error);
  }
}
```

## Development

### Setup
```bash
git clone https://github.com/yourusername/typage-ssh.git
cd typage-ssh
npm install
```

### Build
```bash
npm run build          # Build for production
npm run build:watch    # Build and watch for changes
```

### Test  
```bash
npm test              # Run tests with watch mode
npm run test:run      # Run tests once
npm run test:ui       # Run tests with browser UI
npm run test:coverage # Run tests with coverage
```

### Lint
```bash
npm run lint          # Check for linting errors
npm run lint:fix      # Fix linting errors automatically
```

## Requirements

- **Node.js**: >=18.0.0
- **age-encryption**: >=0.5.0  
- **sshpk**: ^1.18.0

## Browser Support

This package is designed for Node.js environments. Browser support would require additional polyfills for crypto operations.

## Security

- ✅ **Strong key sizes** - RSA 2048-bit minimum, Ed25519 256-bit
- ✅ **Proper key derivation** - Uses sshpk's tested derive() method  
- ✅ **No key reuse** - Fresh ephemeral keys for each encryption
- ✅ **Standard algorithms** - X25519 ECDH, age file format
- ✅ **Secure random** - Web Crypto API randomness

## Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Run tests (`npm test`)
4. Commit your changes (`git commit -am 'Add amazing feature'`)
5. Push to the branch (`git push origin feature/amazing-feature`)
6. Open a Pull Request

## License

MIT - see [LICENSE](LICENSE) file for details.

## Credits

- Built on [typage](https://github.com/FiloSottile/typage) by Filippo Valsorda
- Uses [sshpk](https://github.com/joyent/node-sshpk) for SSH key operations  
- Inspired by the [age](https://age-encryption.org) encryption format

## Related

- [age](https://age-encryption.org) - A simple, modern and secure encryption tool
- [typage](https://github.com/FiloSottile/typage) - TypeScript implementation of age
- [sshpk](https://github.com/joyent/node-sshpk) - Parse and use SSH keys in pure Node.js
