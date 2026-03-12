
## NFC Vault
A Physical lock for apps unlocked using a NFC tag.
Compares a fixed token in a specific block, and unlocks the UI when the correct tag is detected.

Currently supports:
- Mifare Classic


```mermaid
flowchart TD
    A[App Launch] --> B[AndroidManifest.xml MainActivity is launcher]
    B --> C[MainActivity.onCreate]
    C --> D[Init NfcAdapter and PendingIntent]
    C --> E[setContent -> AppContent]
    C --> F[UI shows Locked or NFC not available]

    C --> G[MainActivity.onResume]
    G --> H[enableForegroundDispatch]

    I[User scans NFC tag] --> J[MainActivity.onNewIntent]
    J --> K{Tag is MIFARE Classic}
    K -- No --> L[statusMessage not supported]
    K -- Yes --> M[checkFixedBlock]

    M --> N[connect to tag]
    N --> O[isValidDataBlock]
    O -- No --> P[statusMessage invalid block]
    O -- Yes --> Q[authenticateSector with candidate keys]
    Q -- Fail --> R[statusMessage auth failed]
    Q -- Success --> S[readBlock targetBlock]
    S --> T[encodeBlock expectedPassword]
    T --> U{raw equals expectedBytes}
    U -- Yes --> V[unlocked true and statusMessage unlocked]
    U -- No --> W[unlocked false and statusMessage mismatch]

    M --> X[finally close tag]

    V --> Y[Compose recomposes AppContent]
    W --> Y
    L --> Y
    P --> Y
    R --> Y

    Y --> Z{UI State}
    Z -- NFC unavailable --> Z1[Show NFC not available]
    Z -- Locked --> Z2[Show Locked and statusMessage]
    Z -- Unlocked --> Z3[Show Unlocked and Lock again]
    Z3 --> Z4[Lock again resets state]
    Z4 --> Y

```
